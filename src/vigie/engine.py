"""Moteur de corrélation comportementale.

Il reçoit des ``FileEvent`` de n'importe quel capteur, juge le contenu de
chaque fichier écrit (``FileClassifier``) en le comparant à sa pré-image
quand elle est connue, puis agrège par processus :

* **fenêtre courte** (60 s par défaut) : N fichiers suspects => alerte HAUTE ;
* **compteur cumulatif à décroissance** (demi-vie 6 h) : rattrape les
  attaques « lentes » qui chiffrent un fichier toutes les quelques minutes
  pour rester sous les seuils de débit ;
* **fichiers-pièges** : toute écriture/renommage/suppression => alerte CRITIQUE ;
* **indices de contexte** : même extension inconnue ajoutée à plusieurs
  fichiers, même note déposée dans plusieurs dossiers.

La pré-image d'un fichier vient de l'index initial, d'un événement de lecture
antérieur, ou du fichier d'origine quand le ransomware écrit une copie
(``rapport.docx`` -> ``rapport.docx.lock``) : c'est ce qui permet de détecter
un changement de format même quand le résultat n'a pas l'air aléatoire.
"""

from __future__ import annotations

import math
import os
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from .events import FileEvent
from .features import EXT_TO_FORMAT, ContentProfile, analyze, ext_of
from .model import FileClassifier, Verdict
from .sandbox import INTERNAL_FILES


@dataclass
class EngineConfig:
    window_s: float = 60.0
    k_window: int = 3  # fichiers suspects dans la fenêtre => alerte
    k_cumulative: float = 6.0  # score cumulé (décroissant) => alerte « lente »
    deleted_s: float = 24 * 3600.0
    half_life_s: float = 6 * 3600.0
    file_threshold: float = 0.5
    note_dirs: int = 3  # même fichier texte créé dans N dossiers
    ext_repeat: int = 3  # même extension inconnue ajoutée à N fichiers
    deep_validation: bool = True
    allowlist: frozenset[str] = frozenset()  # noms de processus (attention : usurpables)


@dataclass
class Alert:
    ts: float
    actor: str
    pid: Optional[int]
    process: Optional[str]
    severity: str  # HIGH | CRITICAL
    rule: str
    score: float
    reasons: list[str]
    files: list[str]

    def to_ecs(self) -> dict:
        """Format compatible Elastic Common Schema (ingestion SIEM)."""
        return {
            "@timestamp": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(self.ts)) + f".{int(self.ts % 1 * 1000):03d}Z",
            "event": {"kind": "alert", "category": ["malware", "file"], "type": ["info"],
                      "action": "ransomware-behavior-detected", "severity": 99 if self.severity == "CRITICAL" else 73,
                      "module": "vigie"},
            "rule": {"name": f"Vigie - {self.rule}"},
            "process": {"pid": self.pid, "name": self.process},
            "threat": {"framework": "MITRE ATT&CK", "technique": {"id": ["T1486"], "name": ["Data Encrypted for Impact"]}},
            "vigie": {"severity": self.severity, "score": round(self.score, 3), "reasons": self.reasons,
                      "files": self.files[:50], "actor": self.actor},
        }


@dataclass
class _ActorState:
    pid: Optional[int]
    process: Optional[str]
    recent: deque = field(default_factory=deque)  # (ts, path, score)
    suspicious_files: dict = field(default_factory=dict)  # path -> score
    new_files: set = field(default_factory=set)  # suspects écrits sans écraser d'original
    deleted: dict = field(default_factory=dict)  # fichiers connus supprimés -> quand
    cumulative: float = 0.0  # originaux écrasés
    cumulative_new: float = 0.0  # fichiers nouveaux
    last_ts: float = 0.0
    appended_ext: Counter = field(default_factory=Counter)
    note_dirs: dict = field(default_factory=dict)  # nom -> set(dossiers)
    alerted_at: Optional[float] = None


class DetectionEngine:
    def __init__(self, classifier: Optional[FileClassifier] = None, config: Optional[EngineConfig] = None,
                 on_alert: Optional[Callable[[Alert], object]] = None, honeyfiles: Optional[set[str]] = None):
        self.clf = classifier or FileClassifier()
        self.cfg = config or EngineConfig()
        self.on_alert = on_alert or (lambda a: None)
        self.honeyfiles = {os.path.normcase(os.path.abspath(h)) for h in (honeyfiles or set())}
        self.baseline: dict[str, ContentProfile] = {}
        self.actors: dict[str, _ActorState] = {}
        self.alerts: list[Alert] = []
        self.verdicts: deque = deque(maxlen=200)  # (actor, path, verdict)
        self.analysis_ms: deque = deque(maxlen=10000)

    # ------------------------------------------------------------------ index
    def index(self, root: str | Path, deep: bool = False) -> int:
        """Empreinte initiale (pré-images) des fichiers d'un répertoire surveillé."""
        n = 0
        for dirpath, _, files in os.walk(root):
            for f in files:
                if f in INTERNAL_FILES:
                    continue
                p = os.path.join(dirpath, f)
                prof = analyze(p, deep=deep)
                if prof:
                    self.baseline[self._key(p)] = prof
                    n += 1
        return n

    @staticmethod
    def _key(path: str) -> str:
        return os.path.normcase(os.path.abspath(path))

    def _pre_image(self, path: str) -> Optional[ContentProfile]:
        k = self._key(path)
        if k in self.baseline:
            return self.baseline[k]
        # Copie chiffrée « nom.ext.xyz » : la pré-image est celle de « nom.ext ».
        stem, ext = os.path.splitext(k)
        if ext and stem in self.baseline:
            return self.baseline[stem]
        return None

    def _is_honey(self, path: Optional[str]) -> bool:
        return bool(path) and self._key(path) in self.honeyfiles

    # ------------------------------------------------------------------ cœur
    def handle(self, ev: FileEvent) -> Optional[Alert]:
        if ev.process and ev.process in self.cfg.allowlist:
            return None
        if os.path.basename(ev.path) in INTERNAL_FILES:
            return None
        st = self.actors.get(ev.actor)
        if st is None:
            st = self.actors[ev.actor] = _ActorState(ev.pid, ev.process)
        elif st.alerted_at is not None and ev.ts - st.alerted_at > self.cfg.window_s:
            # Réarmement : sans lui, une seule alerte rendrait Vigie muette (surtout sans PID).
            st = self.actors[ev.actor] = _ActorState(ev.pid, ev.process)

        if self._is_honey(ev.path) or self._is_honey(ev.dest):
            if ev.op != "read" and st.alerted_at is None:
                return self._raise(st, ev, "CRITICAL", "fichier-piège modifié", 1.0,
                                   [f"{ev.op} sur le fichier-piège {os.path.basename(ev.path)}"], [ev.path])

        if ev.op == "read":
            k = self._key(ev.path)
            if k not in self.baseline:
                prof = analyze(ev.path, deep=False)
                if prof:
                    self.baseline[k] = prof
            return None

        if ev.op == "rename" and ev.dest:
            src_k, dst_k = self._key(ev.path), self._key(ev.dest)
            moved = self.baseline.pop(src_k, None)
            # Renommer par-dessus un original le détruit : le résultat est jugé comme une écriture.
            replaced = dst_k in self.baseline and dst_k != src_k
            if moved and not replaced:
                self.baseline[dst_k] = moved
            new_ext = ext_of(ev.dest)
            if ev.dest.lower().startswith(ev.path.lower()) and new_ext not in EXT_TO_FORMAT:
                st.appended_ext[new_ext] += 1
            if replaced:
                self._judge(st, ev, ev.dest)
            return self._decide(st, ev)

        if ev.op == "delete":
            if self._key(ev.path) in self.baseline:
                st.deleted[self._key(ev.path)] = ev.ts
            return self._decide(st, ev)

        # create / write : jugement du contenu
        if ev.op == "create" and self._note_drop(st, ev):
            return self._decide(st, ev)
        return self._decide(st, ev) if self._judge(st, ev, ev.path) else None

    def _judge(self, st: _ActorState, ev: FileEvent, path: str) -> bool:
        """Compare le contenu de ``path`` à ce qu'il était. Faux si le fichier est illisible."""
        t0 = time.perf_counter()
        prof = analyze(path, deep=self.cfg.deep_validation)
        if prof is None:
            return False
        pre = self._pre_image(path)
        verdict = self.clf.verdict(prof, pre)
        self.analysis_ms.append((time.perf_counter() - t0) * 1000)
        self.verdicts.append((ev.actor, path, verdict))
        self._decay(st, ev.ts)
        k = self._key(path)
        if verdict.score >= self.cfg.file_threshold:
            if k not in st.suspicious_files:
                if k in self.baseline:
                    st.cumulative += verdict.score
                else:
                    st.new_files.add(k)
                    st.cumulative_new += verdict.score
            st.suspicious_files[k] = verdict.score
            st.recent.append((ev.ts, k, verdict.score))
        elif k not in st.suspicious_files and pre is None:
            # Nouveau fichier légitime : il devient sa propre pré-image.
            self.baseline[k] = prof
        return True

    def _note_drop(self, st: _ActorState, ev: FileEvent) -> bool:
        name = os.path.basename(ev.path).lower()
        if os.path.splitext(name)[1] not in (".txt", ".html", ".hta", ".url"):
            return False
        st.note_dirs.setdefault(name, set()).add(os.path.dirname(self._key(ev.path)))
        return True

    def _decay(self, st: _ActorState, now: float) -> None:
        if st.last_ts:
            decay = math.pow(0.5, max(0.0, now - st.last_ts) / self.cfg.half_life_s)
            st.cumulative *= decay
            st.cumulative_new *= decay
        st.last_ts = now
        while st.recent and now - st.recent[0][0] > self.cfg.window_s:
            st.recent.popleft()

    def _decide(self, st: _ActorState, ev: FileEvent) -> Optional[Alert]:
        if st.alerted_at is not None:
            return None
        cfg = self.cfg
        # Un ransomware DÉTRUIT des originaux ; copier ou exporter n'en détruit aucun.
        # Un fichier nouveau ne compte donc qu'à hauteur des originaux supprimés.
        recent = {p for _, p, _ in st.recent}
        n_new = len(recent & st.new_files)
        # Une suppression ancienne n'explique plus un fichier chiffré d'aujourd'hui.
        st.deleted = {p: t for p, t in st.deleted.items() if ev.ts - t <= cfg.deleted_s}
        just_deleted = sum(ev.ts - t <= cfg.window_s for t in st.deleted.values())
        n_hit = len(recent) - n_new + min(n_new, just_deleted)
        cumulative = st.cumulative + min(st.cumulative_new, len(st.deleted))
        reasons: list[str] = []
        ctx = 0
        ext, n_ext = (st.appended_ext.most_common(1) or [("", 0)])[0]
        if n_ext >= cfg.ext_repeat:
            ctx += 1
            reasons.append(f"extension .{ext} ajoutée à {n_ext} fichiers")
        notes = [n for n, d in st.note_dirs.items() if len(d) >= cfg.note_dirs]
        if notes:
            ctx += 1
            reasons.append(f"note « {notes[0]} » déposée dans {len(st.note_dirs[notes[0]])} dossiers")

        files = sorted(st.suspicious_files)
        if n_hit >= cfg.k_window or (n_hit >= 2 and ctx >= 1):
            reasons.insert(0, f"{n_hit} fichiers au contenu chiffré en {cfg.window_s:.0f} s")
            return self._raise(st, ev, "HIGH", "chiffrement de masse", min(1.0, n_hit / cfg.k_window),
                               reasons + self._top_reasons(st), files)
        if cumulative >= cfg.k_cumulative:
            reasons.insert(0, f"chiffrement lent : {len(files)} fichiers suspects (score cumulé {cumulative:.1f})")
            return self._raise(st, ev, "HIGH", "chiffrement lent", min(1.0, cumulative / cfg.k_cumulative),
                               reasons + self._top_reasons(st), files)
        return None

    def _top_reasons(self, st: _ActorState) -> list[str]:
        c: Counter = Counter()
        for _, path, v in self.verdicts:
            if self._key(path) in st.suspicious_files:
                c.update(r for r in v.reasons if not r.startswith("modèle ML"))
        return [f"{r} (x{n})" for r, n in c.most_common(3)]

    def _raise(self, st, ev, severity, rule, score, reasons, files) -> Alert:
        st.alerted_at = ev.ts
        a = Alert(ev.ts, ev.actor, st.pid, st.process, severity, rule, score, reasons, files)
        self.alerts.append(a)
        self.on_alert(a)
        return a
