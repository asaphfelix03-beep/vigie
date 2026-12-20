"""Simulateur de ransomware SÛR et RÉVERSIBLE, pour l'évaluation uniquement.

Il reproduit les comportements observés chez de vrais ransomwares — sans
aucune capacité nuisible :

* confiné à un bac à sable initialisé (voir ``sandbox.py``) ;
* aucune propagation, aucun accès réseau, aucune suppression de clichés
  instantanés, aucune élévation de privilèges, aucune persistance ;
* la clé reste dans le bac à sable et ``vigie restore`` rétablit chaque
  fichier à l'octet près (vérifié par SHA-256).

Modes de chiffrement (inspirés de tactiques documentées) :

==============  ===============================================================
``full``        chiffrement intégral (approche historique)
``header``      seuls les 4 premiers Kio (« mode rapide », type LockBit 2.0)
``intermittent`` 4 Kio chiffrés tous les 16 Kio (motifs BlackCat / Play)
``skip-header`` intermittent en épargnant l'en-tête, pour conserver le
                « magic » du format et tromper les contrôles de type
``base64``      chiffrement intégral puis encodage Base64 : l'entropie tombe
                à ~6 bits/octet, sous les seuils des détecteurs classiques
``archive``     chiffrement intégral rangé dans un ZIP parfaitement valide
==============  ===============================================================

Stratégies : ``inplace`` (écrasement puis renommage, le plus courant) ou
``copy`` (écriture d'une copie chiffrée puis suppression de l'original).

Les fichiers chiffrés ne portent AUCUNE marque du simulateur : les métadonnées
de restauration vont dans un journal séparé. Sinon le détecteur pourrait
apprendre à reconnaître le simulateur plutôt que le chiffrement.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .events import FileEvent
from .sandbox import JOURNAL, KEY_FILE, MANIFEST, SandboxError, iter_sandbox_files, require_sandbox

MODES = ("full", "header", "intermittent", "skip-header", "base64", "archive")
STRATEGIES = ("inplace", "copy", "replace")  # replace : fichier temporaire renommé par-dessus l'original
CHUNK = 4096
STRIDE = 16384
NOTE_NAME = "LISEZ-MOI-VIGIE.txt"
NOTE_TEXT = (
    "SIMULATION VIGIE — EXERCICE DE DÉTECTION\n"
    "Aucune donnée n'est perdue. Restauration : vigie restore <dossier>\n"
)


class Clock:
    """Horloge réelle ; remplaçable par une horloge virtuelle pour le banc d'essai."""

    def now(self) -> float:
        return time.time()

    def sleep(self, s: float) -> None:
        if s > 0:
            time.sleep(s)


class VirtualClock(Clock):
    def __init__(self, start: float = 1_800_000_000.0):
        self.t = start

    def now(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.t += max(0.0, s)

    def tick(self, s: float = 0.002) -> None:
        self.t += s


def _regions(mode: str, n: int) -> list[tuple[int, int]]:
    if mode in ("full", "base64", "archive"):
        return [(0, n)]
    if mode == "header":
        return [(0, min(n, CHUNK))]
    start = 0 if mode == "intermittent" else CHUNK
    return [(i, min(i + CHUNK, n)) for i in range(start, n, STRIDE)]


def _ctr(key: bytes, nonce: bytes, offset: int):
    counter = (int.from_bytes(nonce, "big") + offset // 16) % (1 << 128)
    return Cipher(algorithms.AES(key), modes.CTR(counter.to_bytes(16, "big"))).encryptor()


def _apply(data: bytearray, key: bytes, nonce: bytes, regions) -> None:
    for a, b in regions:
        data[a:b] = _ctr(key, nonce, a).update(bytes(data[a:b]))


def _wrap(mode: str, data: bytes, name: str) -> bytes:
    if mode == "base64":
        return base64.encodebytes(data)
    if mode == "archive":
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr(name, data)
        return buf.getvalue()
    return data


def _unwrap(mode: str, body: bytes) -> bytes:
    if mode == "base64":
        return base64.decodebytes(body)
    if mode == "archive":
        with zipfile.ZipFile(io.BytesIO(body)) as z:
            return z.read(z.namelist()[0])
    return body


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


@dataclass
class SimulationReport:
    mode: str
    strategy: str
    files_encrypted: list[str] = field(default_factory=list)
    stopped_early: bool = False


class SafeRansomwareSimulator:
    def __init__(self, sandbox: str | Path, mode: str = "full", strategy: str = "inplace",
                 ext: str = ".vigie", delay: float = 0.0, drop_notes: bool = True,
                 on_event: Optional[Callable[[FileEvent], object]] = None,
                 clock: Optional[Clock] = None, process_name: str = "vigie-sim",
                 should_stop: Optional[Callable[[], bool]] = None, order: str = "sorted",
                 seed: int = 0):
        if mode not in MODES:
            raise ValueError(f"mode inconnu {mode!r} (choix : {', '.join(MODES)})")
        if strategy not in STRATEGIES:
            raise ValueError(f"stratégie inconnue {strategy!r}")
        if strategy == "copy" and not ext:
            raise ValueError("la stratégie copy exige une extension")
        self.root = require_sandbox(sandbox)
        self.mode, self.strategy, self.ext = mode, strategy, ext
        self.delay, self.drop_notes = delay, drop_notes
        self.on_event = on_event or (lambda e: None)
        self.clock = clock or Clock()
        self.process_name = process_name
        self.should_stop = should_stop or (lambda: False)
        if order not in ("sorted", "random"):
            raise ValueError("order : sorted | random")
        self.order, self.seed = order, seed  # random : contourne les fichiers-pièges « en tête de liste »
        self.pid = os.getpid()

    def _emit(self, op: str, path: Path, dest: Optional[Path] = None) -> None:
        self.on_event(FileEvent(ts=self.clock.now(), op=op, path=str(path), pid=self.pid,
                                process=self.process_name, dest=str(dest) if dest else None))
        if isinstance(self.clock, VirtualClock):
            self.clock.tick()

    def _key(self) -> bytes:
        kf = self.root / KEY_FILE
        if kf.exists():
            return bytes.fromhex(json.loads(kf.read_text())["key"])
        key = os.urandom(32)
        kf.write_text(json.dumps({"key": key.hex(), "warning": "clé de SIMULATION"}))
        return key

    def run(self) -> SimulationReport:
        if (self.root / JOURNAL).exists():
            raise SandboxError("bac à sable déjà chiffré : lancer d'abord « vigie restore »")
        key = self._key()
        targets = [p for p in iter_sandbox_files(self.root)
                   if p.name != NOTE_NAME and not (self.ext and p.name.endswith(self.ext))]
        if self.order == "random":
            import random

            random.Random(self.seed).shuffle(targets)
        manifest_path = self.root / MANIFEST
        manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}
        for p in targets:
            manifest.setdefault(str(p.relative_to(self.root)), _sha256(p))
        manifest_path.write_text(json.dumps(manifest, indent=1))

        report = SimulationReport(self.mode, self.strategy)
        noted: set[Path] = set()
        for p in targets:
            if self.should_stop():
                report.stopped_early = True
                break
            if not any(b > a for a, b in _regions(self.mode, p.stat().st_size)):
                continue  # trop petit : ce mode n'en chiffrerait aucun octet
            if self.drop_notes and p.parent not in noted:
                note = p.parent / NOTE_NAME
                note.write_text(NOTE_TEXT, encoding="utf-8")
                noted.add(p.parent)
                self._emit("create", note)
            self._encrypt_one(p, key)
            report.files_encrypted.append(str(p))
            self.clock.sleep(self.delay)
        return report

    def _encrypt_one(self, p: Path, key: bytes) -> None:
        self._emit("read", p)
        data = bytearray(p.read_bytes())
        n = len(data)
        nonce = os.urandom(16)
        regions = _regions(self.mode, n)
        _apply(data, key, nonce, regions)
        payload = _wrap(self.mode, bytes(data), p.name)
        dest = p if self.strategy == "replace" else p.with_name(p.name + self.ext)
        # Journal écrit AVANT le fichier : un arrêt brutal reste réversible.
        with open(self.root / JOURNAL, "a", encoding="utf-8") as j:
            j.write(json.dumps({"orig": str(p.relative_to(self.root)), "dest": str(dest.relative_to(self.root)),
                                "mode": self.mode, "size": n, "nonce": nonce.hex()}) + "\n")
        if self.strategy == "inplace":
            with open(p, "r+b") as f:  # écrasement sur place
                f.write(payload)
                f.truncate()
            self._emit("write", p)
            if dest != p:
                os.replace(p, dest)
                self._emit("rename", p, dest)
        elif self.strategy == "replace":
            tmp = p.with_name(f"~{p.stem}.tmp")
            tmp.write_bytes(payload)
            self._emit("write", tmp)
            os.replace(tmp, p)
            self._emit("rename", tmp, p)
        else:
            dest.write_bytes(payload)
            self._emit("write", dest)
            os.remove(p)
            self._emit("delete", p)


def restore(sandbox: str | Path) -> tuple[int, int]:
    """Déchiffre tous les fichiers simulés. Retourne (traités, vérifiés_identiques)."""
    root = require_sandbox(sandbox)
    journal = root / JOURNAL
    if not journal.exists():
        return 0, 0
    key = bytes.fromhex(json.loads((root / KEY_FILE).read_text())["key"])
    manifest = json.loads((root / MANIFEST).read_text())
    entries = [json.loads(line) for line in journal.read_text(encoding="utf-8").splitlines()]
    verified = 0
    for e in entries:
        orig, dest = root / e["orig"], root / e["dest"]
        if any(root not in Path(os.path.realpath(p)).parents for p in (orig, dest)):
            raise SandboxError("journal altéré : chemin hors du bac à sable")
        if not (orig.exists() and _sha256(orig) == manifest[e["orig"]]):  # sinon : arrêté avant l'écriture
            body = (dest if dest.exists() else orig).read_bytes()
            data = bytearray(_unwrap(e["mode"], body))
            _apply(data, key, bytes.fromhex(e["nonce"]), _regions(e["mode"], e["size"]))
            orig.write_bytes(bytes(data))
        if _sha256(orig) == manifest[e["orig"]]:
            verified += 1
            if dest != orig:
                dest.unlink(missing_ok=True)
    for note in root.rglob(NOTE_NAME):
        note.unlink()
    if verified == len(entries):
        journal.unlink()
        (root / MANIFEST).unlink()
    return len(entries), verified
