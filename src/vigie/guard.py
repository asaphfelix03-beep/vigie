"""Protection continue pour un particulier : surveillance + copies de secours.

Assemble le capteur sans privilège, le moteur et le coffre. Aucune interface ici :
``app.py`` affiche, ``guard.py`` agit, ce qui rend la logique testable.
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Optional

from .engine import Alert, DetectionEngine
from .events import FileEvent
from .features import ContentProfile, analyze
from .model import FileClassifier, Verdict
from .sensors.watchdog_sensor import WatchdogSensor
from .vault import Vault, is_cloud_only

SKIP_DIRS = {"appdata", "node_modules", ".git", ".venv", "__pycache__", "$recycle.bin"}


def folder_problem(folder: str | Path, data_dir: str | Path) -> Optional[str]:
    """Raison, en clair, pour laquelle un dossier ne peut pas être protégé."""
    p, data = Path(folder).resolve(), Path(data_dir).resolve()
    if not p.is_dir():
        return "Ce dossier n'existe pas."
    if p.parent == p:
        return "Choisissez un dossier précis plutôt qu'un disque entier."
    if p in (data, *data.parents) or data in p.parents:
        return "Ce dossier contient les copies de secours de Vigie. Choisissez un dossier plus précis, par exemple Documents."
    system = [os.environ.get(v) for v in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData")]
    if sys.platform != "win32":
        system += ["/usr", "/etc", "/bin", "/sbin", "/lib", "/opt", "/var", "/boot", "/proc", "/sys", "/dev",
                   "/System", "/Library", "/Applications", "/private"]
    for base in filter(None, system):
        if p == Path(base) or Path(base) in p.parents:
            return "Ce dossier appartient au système ou à vos logiciels, pas à vos fichiers personnels."
    return None


class Guard:
    def __init__(self, folders: list[str], data_dir: str | Path, on_alert: Callable[[Alert], object],
                 vault: Optional[Vault] = None):
        self.folders = [str(Path(f).resolve()) for f in folders]
        self.vault = vault or Vault(Path(data_dir) / "coffre")
        self.engine = DetectionEngine(FileClassifier(use_ml=False), on_alert=self._alert)
        self._on_alert = on_alert
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._sensors: list[WatchdogSensor] = []
        self._threads: list[threading.Thread] = []
        self.alert: Optional[Alert] = None
        self.attack_from = 0.0
        self._first_bad: dict[str, float] = {}
        self.scanned = 0
        self.scanning = False
        self.not_copied: dict[str, int] = {}  # raison -> nombre de fichiers sans copie de secours
        self.errors: list[str] = []

    # ------------------------------------------------------------- cycle de vie
    def start(self) -> None:
        for f in self.folders:
            s = WatchdogSensor(f, self._event)
            self._sensors.append(s)
            self._spawn(self._watch, s, f)
        self.scanning = True
        self._spawn(self._scan)

    def _spawn(self, fn, *args) -> None:
        t = threading.Thread(target=fn, args=args, daemon=True)
        self._threads.append(t)
        t.start()

    def stop(self) -> None:
        self._stop.set()
        for s in self._sensors:
            s.stop()
        for t in self._threads:
            t.join(timeout=10)
        self.vault.close()

    def _watch(self, sensor: WatchdogSensor, folder: str) -> None:
        try:
            sensor.run()
        except OSError as e:
            self.errors.append(f"{folder} : surveillance impossible ({e.strerror or e})")

    def _scan(self) -> None:
        """Empreinte et première copie de chaque fichier, les surveillances étant déjà actives."""
        seen = set()
        for root in self.folders:
            for d, dirs, files in os.walk(root):
                dirs[:] = [x for x in dirs if x.lower() not in SKIP_DIRS]
                for name in files:
                    if self._stop.is_set():
                        return
                    path = os.path.join(d, name)
                    seen.add(path)
                    if is_cloud_only(path):
                        self._missed("en ligne seulement")
                        continue
                    prof = analyze(path, deep=False)
                    if prof is None:
                        self._missed("illisible")
                        continue
                    self.engine.baseline.setdefault(self.engine._key(path), prof)
                    # Déjà connu mais changé pendant que Vigie était fermé : on ne copie que s'il est sain.
                    if self.vault.has(path) and self.engine.clf.verdict(analyze(path) or prof).suspicious:
                        continue
                    self._copy(path)
                    self.scanned += 1
        for path in self.vault.paths():
            if path not in seen and any(path.startswith(r + os.sep) for r in self.folders):
                self.vault.mark_gone(path)
        self.scanning = False

    def _missed(self, why: str) -> None:
        self.not_copied[why] = self.not_copied.get(why, 0) + 1

    def _copy(self, path: str, expect=None) -> None:
        res = self.vault.add(path, expect)
        if res in ("trop gros", "plein"):
            self._missed(res)

    # ------------------------------------------------------------- événements
    def _event(self, ev: FileEvent) -> None:
        root = next((r for r in self.folders if ev.path.startswith(r + os.sep)), "")
        if any(part.lower() in SKIP_DIRS for part in ev.path[len(root):].split(os.sep)) or is_cloud_only(ev.path):
            return
        with self._lock:
            try:
                st = os.stat(ev.path)
                expect = (st.st_size, st.st_mtime_ns)
            except OSError:
                expect = None
            before = self.engine.verdicts[-1] if self.engine.verdicts else None
            self.engine.handle(ev)
            if ev.op == "write" and expect and self.engine.verdicts:
                _, path, verdict = self.engine.verdicts[-1]
                if path == ev.path and verdict.suspicious:
                    self._first_bad.setdefault(self.engine._key(path), ev.ts)
                elif path == ev.path:
                    self._copy(path, expect)
            elif ev.op in ("delete", "rename") and not self.vault.frozen:
                last = self.engine.verdicts[-1] if self.engine.verdicts else None
                if ev.dest and last is not before:  # l'original remplacé vient d'être jugé
                    if last[2].suspicious:
                        self._first_bad.setdefault(self.engine._key(ev.dest), ev.ts)
                    else:
                        self._copy(ev.dest)
                    return self.vault.mark_gone(ev.path)
                known = self.vault.current(ev.path)
                self.vault.mark_gone(ev.path)
                # Simple changement de nom d'un contenu déjà jugé sain. Sinon, l'événement
                # d'écriture qui suit apportera son propre verdict.
                if ev.dest and known:
                    self._copy(ev.dest, known)

    def _alert(self, a: Alert) -> None:
        self.vault.frozen = True
        if self.alert is None:
            # Attaque lente : elle a commencé bien avant l'alerte, au premier fichier suspect.
            first = min((self._first_bad[f] for f in a.files if f in self._first_bad), default=a.ts)
            self.alert, self.attack_from = a, first - self.engine.cfg.window_s
        self._on_alert(a)

    def refresh(self) -> None:
        """Rien à relire : l'état est déjà en mémoire (voir service.ServiceGuard)."""

    def stats(self) -> tuple[int, int]:
        return self.vault.stats()

    @property
    def touched(self) -> int:
        return len(self.alert.files) if self.alert else 0

    def dismiss(self) -> None:
        """« C'était moi » : les fichiers en cause deviennent l'état normal."""
        with self._lock:
            files = self.alert.files if self.alert else []
            self.engine.actors.clear()
            self._first_bad.clear()
            self.alert, self.attack_from = None, 0.0
            self.vault.frozen = False
            for k in files:
                prof = analyze(k, deep=False)
                if prof:
                    self.engine.baseline[k] = prof
                    self._copy(os.path.realpath(k))  # le moteur travaille en minuscules

    # ------------------------------------------------------------- récupération
    def recover(self, dest: str | Path, progress=lambda step, i, n: None) -> tuple[int, list[str]]:
        before = self.attack_from or time.time()
        items = self.vault.damaged(before, lambda i, n: progress("Recherche des fichiers abîmés", i, n))
        return self.vault.restore(items, dest, lambda i, n: progress("Récupération", i, n))


# ---------------------------------------------------------------------------
# Vérification d'un fichier, en langage courant
# ---------------------------------------------------------------------------
def explain(p: Optional[ContentProfile], v: Optional[Verdict]) -> tuple[str, str, str]:
    """(niveau ok|alerte|inconnu, titre, explication)."""
    if p is None or v is None:
        return "inconnu", "Fichier illisible", "Le système ne laisse pas lire ce fichier. Il est peut-être ouvert dans un autre logiciel."
    if p.size == 0:
        return "inconnu", "Fichier vide", "Ce fichier ne contient rien."
    if p.inner_locked and not v.suspicious:
        return "inconnu", "Archive protégée par un mot de passe", (
            "Vigie ne peut pas regarder à l'intérieur. C'est normal si vous avez choisi ce mot de passe. "
            "Si vous ne connaissez pas ce fichier, méfiez-vous.")
    if v.suspicious and p.magic_format == "unknown" and p.expected_format is None:
        return "inconnu", "Impossible à dire", (
            "Le contenu ressemble à des données chiffrées, mais certains logiciels en créent aussi de façon normale. "
            "Si c'était un document ou une photo que vous pouviez ouvrir, il a probablement été chiffré.")
    if v.suspicious:
        return "alerte", "Ce fichier semble abîmé ou chiffré", (
            "Son contenu ne correspond plus à ce qu'il devrait être. Si vous ne pouvez plus l'ouvrir, "
            "utilisez « Récupérer mes fichiers ».")
    return "ok", "Rien d'anormal", (
        "Le contenu de ce fichier est cohérent : il n'a pas l'air chiffré. "
        "Attention, Vigie n'est pas un antivirus : il ne dit pas si un fichier est dangereux à ouvrir.")


# ---------------------------------------------------------------------------
# Arrêt d'urgence
# ---------------------------------------------------------------------------
def can_hibernate() -> bool:
    if sys.platform != "win32":
        return False
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Power") as k:
            return winreg.QueryValueEx(k, "HibernateEnabled")[0] == 1
    except OSError:
        return False


def halt_computer(hibernate: bool) -> bool:
    """Veille prolongée (conseillée par l'ANSSI : tout s'arrête, rien n'est perdu) ou extinction forcée."""
    if sys.platform == "win32":
        cmd = ["shutdown", "/h"] if hibernate else ["shutdown", "/s", "/f", "/t", "0"]
    elif sys.platform == "darwin":
        cmd = ["osascript", "-e", 'tell application "System Events" to shut down']
    else:
        cmd = ["systemctl", "poweroff"]
    try:
        return subprocess.run(cmd, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).returncode == 0
    except OSError:
        return False
