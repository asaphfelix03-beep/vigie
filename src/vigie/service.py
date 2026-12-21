"""Lien entre l'application et le service Windows (« protection renforcée »).

L'application lit l'état et les copies du service, elle ne peut pas les modifier. Les ordres passent par
une commande lancée en administrateur : un programme malveillant de la session ne peut pas dire « C'était
moi » à la place de l'utilisateur.
"""

from __future__ import annotations

import ctypes
import csv
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable, Optional

from .engine import Alert
from .vault import Vault

PROGRAM = Path(os.environ.get("ProgramW6432") or os.environ.get("ProgramFiles") or r"C:\Program Files") / "Vigie"
DATA = PROGRAM / "donnees"
SILENT_S = 30.0  # sans battement depuis ce temps, le service ne protège plus


def binary() -> Optional[Path]:
    """Le programme du service livré avec l'application, ou celui déjà installé. Windows seulement (ETW)."""
    if sys.platform != "win32":
        return None
    root = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).parents[2] / "dist"
    return next((p for p in (root / "vigie-service.exe", PROGRAM / "vigie-service.exe") if p.is_file()), None)


def installed() -> bool:
    return sys.platform == "win32" and (PROGRAM / "vigie-service.exe").is_file() and (DATA / "etat.json").is_file()


def user_sid() -> str:
    exe = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "whoami.exe"
    out = subprocess.run([str(exe), "/user", "/fo", "csv", "/nh"], capture_output=True, text=True, check=True,
                         creationflags=subprocess.CREATE_NO_WINDOW).stdout
    return next(csv.reader([out.strip()]))[1]


if sys.platform == "win32":
    from ctypes import wintypes

    class _ExecuteInfo(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("fMask", wintypes.ULONG), ("hwnd", wintypes.HWND),
                    ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR), ("lpParameters", wintypes.LPCWSTR),
                    ("lpDirectory", wintypes.LPCWSTR), ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE),
                    ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY),
                    ("dwHotKey", wintypes.DWORD), ("hMonitor", wintypes.HANDLE), ("hProcess", wintypes.HANDLE)]


def run_as_admin(*args: str) -> str:
    """Lance le service en administrateur et attend. Renvoie "ok", "refusé" (fenêtre de Windows) ou "échec"."""
    exe = binary()
    if exe is None:
        return "échec"
    info = _ExecuteInfo(cbSize=ctypes.sizeof(_ExecuteInfo), fMask=0x40, lpVerb="runas", lpFile=str(exe),
                        lpParameters=subprocess.list2cmdline(args), nShow=0)
    if not ctypes.WinDLL("shell32", use_last_error=True).ShellExecuteExW(ctypes.byref(info)):
        return "refusé" if ctypes.get_last_error() == 1223 else "échec"
    kernel = ctypes.WinDLL("kernel32")
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    code = wintypes.DWORD(1)
    kernel.WaitForSingleObject(info.hProcess, 120_000)
    kernel.GetExitCodeProcess(info.hProcess, ctypes.byref(code))
    kernel.CloseHandle(info.hProcess)
    return "ok" if code.value == 0 else "échec"


def install(folders: list[str]) -> str:
    return run_as_admin("installer", "--sid", user_sid(), *folders)


class ServiceGuard:
    """Même usage que ``guard.Guard``, mais c'est le service qui surveille."""

    def __init__(self, on_alert: Callable[[Alert], object], data: Path = DATA):
        self.data, self._on_alert = data, on_alert
        self.state: dict = {}
        self.alert: Optional[Alert] = None
        self.refresh()

    def start(self) -> None: ...

    def stop(self) -> None: ...

    def refresh(self) -> None:
        try:
            self.state = json.loads((self.data / "etat.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return  # remplacé à cet instant : on relira
        a = self.state.get("alerte")
        new = a is not None and self.alert is None
        self.alert = None if a is None else Alert(
            ts=a["ts"], actor="", pid=None, process=None, severity="HIGH", rule=a["regle"], score=1.0,
            reasons=a["raisons"], files=self.state.get("fichiers", []))
        if new:
            self._on_alert(self.alert)

    @property
    def folders(self) -> list[str]:
        return self.state.get("dossiers", [])

    @property
    def scanning(self) -> bool:
        return bool(self.state.get("inventaire"))

    @property
    def not_copied(self) -> dict[str, int]:
        return self.state.get("sans_copie", {})

    @property
    def errors(self) -> list[str]:
        if not self.state.get("actif") or time.time() - self.state.get("ts", 0) > SILENT_S:
            return ["La protection renforcée est arrêtée. Redémarrez l'ordinateur ; si ce message revient, réactivez-la."]
        return []

    def stats(self) -> tuple[int, int]:
        return self.state.get("proteges", 0), self.state.get("octets", 0)

    @property
    def touched(self) -> int:
        return self.state.get("nb_fichiers", 0)

    def programs(self, *states: str) -> list[str]:
        """Noms des programmes mis en cause qui sont dans un de ces états."""
        return [p["nom"] or f"programme n° {p['pid']}" for p in self.state.get("programmes", []) if p["etat"] in states]

    def recover(self, dest: str | Path, progress=lambda step, i, n: None) -> tuple[int, list[str]]:
        vault = Vault.from_service(self.data)
        try:
            before = self.state["alerte"]["depuis"] if self.state.get("alerte") else time.time()
            items = vault.damaged(before, lambda i, n: progress("Recherche des fichiers abîmés", i, n))
            return vault.restore(items, dest, lambda i, n: progress("Récupération", i, n))
        finally:
            vault.close()
