"""Capteur ETW Microsoft-Windows-Kernel-File (Windows, droits administrateur).

Pourquoi ETW et pas seulement Sysmon : Sysmon journalise la création (EID 11)
et la suppression (EID 23/26) de fichiers, mais PAS les écritures dans un
fichier existant. Or un ransomware « sur place » ne fait qu'ouvrir, écraser,
fermer. Kernel-File expose ces écritures avec le PID exact de l'émetteur.

Logique : Create(12) associe FileObject -> nom ; Write(16) marque le FileObject
« modifié » par un PID ; Cleanup(13) d'un FileObject modifié émet un unique
événement ``write`` (le handle est fermé, le contenu est stable).

Statut : expérimental — nécessite une console administrateur ; non exécuté
dans les tests automatisés.
"""

from __future__ import annotations

import ctypes
import os
import queue
import string
import threading
import time
from typing import Callable, Optional

from ..events import FileEvent

KERNEL_FILE_GUID = "{EDD08927-9CC4-4E65-B970-C2560FB5C289}"
EV_CREATE, EV_CLEANUP, EV_WRITE = 12, 13, 16
EV_DELETE_PATH, EV_RENAME_PATH, EV_CREATE_NEW = 26, 27, 30
# KERNEL_FILE_KEYWORD_FILENAME | FILEIO | CREATE | WRITE | DELETE_PATH | RENAME_SETLINK_PATH | CREATE_NEW_FILE
KEYWORDS = 0x10 | 0x20 | 0x80 | 0x200 | 0x400 | 0x800 | 0x1000


def _device_map() -> dict[str, str]:
    """\\Device\\HarddiskVolumeN -> C: (QueryDosDeviceW)."""
    out = {}
    buf = ctypes.create_unicode_buffer(1024)
    for letter in string.ascii_uppercase:
        drive = f"{letter}:"
        if ctypes.windll.kernel32.QueryDosDeviceW(drive, buf, 1024):
            out[buf.value] = drive
    return out


class EtwSensor:
    def __init__(self, root: str, emit: Callable[[FileEvent], object]):
        import etw  # pywintrace — import différé : dépendance optionnelle

        self._etw = etw
        self.root = os.path.normcase(os.path.abspath(root))
        self.emit = emit
        self.devices = _device_map()
        self.names: dict[int, str] = {}  # FileObject -> chemin DOS
        self.dirty: dict[int, int] = {}  # FileObject -> PID écrivain
        self.me = os.getpid()
        self._q: "queue.Queue[FileEvent]" = queue.Queue()
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._job = None

    def _dos(self, path: str) -> Optional[str]:
        for dev, drive in self.devices.items():
            if path.startswith(dev):
                return drive + path[len(dev):]
        return None

    def _in_scope(self, p: Optional[str]) -> bool:
        return bool(p) and os.path.normcase(p).startswith(self.root)

    def _proc_name(self, pid: int) -> Optional[str]:
        try:
            import psutil

            return psutil.Process(pid).name()
        except Exception:
            return None

    def _on_event(self, item) -> None:
        event_id, data = item
        pid = data.get("EventHeader", {}).get("ProcessId")
        if pid == self.me:
            return
        fobj = data.get("FileObject")
        try:
            fobj = int(str(fobj), 0) if fobj is not None else None
        except ValueError:
            fobj = None
        with self._lock:
            if event_id in (EV_CREATE, EV_CREATE_NEW):
                path = self._dos(str(data.get("FileName", "")))
                if fobj is not None and self._in_scope(path):
                    self.names[fobj] = path
                    if event_id == EV_CREATE_NEW:
                        self._send("create", path, pid)
            elif event_id == EV_WRITE and fobj in self.names:
                self.dirty[fobj] = pid
            elif event_id == EV_CLEANUP and fobj is not None:
                path = self.names.pop(fobj, None)
                writer = self.dirty.pop(fobj, None)
                if path and writer is not None:
                    self._send("write", path, writer)
            elif event_id == EV_DELETE_PATH:
                path = self._dos(str(data.get("FilePath", "")))
                if self._in_scope(path):
                    self._send("delete", path, pid)
            elif event_id == EV_RENAME_PATH:
                old = self.names.get(fobj) if fobj is not None else None
                new = self._dos(str(data.get("FilePath", "")))
                if old and new and old != new and (self._in_scope(old) or self._in_scope(new)):
                    self._send("rename", old, pid, new)
                    self.names[fobj] = new

    def _send(self, op: str, path: str, pid: int, dest: Optional[str] = None) -> None:
        # Le callback ETW doit rendre la main vite, sinon des événements sont perdus.
        self._q.put(FileEvent(time.time(), op, path, pid, self._proc_name(pid), dest))

    def run(self, duration: float | None = None) -> None:
        etw = self._etw
        provider = etw.ProviderInfo("Microsoft-Windows-Kernel-File", etw.GUID(KERNEL_FILE_GUID),
                                    any_keywords=KEYWORDS)
        self._job = etw.ETW(session_name="VigieKernelFile", providers=[provider],
                            event_callback=self._on_event,
                            event_id_filters=[EV_CREATE, EV_CLEANUP, EV_WRITE,
                                              EV_DELETE_PATH, EV_RENAME_PATH, EV_CREATE_NEW])
        self._job.start()
        try:
            t_end = time.time() + duration if duration else None
            while not self._stop.is_set() and (t_end is None or time.time() < t_end):
                try:
                    self.emit(self._q.get(timeout=0.2))
                except queue.Empty:
                    pass
        finally:
            self._job.stop()

    def stop(self) -> None:
        self._stop.set()
