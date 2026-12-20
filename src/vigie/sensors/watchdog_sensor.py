"""Capteur sans privilège basé sur watchdog (ReadDirectoryChangesW sous Windows).

Les notifications de modification arrivent en rafale pendant l'écriture d'un
fichier : on attend ``settle_s`` sans nouvelle modification avant d'émettre un
unique événement ``write`` (le fichier est alors très probablement fermé).
"""

from __future__ import annotations

import queue
import threading
import time
from typing import Callable

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from ..events import FileEvent


class WatchdogSensor(FileSystemEventHandler):
    def __init__(self, root: str, emit: Callable[[FileEvent], object], settle_s: float = 0.25):
        self.root, self.emit, self.settle_s = root, emit, settle_s
        self._pending: dict[str, float] = {}
        self._lock = threading.Lock()
        self._q: "queue.Queue[FileEvent]" = queue.Queue()
        self._observer = Observer()
        self._stop = threading.Event()

    # --- callbacks watchdog (thread de l'observateur) ---
    def on_created(self, e):
        if not e.is_directory:
            self._q.put(FileEvent(time.time(), "create", e.src_path))
            self._touch(e.src_path)

    def on_modified(self, e):
        if not e.is_directory:
            self._touch(e.src_path)

    def on_moved(self, e):
        if not e.is_directory:
            self._q.put(FileEvent(time.time(), "rename", e.src_path, dest=e.dest_path))
            with self._lock:
                if e.src_path in self._pending:
                    self._pending[e.dest_path] = self._pending.pop(e.src_path)

    def on_deleted(self, e):
        if not e.is_directory:
            with self._lock:
                self._pending.pop(e.src_path, None)
            self._q.put(FileEvent(time.time(), "delete", e.src_path))

    def _touch(self, path: str) -> None:
        with self._lock:
            self._pending[path] = time.time()

    # --- boucle principale ---
    def _flush_settled(self) -> None:
        now = time.time()
        with self._lock:
            ready = [p for p, t in self._pending.items() if now - t >= self.settle_s]
            for p in ready:
                del self._pending[p]
        for p in ready:
            self._q.put(FileEvent(now, "write", p))

    def run(self, duration: float | None = None) -> None:
        self._observer.schedule(self, self.root, recursive=True)
        self._observer.start()
        t_end = time.time() + duration if duration else None
        try:
            while not self._stop.is_set() and (t_end is None or time.time() < t_end):
                self._flush_settled()
                try:
                    while True:
                        self.emit(self._q.get_nowait())
                except queue.Empty:
                    pass
                time.sleep(0.05)
        finally:
            self._observer.stop()
            self._observer.join(timeout=2)

    def stop(self) -> None:
        self._stop.set()
