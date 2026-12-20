"""Enregistrement et rejeu de traces JSONL de ``FileEvent``."""

from __future__ import annotations

from pathlib import Path
from typing import Callable, Iterator

from ..events import FileEvent


class TraceRecorder:
    def __init__(self, path: str | Path, forward: Callable[[FileEvent], object] | None = None):
        self.f = open(path, "w", encoding="utf-8")
        self.forward = forward

    def __call__(self, ev: FileEvent):
        self.f.write(ev.to_json() + "\n")
        return self.forward(ev) if self.forward else None

    def close(self) -> None:
        self.f.close()


def replay(path: str | Path) -> Iterator[FileEvent]:
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield FileEvent.from_json(line)
