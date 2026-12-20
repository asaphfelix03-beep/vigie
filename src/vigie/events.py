"""Modèle d'événement fichier commun à tous les capteurs (ETW, watchdog, rejeu)."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from typing import Optional

OPS = ("read", "create", "write", "rename", "delete")


@dataclass(frozen=True)
class FileEvent:
    """Une opération fichier attribuée (si possible) à un processus.

    ``pid`` vaut ``None`` quand le capteur ne sait pas attribuer l'opération
    (cas du capteur watchdog, qui repose sur ReadDirectoryChangesW).
    """

    ts: float
    op: str
    path: str
    pid: Optional[int] = None
    process: Optional[str] = None
    dest: Optional[str] = None  # chemin de destination pour un renommage

    def __post_init__(self) -> None:
        if self.op not in OPS:
            raise ValueError(f"opération inconnue: {self.op!r}")

    @property
    def actor(self) -> str:
        """Clé d'agrégation comportementale : le PID, sinon le nom du processus."""
        if self.pid is not None:
            return f"pid:{self.pid}"
        return f"proc:{self.process or 'inconnu'}"

    def to_json(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False)

    @classmethod
    def from_json(cls, line: str) -> "FileEvent":
        return cls(**json.loads(line))
