"""Garde-fous du bac à sable.

Le simulateur de ransomware et les charges de travail ne touchent JAMAIS un
répertoire qui n'a pas été explicitement initialisé comme bac à sable Vigie.
Le marqueur contient le chemin absolu du répertoire : copier le marqueur dans
un autre dossier (par erreur ou malveillance) ne l'arme pas.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

MARKER = ".vigie-sandbox"
KEY_FILE = ".vigie-key.json"
MANIFEST = ".vigie-manifest.json"
JOURNAL = ".vigie-journal.jsonl"
INTERNAL_FILES = frozenset({MARKER, KEY_FILE, MANIFEST, JOURNAL})
MAX_SANDBOX_FILES = 20000


class SandboxError(RuntimeError):
    pass


def _norm(path: str | os.PathLike) -> Path:
    return Path(os.path.realpath(os.path.abspath(path)))


def _forbidden(p: Path) -> bool:
    """Racines de disque, dossier utilisateur et répertoires système."""
    if p.parent == p:  # racine de lecteur (C:\\ ou /)
        return True
    home = _norm(Path.home())
    if p == home:
        return True
    sys_dirs = [os.environ.get(v) for v in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData")]
    for d in filter(None, sys_dirs):
        dn = _norm(d)
        if p == dn or dn in p.parents:
            return True
    return False


def init_sandbox(path: str | os.PathLike) -> Path:
    p = _norm(path)
    if _forbidden(p):
        raise SandboxError(f"répertoire interdit comme bac à sable : {p}")
    p.mkdir(parents=True, exist_ok=True)
    (p / MARKER).write_text(
        json.dumps({"path": str(p), "created": time.time(), "tool": "vigie"}, indent=2),
        encoding="utf-8",
    )
    return p


def require_sandbox(path: str | os.PathLike) -> Path:
    """Vérifie qu'un répertoire est un bac à sable valide, sinon lève SandboxError."""
    p = _norm(path)
    if _forbidden(p):
        raise SandboxError(f"répertoire interdit : {p}")
    marker = p / MARKER
    if not marker.is_file():
        raise SandboxError(f"{p} n'est pas un bac à sable Vigie (marqueur {MARKER} absent). "
                           "Créez-le avec : vigie corpus <dossier>")
    try:
        meta = json.loads(marker.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise SandboxError(f"marqueur illisible : {e}") from e
    if _norm(meta.get("path", "")) != p:
        raise SandboxError("le marqueur a été créé pour un autre répertoire : refus.")
    return p


def iter_sandbox_files(root: Path):
    """Fichiers utilisateurs du bac à sable, ordre déterministe, sans suivre
    les liens symboliques/jonctions qui sortiraient du bac à sable."""
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames):
            if name in INTERNAL_FILES:
                continue
            fp = Path(dirpath) / name
            if fp.is_symlink():
                continue
            real = _norm(fp)
            if root not in real.parents:
                continue
            count += 1
            if count > MAX_SANDBOX_FILES:
                raise SandboxError("trop de fichiers dans le bac à sable : refus par sécurité.")
            yield fp
