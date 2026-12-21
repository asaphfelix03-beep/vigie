"""Copies de secours : de quoi récupérer ses fichiers sans payer ni tout perdre.

Le coffre garde, pour chaque fichier, ses dernières versions saines. Une version
jugée suspecte n'y entre jamais, et il est gelé dès qu'une alerte tombe. Il vit sur
le même disque et sous le même compte que l'utilisateur : un rançongiciel qui le vise
peut l'attaquer. Il complète une sauvegarde débranchée, il ne la remplace pas.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import stat
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Optional

GB = 1 << 30
MAX_FILE = 200 << 20  # au-delà (vidéos), le coffre se remplirait en quelques fichiers
DAY = 86400.0
GONE_KEPT = 7 * DAY  # un fichier supprimé reste récupérable au moins ce temps
# Fichier « en ligne seulement » (OneDrive...) : le lire déclencherait son téléchargement.
_CLOUD_ONLY = 0x1000 | 0x40000 | 0x400000
_ICLOUD_ONLY = 0x40000000  # SF_DATALESS, macOS


def is_cloud_only(path: str | Path) -> bool:
    try:
        st = os.stat(path)
        return bool(getattr(st, "st_file_attributes", 0) & _CLOUD_ONLY
                    or sys.platform == "darwin" and st.st_flags & _ICLOUD_ONLY)
    except OSError:
        return False


def _hash(path: str | Path) -> str:
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


class Vault:
    def __init__(self, root: str | Path, max_bytes: int = 20 * GB, reserve: int = 5 * GB):
        self.root = Path(root)
        self.blobs = self.root / "copies"
        self.blobs.mkdir(parents=True, exist_ok=True)
        self.max_bytes, self.reserve = max_bytes, reserve
        self.frozen = False
        self._lock = threading.RLock()
        self._open(self.root / "index.db")
        self._used = sum(s for _, s in self._db.execute("SELECT DISTINCT sha, size FROM v"))

    def _open(self, db: str | Path) -> None:
        self._db = sqlite3.connect(db, check_same_thread=False)
        self._db.execute("CREATE TABLE IF NOT EXISTS v(path TEXT, sha TEXT, size INT, mtime INT, ts REAL)")
        self._db.execute("CREATE INDEX IF NOT EXISTS i ON v(path, ts)")
        self._db.execute("CREATE TABLE IF NOT EXISTS gone(path TEXT PRIMARY KEY, ts REAL)")
        self._db.commit()

    @classmethod
    def from_service(cls, root: str | Path) -> "Vault":
        """Copies gardées par le service Windows, en lecture seule (même journal que service/src/vault.rs)."""
        v = cls.__new__(cls)
        v.root = Path(root)
        v.blobs, v.frozen, v._used, v._lock = v.root / "copies", True, 0, threading.RLock()
        v._open(":memory:")
        with open(v.root / "index.jsonl", encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    r = json.loads(line)
                    op, path = r["op"], r["path"]
                    if op == "copie":
                        v._db.execute("INSERT INTO v VALUES(?,?,?,?,?)", (path, r["sha"], r["size"], r["mtime"], r["ts"]))
                    elif op == "oublie":
                        v._db.execute("DELETE FROM v WHERE path=? AND ts=?", (path, r["ts"]))
                    elif op == "parti":
                        v._db.execute("INSERT OR REPLACE INTO gone VALUES(?,?)", (path, r["ts"]))
                    if op in ("copie", "revenu"):
                        v._db.execute("DELETE FROM gone WHERE path=?", (path,))
                except (ValueError, KeyError):
                    continue  # dernière ligne en cours d'écriture
        return v

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _blob(self, sha: str) -> Path:
        return self.blobs / sha[:2] / sha

    def stats(self) -> tuple[int, int]:
        """(fichiers protégés, octets occupés)."""
        with self._lock:
            return self._db.execute("SELECT COUNT(DISTINCT path) FROM v").fetchone()[0], self._used

    def current(self, path: str) -> Optional[tuple[int, int]]:
        """(taille, date) de la dernière version gardée."""
        with self._lock:
            return self._db.execute("SELECT size, mtime FROM v WHERE path=? ORDER BY ts DESC LIMIT 1",
                                    (path,)).fetchone()

    def paths(self) -> list[str]:
        with self._lock:
            return [r[0] for r in self._db.execute("SELECT DISTINCT path FROM v")]

    def has(self, path: str) -> bool:
        with self._lock:
            return self._db.execute("SELECT 1 FROM v WHERE path=? LIMIT 1", (path,)).fetchone() is not None

    # ------------------------------------------------------------ alimentation
    def add(self, path: str, expect: Optional[tuple[int, int]] = None) -> str:
        """Copie la version actuelle. ``expect`` = (taille, date) au moment du verdict : si le
        fichier a changé depuis, ce n'est plus le contenu qui a été jugé sain."""
        with self._lock:
            if self.frozen:
                return "gelé"
            try:
                st = os.stat(path)
                if not stat.S_ISREG(st.st_mode) or is_cloud_only(path):
                    return "ignoré"
                now = (st.st_size, st.st_mtime_ns)
                if expect is not None and now != expect:
                    return "modifié entre-temps"
                if self.current(path) == now:
                    self._db.execute("DELETE FROM gone WHERE path=?", (path,))
                    return "à jour"
                if st.st_size > MAX_FILE:
                    return "trop gros"
                if not self._make_room(st.st_size):
                    return "plein"
                tmp = self.blobs / f"tmp-{threading.get_ident()}"
                shutil.copyfile(path, tmp)
                after = os.stat(path)
                if (after.st_size, after.st_mtime_ns) != now or tmp.stat().st_size != st.st_size:
                    tmp.unlink()
                    return "modifié entre-temps"
                sha = _hash(tmp)
                blob = self._blob(sha)
                if blob.exists():
                    tmp.unlink()
                else:
                    blob.parent.mkdir(exist_ok=True)
                    os.replace(tmp, blob)
                if not self._db.execute("SELECT 1 FROM v WHERE sha=? LIMIT 1", (sha,)).fetchone():
                    self._used += st.st_size
                self._db.execute("INSERT INTO v VALUES(?,?,?,?,?)", (path, sha, *now, time.time()))
                self._db.execute("DELETE FROM gone WHERE path=?", (path,))
                self._prune(path)
                self._db.commit()
                return "copié"
            except OSError:
                return "illisible"

    def mark_gone(self, path: str) -> None:
        with self._lock:
            if self.has(path):
                self._db.execute("INSERT OR IGNORE INTO gone VALUES(?,?)", (path, time.time()))
                self._db.commit()

    def _prune(self, path: str) -> None:
        """Garde les 2 dernières versions, plus la dernière d'avant-hier : une attaque
        non détectée qui réécrit plusieurs fois un fichier ne peut pas chasser la bonne."""
        rows = self._db.execute("SELECT rowid, sha, ts FROM v WHERE path=? ORDER BY ts DESC", (path,)).fetchall()
        keep = {r[0] for r in rows[:2]} | {r[0] for r in [r for r in rows if r[2] < time.time() - DAY][:1]}
        for rowid, sha, _ in rows:
            if rowid not in keep:
                self._drop(rowid, sha)

    def _drop(self, rowid: int, sha: str) -> None:
        size = self._db.execute("SELECT size FROM v WHERE rowid=?", (rowid,)).fetchone()[0]
        self._db.execute("DELETE FROM v WHERE rowid=?", (rowid,))
        if not self._db.execute("SELECT 1 FROM v WHERE sha=? LIMIT 1", (sha,)).fetchone():
            self._blob(sha).unlink(missing_ok=True)
            self._used -= size

    def _room(self) -> int:
        return min(self.max_bytes - self._used, shutil.disk_usage(self.root).free - self.reserve)

    def _make_room(self, need: int) -> bool:
        if self._room() >= need:
            return True
        # Seuls les fichiers supprimés depuis longtemps cèdent leur place.
        for path, _ in self._db.execute("SELECT path, ts FROM gone WHERE ts < ? ORDER BY ts",
                                        (time.time() - GONE_KEPT,)).fetchall():
            for rowid, sha in self._db.execute("SELECT rowid, sha FROM v WHERE path=?", (path,)).fetchall():
                self._drop(rowid, sha)
            self._db.execute("DELETE FROM gone WHERE path=?", (path,))
            if self._room() >= need:
                return True
        return False

    # ------------------------------------------------------------ récupération
    def damaged(self, before: float, progress: Callable[[int, int], object] = lambda i, n: None) -> list[tuple[str, str]]:
        """(chemin, empreinte de la bonne version) des fichiers disparus ou modifiés depuis ``before``."""
        with self._lock:
            rows = self._db.execute("SELECT path, sha, size, ts FROM v ORDER BY path, ts DESC").fetchall()
            gone = dict(self._db.execute("SELECT path, ts FROM gone"))
        best: dict[str, tuple[str, int]] = {}
        oldest: dict[str, tuple[str, int]] = {}
        for path, sha, size, ts in rows:
            if ts <= before:
                best.setdefault(path, (sha, size))
            oldest[path] = (sha, size)
        out = []
        for i, path in enumerate(oldest):
            progress(i + 1, len(oldest))
            sha, size = best.get(path, oldest[path])
            if gone.get(path, before) < before - GONE_KEPT:
                continue  # supprimé bien avant l'attaque
            try:
                if os.path.getsize(path) == size and _hash(path) == sha:
                    continue
            except OSError:
                pass
            out.append((path, sha))
        return out

    def restore(self, items: list[tuple[str, str]], dest: str | Path,
                progress: Callable[[int, int], object] = lambda i, n: None) -> tuple[int, list[str]]:
        """Recopie dans ``dest`` sans jamais rien écraser. Retourne (réussis, échecs)."""
        dest = Path(dest)
        ok, failed = 0, []
        for i, (path, sha) in enumerate(items):
            progress(i + 1, len(items))
            drive, tail = os.path.splitdrive(path)
            target = dest / (drive.strip("\\/:").replace("\\", "_") or "disque") / tail.lstrip("\\/")
            try:
                blob = self._blob(sha)
                if _hash(blob) != sha:
                    raise OSError("copie abîmée")
                target.parent.mkdir(parents=True, exist_ok=True)
                n, free = 1, target
                while free.exists():
                    n += 1
                    free = target.with_stem(f"{target.stem} ({n})")
                shutil.copyfile(blob, free)
                ok += 1
            except OSError:
                failed.append(path)
        return ok, failed
