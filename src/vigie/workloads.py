"""Charges de travail LÉGITIMES qui ressemblent à un ransomware.

Ce sont les sources classiques de faux positifs : elles écrivent beaucoup de
fichiers à haute entropie, renomment, suppriment. Un bon détecteur doit
rester silencieux sur chacune d'elles.
"""

from __future__ import annotations

import gzip
import io
import lzma
import os
import shutil
import sqlite3
import zipfile
import zlib
from pathlib import Path
from typing import Callable, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from PIL import Image

from .events import FileEvent
from .sandbox import iter_sandbox_files, require_sandbox
from .simulator import Clock

Emit = Callable[[FileEvent], object]


class _Ctx:
    def __init__(self, root: Path, on_event: Optional[Emit], clock: Optional[Clock], process: str):
        self.root, self.clock, self.process = root, clock or Clock(), process
        self.on_event = on_event or (lambda e: None)
        self.pid = os.getpid()

    def emit(self, op: str, path: Path, dest: Optional[Path] = None) -> None:
        self.on_event(FileEvent(self.clock.now(), op, str(path), self.pid, self.process,
                                str(dest) if dest else None))
        if hasattr(self.clock, "tick"):
            self.clock.tick()

    def files(self, *exts: str) -> list[Path]:
        return [p for p in iter_sandbox_files(self.root) if not exts or p.suffix.lower().lstrip(".") in exts]


def zip_backup(c: _Ctx) -> None:
    """Sauvegarde : tout Documents dans une archive ZIP unique."""
    out = c.root / "Archives" / "sauvegarde-documents.zip"
    out.parent.mkdir(exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for p in c.files():
            if "Documents" in p.parts:
                c.emit("read", p)
                z.write(p, p.relative_to(c.root))
    c.emit("write", out)


def gzip_rotate(c: _Ctx) -> None:
    """Rotation de journaux (logrotate) : compresse chaque fichier texte puis
    supprime l'original. Écriture de masse à haute entropie + suppressions :
    le cas de faux positif le plus difficile."""
    for p in c.files("log", "txt", "csv", "json"):
        c.emit("read", p)
        dest = p.with_name(p.name + ".gz")
        dest.write_bytes(gzip.compress(p.read_bytes()))
        c.emit("write", dest)
        p.unlink()
        c.emit("delete", p)


def xz_archive_each(c: _Ctx) -> None:
    """Archivage individuel en .xz (outil d'archivage froid)."""
    for p in c.files("md", "html", "pdf"):
        c.emit("read", p)
        dest = p.with_name(p.name + ".xz")
        dest.write_bytes(lzma.compress(p.read_bytes()))
        c.emit("write", dest)
        p.unlink()
        c.emit("delete", p)


def office_resave(c: _Ctx) -> None:
    """Édition bureautique : chaque DOCX/XLSX/PPTX est réécrit sur place."""
    for p in c.files("docx", "xlsx", "pptx"):
        c.emit("read", p)
        src = zipfile.ZipFile(io.BytesIO(p.read_bytes()))
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for item in src.infolist():
                data = src.read(item)
                if item.filename.endswith(".xml"):
                    data = data.replace(b"</doc>", b"<p>revision</p></doc>")
                z.writestr(item, data)
        p.write_bytes(buf.getvalue())
        c.emit("write", p)


def photo_export(c: _Ctx) -> None:
    """Export photo : chaque image ré-encodée en JPEG dans Export/."""
    out = c.root / "Export"
    out.mkdir(exist_ok=True)
    for p in c.files("jpg", "png", "bmp"):
        c.emit("read", p)
        dest = out / (p.stem + "_web.jpg")
        Image.open(p).convert("RGB").save(dest, "JPEG", quality=80)
        c.emit("create", dest)
        c.emit("write", dest)


def bulk_copy(c: _Ctx) -> None:
    """Copie de sauvegarde de tout le bac à sable."""
    out = c.root / "Copie"
    for p in c.files():
        dest = out / p.relative_to(c.root)
        dest.parent.mkdir(parents=True, exist_ok=True)
        c.emit("read", p)
        shutil.copyfile(p, dest)
        c.emit("write", dest)


def bulk_rename(c: _Ctx) -> None:
    """Renommage en masse de photos (gestionnaire de photothèque)."""
    for i, p in enumerate(c.files("jpg", "png")):
        dest = p.with_name(f"IMG_{i:05d}{p.suffix.lower()}")
        os.replace(p, dest)
        c.emit("rename", p, dest)


def sqlite_updates(c: _Ctx) -> None:
    """Application métier : nombreuses écritures dans des bases SQLite."""
    for p in c.files("db"):
        for _ in range(20):
            con = sqlite3.connect(p)
            con.execute("UPDATE clients SET solde = solde * 1.01")
            con.commit()
            con.close()
            c.emit("write", p)


def cache_rewrite(c: _Ctx) -> None:
    """Application qui réécrit ses caches binaires compressés, sans en-tête connu."""
    for p in c.files("dat"):
        c.emit("read", p)
        p.write_bytes(zlib.compress(zlib.decompress(p.read_bytes())[::-1]))
        c.emit("write", p)


def legit_encrypt_one(c: _Ctx) -> None:
    """Chiffrement volontaire d'UN fichier par l'utilisateur (coffre-fort)."""
    files = c.files("zip") or c.files()
    if not files:
        return
    p = files[0]
    c.emit("read", p)
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    dest = p.with_name(p.name + ".enc")
    dest.write_bytes(nonce + AESGCM(key).encrypt(nonce, p.read_bytes(), None))
    c.emit("write", dest)


WORKLOADS: dict[str, tuple[Callable[[_Ctx], None], str]] = {
    "zip_backup": (zip_backup, "7zFM.exe"),
    "gzip_rotate": (gzip_rotate, "logrotate.exe"),
    "xz_archive_each": (xz_archive_each, "xz.exe"),
    "office_resave": (office_resave, "WINWORD.EXE"),
    "photo_export": (photo_export, "Lightroom.exe"),
    "bulk_copy": (bulk_copy, "robocopy.exe"),
    "bulk_rename": (bulk_rename, "Photos.exe"),
    "sqlite_updates": (sqlite_updates, "erp.exe"),
    "cache_rewrite": (cache_rewrite, "chrome.exe"),
    "legit_encrypt_one": (legit_encrypt_one, "VeraCrypt.exe"),
}


def run_workload(name: str, sandbox: str | Path, on_event: Optional[Emit] = None,
                 clock: Optional[Clock] = None) -> None:
    fn, proc = WORKLOADS[name]
    fn(_Ctx(require_sandbox(sandbox), on_event, clock, proc))
