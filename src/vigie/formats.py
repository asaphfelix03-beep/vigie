"""Contrôles de structure propres à chaque format.

Un chiffrement partiel qui épargne l'en-tête et la fin d'un fichier trompe les
contrôles de surface, mais il casse les renvois internes : table des objets d'un
PDF, table d'allocation d'un document Office 97-2003, chaîne de blocs d'un GIF...
Ces contrôles sont déterministes et n'utilisent aucune statistique d'entropie.
Les valeurs lues viennent de fichiers non fiables : toute taille est bornée.

Chaque fonction renvoie True (cohérent), False (cassé) ou None (non vérifiable).
"""

from __future__ import annotations

import bz2
import gzip
import lzma
import re
import struct
import zipfile
import zlib
from contextlib import closing
from typing import Optional

import numpy as np

_FREESECT, _FATSECT, _SPECIAL = 0xFFFFFFFF, 0xFFFFFFFD, 0xFFFFFFFA
INNER_SAMPLE = 64 * 1024
INNER_ENTRIES = 12
EXPAND_MAX = 256 << 20  # au-delà, le contenu décompressé n'est plus vérifié
ZIP_METHODS = (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2)
PDF_STREAMS, PDF_STREAM_READ = 16, 512 * 1024
TAR_MEMBERS = 4096


def jpeg_stuffed(block: bytes) -> bool:
    """Vrai si le bloc respecte la règle JPEG : dans les données d'image, FF n'est suivi que
    de 00 ou d'un marqueur RST. Un bloc aléatoire de 4 Kio la viole ~15 fois."""
    a = np.frombuffer(block, dtype=np.uint8)
    nxt = a[1:][a[:-1] == 0xFF]
    bad = int(((nxt != 0) & (nxt != 0xFF) & ((nxt < 0xD0) | (nxt > 0xD7))).sum())
    return bad * 256 / max(len(a), 1) < 0.35


def gif_ok(data: bytes) -> Optional[bool]:
    """Suit la chaîne de sous-blocs d'un GIF jusqu'à sa marque de fin."""
    def table(flags: int) -> int:
        return 3 << ((flags & 7) + 1) if flags & 0x80 else 0

    n = len(data)
    if n < 13:
        return False
    pos = 13 + table(data[10])
    images = 0
    while pos < n:
        kind = data[pos]
        if kind == 0x3B:
            return True
        if kind == 0x21:
            pos += 2
        elif kind == 0x2C and pos + 10 < n:
            pos += 10 + table(data[pos + 9]) + 1  # descripteur, palette, taille de code LZW
            images += 1
        elif kind == 0 and images:
            pos += 1  # octets de bourrage tolérés par les lecteurs
            continue
        else:
            return False
        while pos < n and data[pos]:
            pos += data[pos] + 1
        pos += 1
    # La chaîne dépasse la fin : fichier tronqué, sauf si la marque de fin est bien là.
    return False if data.rstrip(b"\0")[-1:] == b"\x3b" else None


def ole_ok(path: str, size: int) -> Optional[bool]:
    """Vérifie la table d'allocation et la racine d'un document Office 97-2003 (MS-CFB)."""
    with open(path, "rb") as f:
        head = f.read(512)
        if len(head) < 512:
            return False
        shift = struct.unpack_from("<H", head, 30)[0]
        if shift not in (9, 12):
            return False
        sect = 1 << shift
        n_sect = size // sect

        def read(i: int) -> bytes:
            f.seek((i + 1) << shift)
            return f.read(sect)

        root = read(struct.unpack_from("<I", head, 48)[0]) if struct.unpack_from("<I", head, 48)[0] < n_sect else b""
        if len(root) < 128 or root[66] != 5:  # la première entrée est toujours la racine
            return False
        checked = 0
        for sid in struct.unpack_from("<109I", head, 76):
            if sid >= _SPECIAL:
                continue
            if sid >= n_sect:
                return False
            raw = read(sid)
            ids = np.frombuffer(raw[: len(raw) // 4 * 4], dtype="<u4")
            if ids.size and ((ids <= n_sect) | (ids >= _SPECIAL)).mean() < 0.9:
                return False
            checked += 1
    return True if checked else None


_XREF_ENTRY = re.compile(rb"(\d{10}) \d{5} n")
_OBJ = re.compile(rb"\s*\d+\s+\d+\s+obj")


def _unpredict(raw: bytes, width: int) -> bytes:
    """Annule les filtres PNG 0 à 2, les seuls employés en pratique pour les tables PDF."""
    out, prev = bytearray(), np.zeros(width, dtype=np.uint8)
    for i in range(0, len(raw) - width, width + 1):
        row = np.frombuffer(raw, dtype=np.uint8, count=width, offset=i + 1)
        kind = raw[i]
        if kind == 2:
            row = row + prev
        elif kind == 1:
            row = np.cumsum(row, dtype=np.uint8)
        elif kind != 0:
            return b""
        out += row.tobytes()
        prev = row
    return bytes(out)


def _xref_stream(sec: bytes) -> Optional[list[int]]:
    start = sec.find(b"stream")
    dic = sec[: max(start, 0)]
    w = re.search(rb"/W\s*\[\s*(\d+)\s+(\d+)\s+(\d+)", dic)
    if start < 0 or not w:
        return None
    body = sec[start + 6 :].lstrip(b"\r\n")
    if b"/FlateDecode" not in dic:
        return None
    raw = zlib.decompressobj().decompress(body, 4 << 20)  # zlib.error => structure cassée
    w0, w1, w2 = (min(int(x), 8) for x in w.groups())
    width = w0 + w1 + w2
    pred = re.search(rb"/Predictor\s+(\d+)", dic)
    if pred and int(pred[1]) >= 10:
        raw = _unpredict(raw, width)
    if not width or not raw:
        return None
    rows = (raw[i : i + width] for i in range(0, len(raw) - width + 1, width))
    return [int.from_bytes(r[w0 : w0 + w1], "big") for r in rows
            if (int.from_bytes(r[:w0], "big") if w0 else 1) == 1]


def _pdf_stream_ok(f, start: int, end: int) -> bool:
    f.seek(start)
    raw = f.read(min(end - start, PDF_STREAM_READ))
    at = raw.find(b"stream")
    if not _OBJ.match(raw) or at < 0 or not re.search(rb"/Filter\s*\[?\s*/FlateDecode\b", raw[:at]):
        return True  # rien à vérifier ici ; les en-têtes d'objet sont contrôlés à part
    body = raw[at + 6 :]
    body = body[2:] if body[:2] == b"\r\n" else body[1:]
    try:
        zlib.decompressobj().decompress(body, 4 << 20)
    except zlib.error:
        return False
    return True


def pdf_ok(path: str, tail: bytes, size: int) -> Optional[bool]:
    """Chaque entrée de la table des objets doit pointer sur « N G obj »."""
    refs = re.findall(rb"startxref\s+(\d{1,12})", tail)
    if not refs:
        return None
    offsets: list[int] = []
    locked = False
    todo, seen = [int(refs[-1])], set()
    with open(path, "rb") as f:
        while todo and len(seen) < 8:
            pos = todo.pop()
            if pos in seen or pos >= size:
                continue
            seen.add(pos)
            f.seek(pos)
            sec = f.read(1 << 20)
            if sec.lstrip()[:4] == b"xref":
                end = sec.find(b"trailer")
                offsets += [int(x) for x in _XREF_ENTRY.findall(sec[:end] if end > 0 else sec)]
                dic = sec[end : end + 2048] if end > 0 else b""
            elif _OBJ.match(sec):
                try:
                    found = _xref_stream(sec)
                except zlib.error:
                    return False
                if found is None:
                    continue
                offsets += found
                dic = sec[: sec.find(b"stream")]
            else:
                continue
            todo += [int(x) for x in re.findall(rb"/(?:Prev|XRefStm)\s+(\d{1,12})", dic)]
            locked = locked or b"/Encrypt" in dic
        offsets = sorted({o for o in offsets if 0 < o < size})
        if len(offsets) < 3:
            return None
        picks = offsets[:: max(1, len(offsets) // 96)]
        good = 0
        for o in picks:
            f.seek(o)
            good += bool(_OBJ.match(f.read(32)))
        # Les plus gros objets portent l'essentiel du contenu : leurs flux doivent se décompresser.
        spans = sorted(zip(offsets, offsets[1:] + [size]), key=lambda ab: ab[0] - ab[1])[:PDF_STREAMS]
        if not locked and good and not all(_pdf_stream_ok(f, a, b) for a, b in spans):
            return False
    ratio = good / len(picks)
    if ratio < 0.1:
        return None  # table entièrement décalée : défaut courant des vrais PDF, pas un chiffrement partiel
    return ratio >= 0.95


# ---------------------------------------------------------------------------
# Contenu des archives
# ---------------------------------------------------------------------------
def drain(f, budget: int) -> Optional[int]:
    """Lit jusqu'au bout (donc vérifie le CRC final). Rend le budget restant, None s'il est épuisé."""
    while chunk := f.read(1 << 20):
        budget -= len(chunk)
        if budget < 0:
            return None
    return budget


def zip_ok(path: str) -> Optional[bool]:
    """CRC de chaque entrée lisible. Mot de passe ou méthode inconnue : non vérifiable, pas cassé."""
    budget, unknown = EXPAND_MAX, False
    with zipfile.ZipFile(path) as z:
        for i in z.infolist():
            if i.flag_bits & 1 or i.compress_type not in ZIP_METHODS:
                unknown = True
                continue
            try:
                with z.open(i) as f:
                    budget = drain(f, budget)
            except zipfile.BadZipFile:
                return False
            if budget is None:
                return None
    return None if unknown else True


def zlib_ok(path: str) -> Optional[bool]:
    """Décompression intégrale : vérifie la somme Adler-32 finale. Flux tronqué : cassé."""
    d, budget = zlib.decompressobj(), EXPAND_MAX
    with open(path, "rb") as f:
        while not d.eof:
            chunk = d.unconsumed_tail or f.read(1 << 16)
            if not chunk:
                return False
            budget -= len(d.decompress(chunk, 1 << 20))
            if budget < 0 and not d.eof:
                return None
    return True


# ---------------------------------------------------------------------------
# Tar
# ---------------------------------------------------------------------------
def _tar_field(raw: bytes) -> bytes:
    return raw.split(b"\0")[0].strip(b" ")


def tar_header_ok(h: bytes) -> bool:
    """Somme de contrôle d'un en-tête tar : octets non signés, ou signés (vieux outils)."""
    field = _tar_field(h[148:156])
    if len(h) < 512 or not re.fullmatch(rb"[0-7]+", field):
        return False
    rest = h[:148] + h[156:512]
    unsigned = sum(rest) + 8 * 32
    return int(field, 8) in (unsigned, unsigned - 256 * sum(b > 127 for b in rest))


def tar_size(h: bytes) -> Optional[int]:
    raw = h[124:136]
    if raw[0] == 0x80:  # GNU : taille binaire, gros-boutiste
        return int.from_bytes(raw[1:], "big")
    field = _tar_field(raw)
    if not field:
        return 0
    return int(field, 8) if re.fullmatch(rb"[0-7]+", field) else None


def tar_ok(path: str, size: int) -> Optional[bool]:
    """Chaque en-tête a sa somme de contrôle : un chiffrement partiel en casse au moins un."""
    off = 0
    with open(path, "rb") as f:
        for _ in range(TAR_MEMBERS):
            if off >= size:
                return off == size
            f.seek(off)
            h = f.read(512)
            if h == bytes(512):
                return True
            if len(h) < 512 or not tar_header_ok(h) or (n := tar_size(h)) is None:
                return False
            # Liens, dossiers et périphériques n'ont pas de données, comme dans tarfile.
            off += 512 + (0 if h[156] in b"123456" else -(-n // 512) * 512)
    return None


XZ_MAGIC = b"\xfd7zXZ\x00"


def _next_member(f, rest: bytes, xz: bool) -> Optional[bytes]:
    """Début du membre suivant, ou None si le fichier s'arrête là (mêmes règles que le moteur Rust).

    bzip2 : la suite est ignorée sauf si elle commence par « B ». xz : seul un bourrage de zéros (par
    multiples de 4) peut précéder un nouveau flux ; toute autre donnée est une erreur."""
    if not xz:
        rest = rest or f.read(1 << 16)
        return rest if rest[:1] == b"B" else None
    zeros = 0
    while True:
        stripped = rest.lstrip(b"\0")
        zeros += len(rest) - len(stripped)
        rest = stripped
        if rest:
            break
        rest = f.read(1 << 16)
        if not rest:
            if zeros % 4:
                raise lzma.LZMAError("bourrage xz incorrect")
            return None
    while len(rest) < len(XZ_MAGIC) and (more := f.read(1 << 16)):
        rest += more
    if zeros % 4 or not rest.startswith(XZ_MAGIC):
        raise lzma.LZMAError("données invalides après le flux xz")
    return rest


def decompressed(path: str, fmt: str, step: int = 1 << 20):
    """Contenu décompressé d'un fichier gzip, bzip2 ou xz, par morceaux d'au plus `step` octets.

    Membre après membre, comme le moteur Rust : bz2.open et lzma.open ignoreraient en silence un membre
    suivant abîmé, et donc un chiffrement qui épargne le premier."""
    if fmt == "gzip":
        with gzip.open(path, "rb") as f:
            while chunk := f.read(step):
                yield chunk
        return
    xz = fmt == "xz"
    new = (lambda: lzma.LZMADecompressor(lzma.FORMAT_XZ)) if xz else bz2.BZ2Decompressor
    with open(path, "rb") as f:
        d, data = new(), f.read(1 << 16)
        while True:
            if out := d.decompress(data, step):
                yield out
            if d.eof:
                data = _next_member(f, d.unused_data, xz)
                if data is None:
                    return
                d = new()
            elif d.needs_input:
                data = f.read(1 << 16)
                if not data:
                    raise EOFError("flux compressé tronqué")
            else:
                data = b""


def inner_samples(fmt: str, path: str) -> tuple[list[tuple[str, bytes]], bool]:
    """Débuts décompressés des fichiers contenus dans une archive, et présence d'un mot de passe.

    Seuls 64 Kio par entrée sont décompressés : une « bombe » de décompression reste sans effet."""
    if fmt == "zip":
        with zipfile.ZipFile(path) as z:
            infos = [i for i in z.infolist() if i.file_size >= 1024]
            locked = any(i.flag_bits & 1 for i in infos)
            infos = [i for i in infos if not i.flag_bits & 1 and i.compress_type in ZIP_METHODS]
            out = []
            for i in infos[:: max(1, -(-len(infos) // INNER_ENTRIES))]:
                with z.open(i) as f:
                    out.append((i.filename, f.read(INNER_SAMPLE)))
            return out, locked
    if fmt == "zlib":
        d, out = zlib.decompressobj(), b""
        with open(path, "rb") as f:
            while len(out) < INNER_SAMPLE and not d.eof and (chunk := d.unconsumed_tail or f.read(1 << 16)):
                out += d.decompress(chunk, INNER_SAMPLE - len(out))
        if len(out) < INNER_SAMPLE and not d.eof:
            raise EOFError("flux zlib tronqué")  # comme gzip.open
        return [("", out)], False
    if fmt not in ("gzip", "bzip2", "xz"):
        return [], False
    out = b""
    with closing(decompressed(path, fmt, 1 << 16)) as chunks:
        for chunk in chunks:
            out += chunk
            if len(out) >= INNER_SAMPLE:
                break
    return [("", out[:INNER_SAMPLE])], False
