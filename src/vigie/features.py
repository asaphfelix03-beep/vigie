"""Analyse de contenu d'un fichier : ce qui distingue un fichier chiffré
d'un fichier simplement compressé, même quand le chiffrement est partiel.

Trois familles de signaux, chacune répondant à une limite des détecteurs actuels :

1. **Entropie par blocs** (et non globale). Un chiffrement intermittent
   (LockBit, BlackCat, Play...) ne chiffre qu'une fraction du fichier : l'entropie
   globale monte peu, mais certains blocs deviennent indiscernables de l'aléatoire.
   L'écart-type et la fraction de blocs « uniformes » capturent ce motif bimodal.

2. **Test du chi² d'uniformité des octets.** Une sortie de chiffrement est
   statistiquement uniforme ; une sortie de compression (deflate, JPEG...) a une
   entropie proche de 8 bits/octet mais reste mesurablement non uniforme. C'est
   le levier qui réduit les faux positifs dus à la compression (cf. HEDGE, Casino
   et al., IEEE TIFS 2019).

3. **Intégrité structurelle du format.** L'en-tête (« magic ») correspond-il à
   l'extension ? La fin de fichier attendue est-elle présente (EOCD d'un ZIP,
   IEND d'un PNG, %%EOF d'un PDF) ? Les sommes de contrôle internes sont-elles
   valides (CRC des entrées ZIP / gzip / chunks PNG) ? Un ransomware qui épargne
   l'en-tête pour tromper la détection casse quand même la cohérence interne.
   Ce signal est indépendant de l'entropie : il résiste aussi à l'encodage Base64
   du chiffré, qui abaisse l'entropie vers 6 bits/octet.
"""

from __future__ import annotations

import bz2
import lzma
import math
import os
import struct
import zipfile
import zlib
from contextlib import closing
from dataclasses import asdict, dataclass, field
from typing import Optional

import numpy as np

from . import formats

BLOCK_SIZE = 4096
N_BLOCKS = 32
# Un bloc aléatoire de 4 Kio a une entropie empirique ~7,955 bits/octet
# (biais d'estimation ≈ 255 / (2·4096·ln2)). 7,8 laisse une marge.
HIGH_ENTROPY_BLOCK = 7.8
# chi² à 255 degrés de liberté : moyenne 255, écart-type ~22,6.
# 330 ≈ quantile 0,999 : au-dessus, le bloc n'est pas uniforme.
UNIFORM_CHI2_MAX = 330.0
DEEP_VALIDATION_MAX = 16 * 1024 * 1024
TAIL_WINDOW = 65536 + 22  # taille max d'un commentaire ZIP + EOCD

_B64 = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\r\n")
_B64_MASK = np.zeros(256, dtype=bool)
_B64_MASK[list(_B64)] = True
_PRINTABLE_MASK = np.zeros(256, dtype=bool)
_PRINTABLE_MASK[list(range(32, 127)) + [9, 10, 13]] = True
_PRINTABLE_MASK[0xC2:0xF5] = True  # octets de tête UTF-8 (texte accentué)
_PRINTABLE_MASK[0x80:0xC0] = True  # octets de continuation UTF-8

# (format, décalage, signature)
SIGNATURES: list[tuple[str, int, bytes]] = [
    ("tar", 257, b"ustar"),  # en premier : un nom de fichier commençant par « BM » n'est pas un BMP
    ("zip", 0, b"PK\x03\x04"),
    ("zip", 0, b"PK\x05\x06"),
    ("gzip", 0, b"\x1f\x8b\x08"),
    ("7z", 0, b"7z\xbc\xaf\x27\x1c"),
    ("bzip2", 0, b"BZh"),
    ("xz", 0, b"\xfd7zXZ\x00"),
    ("zstd", 0, b"\x28\xb5\x2f\xfd"),
    ("rar", 0, b"Rar!\x1a\x07"),
    ("png", 0, b"\x89PNG\r\n\x1a\n"),
    ("jpeg", 0, b"\xff\xd8\xff"),
    ("gif", 0, b"GIF8"),
    ("webp", 8, b"WEBP"),
    ("mp4", 4, b"ftyp"),
    ("mp3", 0, b"ID3"),
    ("pdf", 0, b"%PDF-"),
    ("ole", 0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"),
    ("rtf", 0, b"{\\rtf"),
    ("sqlite", 0, b"SQLite format 3\x00"),
    ("pe", 0, b"MZ"),
    ("elf", 0, b"\x7fELF"),
    ("bmp", 0, b"BM"),
    ("mp3", 0, b"\xff\xfb"),
    ("mp3", 0, b"\xff\xf3"),
    ("mp4", 4, b"moov"),
    ("mp4", 4, b"mdat"),
    ("mp4", 4, b"wide"),
    # Reconnus pour ne pas passer pour des données inconnues, sans contrôle de structure.
    ("riff", 0, b"RIFF"),
    ("matroska", 0, b"\x1a\x45\xdf\xa3"),
    ("ogg", 0, b"OggS"),
    ("flac", 0, b"fLaC"),
    ("asf", 0, b"\x30\x26\xb2\x75\x8e\x66\xcf\x11"),
    ("cab", 0, b"MSCF"),
    ("swf", 0, b"CWS"),
    ("woff", 0, b"wOFF"),
    ("woff2", 0, b"wOF2"),
    ("tiff", 0, b"II*\x00"),
    ("tiff", 0, b"MM\x00*"),
    ("psd", 0, b"8BPS"),
    # Excel 2 à 5, avant le format OLE
    *(("biff", 0, sig) for sig in (b"\x09\x00\x04\x00", b"\x09\x02\x06\x00", b"\x09\x04\x06\x00",
                                   b"\x09\x08\x08\x00", b"\x09\x08\x10\x00")),
    ("keepass", 0, b"\x03\xd9\xa2\x9a"),
    ("msdelta", 4, b"PA30"),  # correctif différentiel de Windows (WinSxS), compressé
]

_UTF16_BOM = (b"\xff\xfe", b"\xfe\xff")

# Formats dont le contenu est légitimement à haute entropie.
HIGH_ENTROPY_FORMATS = frozenset(
    {"zip", "gzip", "zlib", "7z", "bzip2", "xz", "zstd", "rar", "png", "jpeg", "gif", "webp", "mp4", "mp3", "pdf"}
)

_TEXT_EXT = (
    "txt csv tsv json xml html htm md log ini cfg conf yaml yml py js c h cpp java cs go rs "
    "sql ps1 bat sh tex rst svg"
).split()
EXT_TO_FORMAT: dict[str, str] = {e: "text" for e in _TEXT_EXT}
EXT_TO_FORMAT.update(
    {
        **dict.fromkeys(["docx", "xlsx", "pptx", "odt", "ods", "odp", "zip", "jar", "apk", "epub"], "zip"),
        **dict.fromkeys(["gz", "tgz"], "gzip"),
        "7z": "7z",
        "bz2": "bzip2",
        "xz": "xz",
        "zst": "zstd",
        "rar": "rar",
        "png": "png",
        **dict.fromkeys(["jpg", "jpeg"], "jpeg"),
        "gif": "gif",
        "webp": "webp",
        **dict.fromkeys(["mp4", "m4a", "mov"], "mp4"),
        "mp3": "mp3",
        "pdf": "pdf",
        **dict.fromkeys(["doc", "xls", "ppt", "msg"], "ole"),
        "rtf": "rtf",
        **dict.fromkeys(["sqlite", "sqlite3"], "sqlite"),
        **dict.fromkeys(["exe", "dll", "sys"], "pe"),
        "bmp": "bmp",
    }
)

FEATURE_NAMES: list[str] = [
    "sampled_entropy",
    "head_entropy",
    "tail_entropy",
    "block_entropy_mean",
    "block_entropy_std",
    "block_entropy_min",
    "frac_high_blocks",
    "frac_uniform_blocks",
    "log_chi2",
    "printable_ratio",
    "base64_ratio",
    "magic_known",
    "magic_matches_ext",
    "legit_high_entropy_format",
    "structure_ok",
    "deep_valid",
    "size_log",
    "has_baseline",
    "delta_entropy",
    "magic_lost",
    "format_shift",
    "structure_lost",
    "ext_changed",
    "uniform_anomaly",
    "delta_uniform",
    "delta_base64",
    "inner_random",
    "inner_locked",
]

# Formats dont la charge utile n'est jamais statistiquement uniforme : un bloc
# « aléatoire » au milieu d'un texte trahit un chiffrement partiel, même si l'en-tête
# et la fin du fichier sont intacts. Les documents Office anciens, exécutables et MP3 n'en
# font PAS partie : sur de vrais fichiers, ils embarquent images et données compressées.
NON_UNIFORM_FORMATS = frozenset({"jpeg", "text", "bmp", "sqlite", "rtf"})
# Formats dont une structure vérifiée suffit à expliquer des blocs très compressés.
CONTAINER_FORMATS = HIGH_ENTROPY_FORMATS | {"ole"}
# Formats dont le contrôle (CRC, chaînage) porte sur la totalité du contenu.
SELF_CHECKED_FORMATS = frozenset({"zip", "gzip", "zlib", "bzip2", "xz", "png", "gif", "jpeg"})


@dataclass
class ContentProfile:
    """Empreinte de contenu d'un fichier à un instant donné."""

    path: str
    size: int
    ext: str
    magic_format: str  # format reconnu par signature, 'text' ou 'unknown'
    expected_format: Optional[str]  # format attendu d'après l'extension
    sampled_entropy: float
    head_entropy: float
    tail_entropy: float
    block_entropies: list[float] = field(default_factory=list)
    block_chi2: list[float] = field(default_factory=list)
    # Bloc indiscernable de l'aléatoire ET qui n'est pas du flux d'image JPEG.
    block_uniform: list[bool] = field(default_factory=list)
    log_chi2: float = 0.0
    printable_ratio: float = 0.0
    base64_ratio: float = 0.0
    structure_ok: float = 0.5  # 1 = cohérent, 0 = cassé, 0.5 = non vérifiable
    deep_valid: float = 0.5
    inner_random: float = 0.0  # part des fichiers d'une archive au contenu aléatoire
    inner_locked: bool = False  # archive protégée par mot de passe

    # --- dérivés -----------------------------------------------------------
    @property
    def magic_known(self) -> bool:
        return self.magic_format not in ("unknown",)

    @property
    def legit_high_entropy(self) -> bool:
        return self.magic_format in CONTAINER_FORMATS

    @property
    def frac_high_blocks(self) -> float:
        if not self.block_entropies:
            return 0.0
        return float(np.mean([e >= HIGH_ENTROPY_BLOCK for e in self.block_entropies]))

    @property
    def frac_uniform_blocks(self) -> float:
        return float(np.mean(self.block_uniform)) if self.block_uniform else 0.0

    def magic_matches_ext(self) -> float:
        if self.expected_format is None:
            return 0.5
        return 1.0 if self.magic_format == self.expected_format else 0.0

    def to_dict(self) -> dict:
        d = asdict(self)
        d.update(
            magic_known=self.magic_known,
            frac_high_blocks=self.frac_high_blocks,
            frac_uniform_blocks=self.frac_uniform_blocks,
        )
        return d


# ---------------------------------------------------------------------------
# Statistiques élémentaires
# ---------------------------------------------------------------------------
def _counts(data: bytes) -> np.ndarray:
    return np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)


def shannon_entropy(data: bytes) -> float:
    """Entropie de Shannon en bits par octet (0 à 8)."""
    if not data:
        return 0.0
    c = _counts(data)
    p = c[c > 0] / len(data)
    return float(-(p * np.log2(p)).sum())


def chi2_uniform(data: bytes) -> float:
    """Statistique du chi² des fréquences d'octets contre la loi uniforme."""
    if not data:
        return 0.0
    c = _counts(data).astype(np.float64)
    e = len(data) / 256.0
    return float(((c - e) ** 2 / e).sum())


def _uniform(block: bytes, entropy: float, chi2: float) -> bool:
    # L'entropie mesurée baisse mécaniquement sur un bloc court : seuil ajusté à sa longueur.
    floor = min(HIGH_ENTROPY_BLOCK, 7.9 - 184 / max(len(block), 1))
    return entropy >= floor and chi2 <= UNIFORM_CHI2_MAX and not formats.jpeg_stuffed(block)


def ext_of(path: str) -> str:
    return os.path.splitext(path)[1].lower().lstrip(".")


def detect_magic(head: bytes) -> str:
    for name, off, sig in SIGNATURES:
        if head[off : off + len(sig)] == sig:
            return name
    # Flux zlib brut : en-tête valide, et le début se décompresse sans erreur.
    if len(head) > 1 and head[0] == 0x78 and (head[0] << 8 | head[1]) % 31 == 0:
        try:
            zlib.decompressobj().decompress(head[:4096])
            return "zlib"
        except zlib.error:
            pass
    if head[:2] in _UTF16_BOM:
        return "text"
    if b"%PDF-" in head[:1024]:  # la norme PDF tolère un préfixe
        return "pdf"
    if head:
        arr = np.frombuffer(head[:4096], dtype=np.uint8)
        if _PRINTABLE_MASK[arr].mean() >= 0.95:
            return "text"
    return "unknown"


# ---------------------------------------------------------------------------
# Échantillonnage
# ---------------------------------------------------------------------------
def _read_samples(f, size: int) -> tuple[list[bytes], bytes, bytes]:
    """Lit N blocs répartis sur le fichier + la fenêtre de fin."""
    if size <= N_BLOCKS * BLOCK_SIZE:
        data = f.read()
        blocks = [data[i : i + BLOCK_SIZE] for i in range(0, len(data), BLOCK_SIZE)]
        tail = data[-TAIL_WINDOW:]
        return blocks, data[:BLOCK_SIZE], tail
    # Un bloc tiré au hasard dans chacune des N tranches, aligné sur 4 Kio comme les
    # écritures disque. Le tirage ne dépend que de la taille : avant/après restent comparables,
    # et un chiffrement périodique ne peut pas tomber toujours entre deux mesures.
    edges = np.linspace(0, size // BLOCK_SIZE, N_BLOCKS + 1).astype(np.int64)
    offsets = np.random.default_rng(size).integers(edges[:-1], np.maximum(edges[1:], edges[:-1] + 1)) * BLOCK_SIZE
    offsets[0] = 0
    blocks = []
    for off in offsets:
        f.seek(int(off))
        blocks.append(f.read(BLOCK_SIZE))
    f.seek(max(0, size - TAIL_WINDOW))
    tail = f.read()
    return blocks, blocks[0], tail


# ---------------------------------------------------------------------------
# Validation structurelle
# ---------------------------------------------------------------------------
def _png_chunks_valid(path: str) -> bool:
    with open(path, "rb") as f:
        if f.read(8) != b"\x89PNG\r\n\x1a\n":
            return False
        while True:
            hdr = f.read(8)
            if len(hdr) < 8:
                return False
            length, ctype = struct.unpack(">I4s", hdr)
            if length > 1 << 30:
                return False
            data = f.read(length)
            crc = f.read(4)
            if len(data) < length or len(crc) < 4:
                return False
            if zlib.crc32(ctype + data) & 0xFFFFFFFF != struct.unpack(">I", crc)[0]:
                return False
            if ctype == b"IEND":
                return True


def _tri(ok: Optional[bool]) -> float:
    return 0.5 if ok is None else float(ok)


def _inspect_archive(fmt: str, path: str) -> tuple[float, bool]:
    """(part de contenu aléatoire, mot de passe) : démasque un chiffré rangé dans un ZIP valide."""
    try:
        members, locked = formats.inner_samples(fmt, path)
    except (zipfile.BadZipFile, OSError, EOFError, lzma.LZMAError, zlib.error, ValueError,
            NotImplementedError, RuntimeError):
        return 0.0, False
    hits = []
    for _, data in members:
        blocks = [data[i : i + BLOCK_SIZE] for i in range(0, len(data), BLOCK_SIZE)]
        blocks = [b for b in blocks if len(b) >= 1024]
        if blocks:
            uni = np.mean([_uniform(b, shannon_entropy(b), chi2_uniform(b)) for b in blocks])
            hits.append(detect_magic(data) == "unknown" and uni >= 0.8)
    return (float(np.mean(hits)) if hits else 0.0), locked


def check_structure(fmt: str, path: str, head: bytes, tail: bytes, size: int, deep: bool,
                    blocks: list[bytes]) -> tuple[float, float]:
    """Retourne (structure_ok, deep_valid) pour le format reconnu par l'en-tête."""
    deep = deep and size <= DEEP_VALIDATION_MAX
    try:
        if fmt == "zip":
            if b"PK\x05\x06" not in tail:
                return 0.0, 0.0
            if not deep:
                return 1.0, 0.5
            ok = formats.zip_ok(path)
            return (0.0, 0.0) if ok is False else (1.0, _tri(ok))
        if fmt == "png":
            ok = b"IEND" in tail[-64:]
            if not deep:
                return float(ok), 0.5
            return float(ok), float(_png_chunks_valid(path))
        if fmt == "jpeg":
            return float(b"\xff\xd9" in tail[-64:]), 0.5
        if fmt == "gif" and deep:
            with open(path, "rb") as f:
                ok = formats.gif_ok(f.read())
            return _tri(ok), _tri(ok)
        if fmt == "ole":
            ok = formats.ole_ok(path, size)
            return _tri(ok), _tri(ok)
        if fmt == "pdf":
            ok = formats.pdf_ok(path, tail, size)
            if ok is None:
                end = b"%%EOF" in tail[-2048:]
                return float(end), 0.5 if end else 0.0
            return float(ok), float(ok)
        if fmt in ("gzip", "bzip2", "xz"):
            # Contrôle rapide : le début du flux doit se décompresser sans erreur.
            dec = {
                "gzip": lambda: zlib.decompressobj(31),
                "bzip2": bz2.BZ2Decompressor,
                "xz": lzma.LZMADecompressor,
            }[fmt]()
            dec.decompress(head)
            if not deep:
                return 1.0, 0.5
            # Contrôle profond : décompression intégrale => vérification du CRC final.
            budget = formats.EXPAND_MAX
            with closing(formats.decompressed(path, fmt)) as chunks:
                for chunk in chunks:
                    budget -= len(chunk)
                    if budget < 0:
                        return 1.0, 0.5
            return 1.0, 1.0
        if fmt == "zlib":
            zlib.decompressobj().decompress(head)
            if not deep:
                return 1.0, 0.5
            ok = formats.zlib_ok(path)
            return (0.0, 0.0) if ok is False else (1.0, _tri(ok))
        if fmt == "tar":
            if not deep:
                return float(formats.tar_header_ok(head[:512])), 0.5
            ok = formats.tar_ok(path, size)
            return _tri(ok), _tri(ok)
        if fmt == "text" and head[:2] not in _UTF16_BOM:
            # Un texte dont un bloc devient binaire ET désordonné est corrompu. Binaire seulement :
            # les vrais fichiers contiennent parfois des tableaux de zéros ou des caractères de contrôle.
            ok = not any(_PRINTABLE_MASK[np.frombuffer(b, dtype=np.uint8)].mean() < 0.9
                         and shannon_entropy(b) > 6.5 for b in blocks if len(b) >= 256)
            return float(ok), float(ok)
        if fmt == "sqlite":
            page = struct.unpack(">H", head[16:18])[0] if len(head) >= 18 else 0
            ok = page == 1 or (page >= 512 and page & (page - 1) == 0)
            return float(ok), 0.5
    except (zipfile.BadZipFile, OSError, EOFError, lzma.LZMAError, zlib.error, ValueError,
            NotImplementedError, struct.error, RuntimeError):
        return 0.0, 0.0
    return 0.5, 0.5


# ---------------------------------------------------------------------------
# Point d'entrée
# ---------------------------------------------------------------------------
def analyze(path: str, deep: bool = True) -> Optional[ContentProfile]:
    """Calcule l'empreinte de contenu. Retourne None si le fichier est illisible
    (supprimé entre-temps, verrouillé en écriture exclusive, etc.)."""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            blocks, head, tail = _read_samples(f, size)
    except (OSError, ValueError):
        return None

    ext = ext_of(path)
    expected = EXT_TO_FORMAT.get(ext)
    blocks = [b for b in blocks if b]
    sample = b"".join(blocks)
    fmt = detect_magic(head)

    # Les blocs trop courts (<1 Kio) donnent des statistiques bruitées.
    stat_blocks = [b for b in blocks if len(b) >= 1024] or blocks
    ents = [shannon_entropy(b) for b in stat_blocks]
    chis = [chi2_uniform(b) for b in stat_blocks]

    if sample:
        arr = np.frombuffer(sample, dtype=np.uint8)
        printable = float(_PRINTABLE_MASK[arr].mean())
        b64 = float(_B64_MASK[arr].mean())
    else:
        printable = b64 = 0.0
    # Médiane des chi² par bloc (taille fixe => comparable entre fichiers),
    # rapportée aux 255 degrés de liberté : ~0 pour de l'aléatoire.
    log_chi2 = math.log10(max(float(np.median(chis)), 1.0) / 255.0) if chis else 0.0

    uniform = [_uniform(b, e, c) for b, e, c in zip(stat_blocks, ents, chis)]

    structure_ok, deep_valid = check_structure(fmt, path, head, tail, size, deep, blocks)
    if fmt == "jpeg" and any(uniform):
        structure_ok = deep_valid = 0.0  # données d'image violant l'encodage JPEG
    inner_random, inner_locked = _inspect_archive(fmt, path) if deep and fmt in ARCHIVE_FORMATS else (0.0, False)

    return ContentProfile(
        path=path,
        size=size,
        ext=ext,
        magic_format=fmt,
        expected_format=expected,
        sampled_entropy=shannon_entropy(sample),
        head_entropy=shannon_entropy(head),
        tail_entropy=shannon_entropy(tail[-BLOCK_SIZE:]),
        block_entropies=ents,
        block_chi2=chis,
        block_uniform=uniform,
        log_chi2=log_chi2,
        printable_ratio=printable,
        base64_ratio=b64,
        structure_ok=structure_ok,
        deep_valid=deep_valid,
        inner_random=inner_random,
        inner_locked=inner_locked,
    )


ARCHIVE_FORMATS = frozenset({"zip", "gzip", "zlib", "7z", "bzip2", "xz", "zstd", "rar"})


def format_shift(before: ContentProfile, after: ContentProfile) -> bool:
    """Le format réel du fichier a changé vers autre chose qu'une archive.

    Les transformations légitimes « sur place » conservent le format (édition)
    ou produisent une archive (compression). Un JPEG devenu texte (Base64) ou
    un texte devenu binaire inconnu ne correspond à aucun usage légitime courant.
    """
    return (before.magic_known and after.magic_format != before.magic_format
            and after.magic_format not in ARCHIVE_FORMATS)


def feature_vector(p: ContentProfile, baseline: Optional[ContentProfile] = None) -> list[float]:
    """Vecteur ordonné selon FEATURE_NAMES. ``baseline`` = empreinte du même
    fichier avant modification (pré-image), quand elle est connue."""
    ents = p.block_entropies or [0.0]
    has_b = baseline is not None
    v = [
        p.sampled_entropy,
        p.head_entropy,
        p.tail_entropy,
        float(np.mean(ents)),
        float(np.std(ents)),
        float(np.min(ents)),
        p.frac_high_blocks,
        p.frac_uniform_blocks,
        p.log_chi2,
        p.printable_ratio,
        p.base64_ratio,
        float(p.magic_known),
        p.magic_matches_ext(),
        float(p.legit_high_entropy),
        p.structure_ok,
        p.deep_valid,
        math.log10(p.size + 1),
        float(has_b),
        (p.sampled_entropy - baseline.sampled_entropy) if has_b else 0.0,
        float(has_b and baseline.magic_known and not p.magic_known),
        float(has_b and format_shift(baseline, p)),
        float(has_b and baseline.structure_ok == 1.0 and p.structure_ok == 0.0),
        float(has_b and baseline.ext != p.ext),
        p.frac_uniform_blocks if p.magic_format in NON_UNIFORM_FORMATS else 0.0,
        (p.frac_uniform_blocks - baseline.frac_uniform_blocks) if has_b else 0.0,
        (p.base64_ratio - baseline.base64_ratio) if has_b else 0.0,
        p.inner_random,
        float(p.inner_locked),
    ]
    return v
