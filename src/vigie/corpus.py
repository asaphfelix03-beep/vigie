"""Génération d'un corpus de fichiers « utilisateur » réalistes et reproductibles.

Le corpus mélange volontairement des formats à faible entropie (texte, CSV,
BMP, SQLite) et des formats légitimement à haute entropie (DOCX/XLSX, PNG,
JPEG, PDF compressé, ZIP, GZIP) : ce sont ces derniers qui piègent les
détecteurs fondés sur l'entropie seule.

Pour une évaluation sur données réelles : ``vigie bench --real-dir`` avec un
dossier de vrais fichiers (par ex. un extrait du corpus public Govdocs1).
"""

from __future__ import annotations

import gzip
import io
import json
import random
import sqlite3
import zipfile
import zlib
from pathlib import Path

import numpy as np
from PIL import Image

from .sandbox import init_sandbox

_WORDS = (
    "rapport budget client facture projet réunion contrat analyse livraison équipe stratégie "
    "trimestre objectif revenu dépense fournisseur commande planning risque sécurité réseau "
    "serveur sauvegarde audit conformité données utilisateur accès incident correctif version "
    "déploiement test production marché vente achat paiement banque compte salaire congé "
    "formation recrutement direction conseil validation signature annexe article clause "
    "le la les de des du un une et ou mais donc pour par avec sans sur sous dans entre vers "
    "nous vous ils elle est sont été avoir faire prévoir assurer suivre mettre jour"
).split()

_DIRS = ["Documents", "Documents/Contrats", "Compta", "Photos", "Projets/Alpha", "Projets/Beta", "Archives"]


def _sentence(rng: random.Random, n: int) -> str:
    w = [rng.choice(_WORDS) for _ in range(n)]
    return " ".join(w).capitalize() + "."


def _text(rng: random.Random, target: int) -> str:
    parts, size = [], 0
    while size < target:
        p = " ".join(_sentence(rng, rng.randint(6, 18)) for _ in range(rng.randint(3, 8)))
        parts.append(p)
        size += len(p) + 2
    return "\n\n".join(parts)


def _csv(rng: random.Random, rows: int) -> str:
    lines = ["id;date;client;montant;statut"]
    for i in range(rows):
        lines.append(
            f"{i};2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d};{rng.choice(_WORDS)};"
            f"{rng.uniform(10, 99999):.2f};{rng.choice(['payé', 'en attente', 'relance'])}"
        )
    return "\n".join(lines)


def _ooxml(rng: random.Random, kind: str, target: int) -> bytes:
    body = "".join(f"<w:p><w:r><w:t>{_sentence(rng, rng.randint(8, 20))}</w:t></w:r></w:p>"
                   for _ in range(max(1, target // 120)))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>')
        z.writestr("_rels/.rels", '<?xml version="1.0"?><Relationships/>')
        main = {"docx": "word/document.xml", "xlsx": "xl/worksheets/sheet1.xml", "pptx": "ppt/slides/slide1.xml"}[kind]
        z.writestr(main, f'<?xml version="1.0"?><doc>{body}</doc>')
        z.writestr("docProps/core.xml", f"<core><creator>{rng.choice(_WORDS)}</creator></core>")
    return buf.getvalue()


def _pdf(rng: random.Random, target: int) -> bytes:
    text = _text(rng, target).replace("(", "").replace(")", "")
    stream = zlib.compress(("BT /F1 10 Tf 40 800 Td (" + text + ") Tj ET").encode("utf-8"))
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R >>",
        b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(stream) + stream + b"\nendstream",
    ]
    out = io.BytesIO()
    out.write(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for i, o in enumerate(objs, 1):
        offsets.append(out.tell())
        out.write(b"%d 0 obj\n" % i + o + b"\nendobj\n")
    xref = out.tell()
    out.write(b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1))
    for off in offsets:
        out.write(b"%010d 00000 n \n" % off)
    out.write(b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref))
    return out.getvalue()


def _image(rng: random.Random, fmt: str) -> bytes:
    w, h = rng.choice([(320, 240), (640, 480), (800, 600), (1024, 768)])
    nprng = np.random.default_rng(rng.getrandbits(32))
    y, x = np.mgrid[0:h, 0:w]
    img = np.stack([
        (x * rng.uniform(0.1, 0.5) + y * rng.uniform(0.1, 0.5)) % 256,
        (np.sin(x / rng.uniform(10, 60)) * 127 + 128),
        (np.cos(y / rng.uniform(10, 60)) * 127 + 128),
    ], axis=-1)
    for _ in range(rng.randint(3, 12)):  # formes
        x0, y0 = rng.randrange(w), rng.randrange(h)
        img[y0 : y0 + rng.randint(20, 200), x0 : x0 + rng.randint(20, 200)] = [rng.randrange(256) for _ in range(3)]
    img += nprng.normal(0, rng.uniform(2, 12), img.shape)  # bruit de capteur
    im = Image.fromarray(np.clip(img, 0, 255).astype(np.uint8), "RGB")
    buf = io.BytesIO()
    if fmt == "jpg":
        im.save(buf, "JPEG", quality=rng.choice([75, 85, 92]))
    elif fmt == "png":
        im.save(buf, "PNG")
    else:
        im.save(buf, "BMP")
    return buf.getvalue()


def _sqlite(path: Path, rng: random.Random) -> None:
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE clients (id INTEGER PRIMARY KEY, nom TEXT, ville TEXT, solde REAL)")
    con.executemany(
        "INSERT INTO clients (nom, ville, solde) VALUES (?, ?, ?)",
        [(rng.choice(_WORDS), rng.choice(_WORDS), rng.uniform(-500, 50000)) for _ in range(rng.randint(200, 3000))],
    )
    con.commit()
    con.close()


# (extension, poids) — répartition inspirée d'un poste de travail bureautique
_MIX = [("txt", 10), ("csv", 6), ("json", 3), ("log", 5), ("md", 3), ("html", 3),
        ("docx", 10), ("xlsx", 7), ("pptx", 3), ("pdf", 9), ("jpg", 12), ("png", 6),
        ("bmp", 2), ("db", 2), ("zip", 3), ("gz", 2), ("dat", 5)]


def generate_corpus(root: str | Path, n_files: int = 200, seed: int = 1) -> Path:
    """Crée un bac à sable peuplé de ``n_files`` fichiers. Reproductible via ``seed``."""
    base = init_sandbox(root)
    rng = random.Random(seed)
    exts, weights = zip(*_MIX)
    for d in _DIRS:
        (base / d).mkdir(parents=True, exist_ok=True)
    for i in range(n_files):
        ext = rng.choices(exts, weights)[0]
        folder = base / ("Photos" if ext in ("jpg", "png", "bmp") else rng.choice(_DIRS))
        path = folder / f"{rng.choice(_WORDS)}_{i:04d}.{ext}"
        size = int(rng.lognormvariate(9.5, 1.0))  # médiane ~13 Kio, queue jusqu'à ~1 Mio
        size = max(1500, min(size, 1_500_000))
        if ext in ("txt", "md"):
            path.write_text(_text(rng, size), encoding="utf-8")
        elif ext == "csv":
            path.write_text(_csv(rng, size // 45), encoding="utf-8")
        elif ext == "log":
            path.write_text("\n".join(
                f"2026-11-{rng.randint(1, 30):02d}T{rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}:00 "
                f"{rng.choice(['INFO', 'WARN', 'ERROR'])} {_sentence(rng, 8)}" for _ in range(size // 70)),
                encoding="utf-8")
        elif ext == "json":
            path.write_text(json.dumps([{"id": k, "nom": rng.choice(_WORDS), "valeur": rng.random()}
                                        for k in range(size // 50)], ensure_ascii=False), encoding="utf-8")
        elif ext == "html":
            path.write_text(f"<html><body><h1>{_sentence(rng, 4)}</h1><p>{_text(rng, size)}</p></body></html>",
                            encoding="utf-8")
        elif ext in ("docx", "xlsx", "pptx"):
            path.write_bytes(_ooxml(rng, ext, size * 3))
        elif ext == "pdf":
            path.write_bytes(_pdf(rng, size * 2))
        elif ext in ("jpg", "png", "bmp"):
            path.write_bytes(_image(rng, ext))
        elif ext == "db":
            _sqlite(path, rng)
        elif ext == "zip":
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                for k in range(rng.randint(2, 6)):
                    z.writestr(f"doc{k}.txt", _text(rng, size // 3))
            path.write_bytes(buf.getvalue())
        elif ext == "dat":  # cache applicatif : deflate brut, aucun en-tête connu
            path.write_bytes(zlib.compress(_text(rng, size * 2).encode("utf-8")))
        elif ext == "gz":
            path.write_bytes(gzip.compress(_text(rng, size * 2).encode("utf-8")))
    return base
