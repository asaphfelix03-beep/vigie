"""Le moteur Rust doit rendre les mêmes verdicts et les mêmes alertes que le moteur Python.

Le binaire est cherché dans VIGIE_MOTEUR, puis CARGO_TARGET_DIR, puis moteur/target ; sans lui, tests ignorés.
"""

from __future__ import annotations

import bz2
import gzip
import io
import json
import lzma
import os
import random
import subprocess
import tarfile
import zipfile
import zlib
from pathlib import Path

import numpy as np
import pytest

from vigie.bench import _benign_variants, _encrypt_bytes, attack_scenarios
from vigie.corpus import generate_corpus
from vigie.engine import DetectionEngine
from vigie.features import analyze
from vigie.model import FileClassifier, heuristic_verdict
from vigie.simulator import MODES, SafeRansomwareSimulator, VirtualClock
from vigie.workloads import WORKLOADS, run_workload

ROOT = Path(__file__).resolve().parents[1]
BINARY = Path(os.environ.get("VIGIE_MOTEUR") or
              Path(os.environ.get("CARGO_TARGET_DIR") or ROOT / "moteur" / "target") / "release" / ("vigie-moteur" + (".exe" if os.name == "nt" else "")))
pytestmark = pytest.mark.skipif(not BINARY.exists(), reason="moteur Rust non compilé")


class Moteur:
    """Dialogue ligne à ligne avec le moteur Rust."""

    def __init__(self, command: str):
        self.p = subprocess.Popen([str(BINARY), command], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def ask(self, obj: dict):
        self.p.stdin.write(json.dumps(obj).encode() + b"\n")
        self.p.stdin.flush()
        line = self.p.stdout.readline()
        assert line, f"le moteur s'est arrêté sur {obj}"
        return json.loads(line)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.p.stdin.close()
        self.p.wait(timeout=10)
        self.p.stdout.close()


def difference(moteur: Moteur, path: Path, before: Path | None) -> str | None:
    """None si les deux moteurs sont d'accord, sinon ce qui les sépare."""
    r = moteur.ask({"path": str(path), **({"before": str(before)} if before else {})})
    p = analyze(str(path))
    if p is None or "erreur" in r:
        return None if p is None and "erreur" in r else f"{path} : lisible d'un seul côté ({r})"
    v = heuristic_verdict(p, analyze(str(before), deep=False) if before else None)
    tri = {0.0: False, 0.5: None, 1.0: True}
    python = (p.magic_format, tri[p.structure_ok], tri[p.deep_valid], p.inner_locked, v.suspicious)
    rust = (r["format"], r["structure"], r["profond"], r["mot_de_passe"], r["suspect"])
    numbers = [(p.frac_uniform_blocks, r["uniforme"]), (p.sampled_entropy, r["entropie"]),
               (p.inner_random, r["archive_chiffree"]), (v.score, r["score"])]
    if python != rust or any(abs(a - b) > 1e-9 for a, b in numbers):
        return f"{path} (avant : {before})\n  python {python} {[n[0] for n in numbers]} {v.reasons}\n" \
               f"  rust   {rust} {[n[1] for n in numbers]} {r['raisons']}"
    return None


def compare_variants(sources: list[Path], work: Path, seed: int = 0) -> tuple[int, list[str]]:
    """Décline chaque fichier (usages normaux et attaques) et compare les deux moteurs."""
    rng, n, out = random.Random(seed), 0, []
    with Moteur("analyser") as m:
        for i, src in enumerate(sources):
            data = src.read_bytes()
            variants = _benign_variants(src, data, rng)
            variants += [(mode, src.name, _encrypt_bytes(data, mode, os.urandom(32), src.name)[0]) for mode in MODES]
            for kind, name, content in variants:
                fp = work / f"{i}-{kind.replace(':', '-')}-{name}"
                fp.write_bytes(content)
                for before in (src, None):
                    n += 1
                    if d := difference(m, fp, before):
                        out.append(f"[{kind}] {d}")
                fp.unlink()
    return n, out


def test_same_verdicts_on_every_variant(tmp_path: Path):
    corpus = generate_corpus(tmp_path / "corpus", n_files=120, seed=77)
    (tmp_path / "w").mkdir()
    n, diff = compare_variants([p for p in corpus.rglob("*") if p.is_file()], tmp_path / "w")
    assert n > 2000
    assert not diff, f"{len(diff)}/{n}\n" + "\n".join(diff[:10])


def test_same_blocks_are_read(tmp_path: Path):
    """Un fichier à moitié aléatoire : la part mesurée dépend des blocs choisis."""
    with Moteur("analyser") as m:
        for size in [131073, 135168, 200000, 1 << 20, 5_000_011, 30_000_000] + \
                    [int(s) for s in np.random.default_rng(5).integers(131073, 4_000_000, 40)]:
            fp = tmp_path / "f.bin"
            blocks = np.random.default_rng(size).integers(0, 256, size, dtype=np.uint8)
            blocks.reshape(-1)[: size // 8192 * 8192].reshape(-1, 8192)[:, :4096] //= 2
            fp.write_bytes(blocks.tobytes())
            assert (d := difference(m, fp, None)) is None, d


def _zip(method: int, *members: bytes) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", method) as z:
        for i, m in enumerate(members):
            z.writestr(f"f{i}", m)
    return b.getvalue()


def _tar(*members: bytes, fmt: int = tarfile.PAX_FORMAT) -> bytes:
    """Plusieurs fichiers, un dossier et un lien : chaque type d'en-tête est parcouru."""
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w", format=fmt) as t:
        t.addfile(_info("dossier", tarfile.DIRTYPE))
        for i, m in enumerate(members * 8):
            t.addfile(_info(f"dossier/fichier-{i}", size=len(m)), io.BytesIO(m))
        t.addfile(_info("lien", tarfile.SYMTYPE))
    return b.getvalue()


def _info(name: str, kind: bytes = tarfile.REGTYPE, size: int = 0) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type, info.size, info.linkname = kind, size, "dossier" if kind == tarfile.SYMTYPE else ""
    return info


def test_damaged_and_hostile_files(tmp_path: Path):
    """Archives abîmées, tronquées, piégées : mêmes réponses, et aucun arrêt du moteur."""
    text, rnd = b"le rapport du projet " * 3000, os.urandom(50000)
    good = {
        "deflate.zip": _zip(zipfile.ZIP_DEFLATED, text, rnd, b""), "stored.zip": _zip(zipfile.ZIP_STORED, text, rnd),
        "bz.zip": _zip(zipfile.ZIP_BZIP2, text, rnd), "lzma.zip": _zip(zipfile.ZIP_LZMA, text),
        "sfx.zip": b"MZ" + b"\0" * 5000 + _zip(zipfile.ZIP_DEFLATED, text),
        "prefix.zip": b"PK\x03\x04" + b"\0" * 5000 + _zip(zipfile.ZIP_DEFLATED, text),
        "a.gz": gzip.compress(text), "two.gz": gzip.compress(text) + gzip.compress(rnd), "pad.gz": gzip.compress(text) + b"\0" * 700,
        "junk.gz": gzip.compress(text) + b"junk",
        "a.bz2": bz2.compress(text), "two.bz2": bz2.compress(text) + bz2.compress(rnd), "junk.bz2": bz2.compress(text) + b"junk",
        "a.xz": lzma.compress(text), "two.xz": lzma.compress(text) + lzma.compress(rnd),
        "empty.txt": b"", "one.txt": b"a", "utf16.txt": text.decode().encode("utf-16"),
        "a.zlib": zlib.compress(text), "rnd.zlib": zlib.compress(rnd), "junk.zlib": zlib.compress(text) + b"junk",
        "a.tar": _tar(text, rnd), "gnu.tar": _tar(text, rnd, fmt=tarfile.GNU_FORMAT), "a.tgz": gzip.compress(_tar(text, rnd)),
        "patch.dll": b"\x12\x34\x56\x78PA30" + rnd,
    }
    rng = random.Random(3)
    with Moteur("analyser") as m:
        diff = []
        for name, data in good.items():
            fp = tmp_path / name
            fp.write_bytes(data)
            diff.append(difference(m, fp, None))
            for _ in range(12):  # un octet changé, ou fin coupée
                bad = bytearray(data)
                if bad and rng.random() < 0.7:
                    bad[rng.randrange(len(bad))] ^= 1 << rng.randrange(8)
                else:
                    del bad[rng.randrange(len(bad) + 1):]
                fp.write_bytes(bad)
                diff.append(difference(m, fp, None))
        assert "erreur" in m.ask({"path": str(tmp_path)})
        assert "erreur" in m.ask({})
    diff = [d for d in diff if d]
    assert not diff, f"{len(diff)}\n" + "\n".join(diff[:10])


@pytest.mark.parametrize("scenario", attack_scenarios(9) + [{"id": f"{m}/replace", "mode": m, "strategy": "replace"} for m in MODES] + [{"id": w, "workload": w} for w in WORKLOADS],
                         ids=lambda s: s["id"])
def test_same_alerts(tmp_path: Path, scenario: dict):
    """Chaque événement passe dans les deux moteurs : même alerte, au même instant."""
    sb = generate_corpus(tmp_path / "sb", n_files=60, seed=9)
    python, alerts = DetectionEngine(FileClassifier(use_ml=False)), []
    with Moteur("flux") as m:
        python.index(sb)
        m.ask({"index": str(sb), "pieges": []})

        def both(ev):
            a, r = python.handle(ev), m.ask(json.loads(ev.to_json()))
            assert (a is None) == (r is None), (ev, a, r)
            if a:
                assert (a.rule, a.severity, sorted(a.files)) == (r["rule"], r["severity"], sorted(r["files"]))
                assert abs(a.score - r["score"]) < 1e-9
                alerts.append(a)

        if "workload" in scenario:
            run_workload(scenario["workload"], sb, on_event=both, clock=VirtualClock())
            assert not alerts
        else:
            SafeRansomwareSimulator(sb, mode=scenario["mode"], strategy=scenario["strategy"], on_event=both,
                                    delay=scenario.get("delay", 0.0), clock=VirtualClock(),
                                    order=scenario.get("order", "sorted"), seed=scenario.get("seed", 0),
                                    ext=scenario.get("ext", ".vigie"), drop_notes=scenario.get("notes", True)).run()
            assert alerts


def test_trap_file_is_critical(tmp_path: Path):
    trap = tmp_path / "Piege.docx"
    trap.write_bytes(b"x")
    # Sous Windows, la casse ne compte pas : le piège est reconnu même écrit en majuscules.
    ev = {"ts": 1.0, "op": "write", "path": str(trap).upper() if os.name == "nt" else str(trap), "pid": 4}
    with Moteur("flux") as m:
        m.ask({"pieges": [str(trap)]})
        assert m.ask({**ev, "op": "read"}) is None
        assert "erreur" in m.ask({**ev, "op": "boum"})
        assert m.ask(ev)["severity"] == "CRITICAL"
        assert m.ask({**ev, "ts": 2.0}) is None  # une alerte par attaque...
        assert m.ask({**ev, "ts": 100.0})["severity"] == "CRITICAL"  # ...puis réarmement
