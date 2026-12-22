"""Coffre, protection continue et textes de l'application grand public."""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

import pytest

from vigie import guard as g
from vigie.corpus import generate_corpus
from vigie.features import analyze
from vigie.model import FileClassifier
from vigie.simulator import SafeRansomwareSimulator
from vigie.vault import GB, Vault


@pytest.fixture()
def vault(tmp_path: Path):
    v = Vault(tmp_path / "coffre", reserve=0)
    yield v
    v.close()


def _wait(cond, seconds=60.0):
    end = time.time() + seconds
    while not cond():
        assert time.time() < end, "délai dépassé"
        time.sleep(0.05)


# --------------------------------------------------------------- coffre
def test_vault_returns_version_from_before_the_attack(vault: Vault, tmp_path: Path):
    f = tmp_path / "lettre.txt"
    f.write_text("bonne version")
    assert vault.add(str(f)) == "copié"
    before = time.time()
    f.write_text("version chiffrée, passée inaperçue")
    vault.add(str(f))
    items = vault.damaged(before)
    assert [p for p, _ in items] == [str(f)]
    assert vault.restore(items, tmp_path / "sortie") == (1, [])
    assert [p.read_text() for p in (tmp_path / "sortie").rglob("lettre.txt")] == ["bonne version"]
    assert f.read_text().startswith("version chiffrée")  # l'actuel n'est jamais écrasé


def test_vault_never_overwrites_and_reports_damaged_copy(vault: Vault, tmp_path: Path):
    f = tmp_path / "a.txt"
    f.write_text("un")
    vault.add(str(f))
    f.unlink()
    items = vault.damaged(time.time())
    vault.restore(items, tmp_path / "s")
    vault.restore(items, tmp_path / "s")
    assert len(list((tmp_path / "s").rglob("a*.txt"))) == 2
    vault._blob(items[0][1]).write_text("copie attaquée")
    assert vault.restore(items, tmp_path / "t") == (0, [str(f)])


def test_vault_survives_repeated_undetected_rewrites(vault: Vault, tmp_path: Path):
    f = tmp_path / "a.txt"
    f.write_text("original")
    vault.add(str(f))
    vault._db.execute("UPDATE v SET ts = ts - 200000")
    before = time.time() - 60
    for i in range(6):
        f.write_text(f"mauvais {i}" * (i + 1))
        vault.add(str(f))
    vault.restore(vault.damaged(before), tmp_path / "s")
    assert next((tmp_path / "s").rglob("a.txt")).read_text() == "original"


def test_vault_respects_limits(tmp_path: Path):
    v = Vault(tmp_path / "c", max_bytes=1000, reserve=0)
    a, b = tmp_path / "a.bin", tmp_path / "b.bin"
    a.write_bytes(b"a" * 800)
    b.write_bytes(b"b" * 800)
    assert v.add(str(a)) == "copié"
    assert v.add(str(b)) == "plein"
    a.unlink()
    v.mark_gone(str(a))
    assert v.add(str(b)) == "plein"  # supprimé à l'instant : encore récupérable
    v._db.execute("UPDATE gone SET ts = 0")
    assert v.add(str(b)) == "copié"
    assert v.stats() == (1, 800)
    v.max_bytes, v.reserve = GB, 1 << 60  # disque presque plein
    a.write_bytes(b"z" * 10)
    assert v.add(str(a)) == "plein"
    v.frozen = True
    assert v.add(str(a)) == "gelé"
    v.close()


# --------------------------------------------------------------- protection de bout en bout
@pytest.mark.parametrize("mode,strategy,ext", [("intermittent", "inplace", ".lock"), ("archive", "copy", ".zip"),
                                               ("skip-header", "inplace", "")])
def test_attack_is_seen_and_every_file_comes_back(tmp_path: Path, mode: str, strategy: str, ext: str):
    """Vraie surveillance du disque, attaque simulée jusqu'au bout, récupération sans la clé."""
    root = generate_corpus(tmp_path / "Documents", n_files=40, seed=8)
    alerts = []
    gd = g.Guard([str(root)], tmp_path / "data", alerts.append, vault=Vault(tmp_path / "coffre", reserve=0))
    gd.start()
    try:
        _wait(lambda: not gd.scanning)
        originals = {p: p.read_bytes() for p in root.rglob("*") if p.is_file() and not p.name.startswith(".vigie")}
        rep = SafeRansomwareSimulator(root, mode=mode, strategy=strategy, ext=ext, delay=0.02).run()
        _wait(lambda: alerts)
        assert gd.vault.frozen
        ok, failed = gd.recover(tmp_path / "rendu")
        assert not failed
        back = {p.read_bytes() for p in (tmp_path / "rendu").rglob("*") if p.is_file()}
        hit = [originals[Path(f)] for f in rep.files_encrypted]
        assert hit and all(b in back for b in hit)
    finally:
        gd.stop()


def test_normal_edit_updates_copy_and_dismiss_resumes(tmp_path: Path):
    root = tmp_path / "Docs"
    root.mkdir()
    f = root / "Note.txt"
    f.write_text("première version du texte\n" * 20)
    alerts = []
    gd = g.Guard([str(root)], tmp_path / "data", alerts.append, vault=Vault(tmp_path / "coffre", reserve=0))
    gd.start()
    try:
        _wait(lambda: not gd.scanning)
        f.write_text("deuxième version du texte\n" * 30)
        _wait(lambda: gd.vault.current(str(f)) == (f.stat().st_size, f.stat().st_mtime_ns))
        f.rename(root / "Renommé.txt")
        _wait(lambda: gd.vault.has(str(root / "Renommé.txt")))
        for i in range(4):
            (root / f"Doc{i}.txt").write_text("texte ordinaire\n" * 400)
        _wait(lambda: all(gd.vault.has(str(root / f"Doc{i}.txt")) for i in range(4)))
        for i in range(4):
            (root / f"Doc{i}.txt").write_bytes(os.urandom(8000))
        _wait(lambda: alerts)
        gd.dismiss()
        assert not gd.vault.frozen and gd.alert is None
        assert gd.vault.current(str(root / "Doc0.txt"))[0] == 8000  # casse du nom conservée
    finally:
        gd.stop()


# --------------------------------------------------------------- garde-fous et textes
def test_folder_problem(tmp_path: Path):
    ok = tmp_path / "Documents"
    ok.mkdir()
    data = tmp_path / "data"
    data.mkdir()
    assert g.folder_problem(ok, data) is None
    for bad in (tmp_path, data, Path(tmp_path.anchor), tmp_path / "absent"):
        assert g.folder_problem(bad, data)
    if os.name == "nt":
        assert g.folder_problem(os.environ["SystemRoot"], data)


def test_explain_in_plain_words(tmp_path: Path):
    clf = FileClassifier(use_ml=False)

    def level(name: str, body: bytes) -> str:
        (tmp_path / name).write_bytes(body)
        p = analyze(str(tmp_path / name))
        return g.explain(p, clf.verdict(p))[0]

    assert level("a.txt", b"bonjour tout le monde\n" * 100) == "ok"
    assert level("b.docx", os.urandom(30000)) == "alerte"
    assert level("c.xyz", os.urandom(30000)) == "inconnu"
    assert level("d.txt", b"") == "inconnu"


def test_halt_commands(monkeypatch):
    """Jamais exécuté pour de vrai : on vérifie seulement la commande."""
    calls = []
    monkeypatch.setattr(g.subprocess, "run", lambda cmd, **k: calls.append(cmd) or subprocess.CompletedProcess(cmd, 0))
    assert g.halt_computer(True) and g.halt_computer(False)
    if sys.platform == "win32":
        assert calls == [["shutdown", "/h"], ["shutdown", "/s", "/f", "/t", "0"]]
    else:
        assert len(calls) == 2 and calls[0][0] in ("systemctl", "/usr/bin/osascript")


def test_service_copies_are_read_back(tmp_path: Path):
    """Le journal écrit par service/src/vault.rs, relu par l'application pour récupérer les fichiers."""
    import hashlib
    import json

    from vigie.service import ServiceGuard

    docs, data = tmp_path / "docs", tmp_path / "donnees"
    docs.mkdir()
    good, bad = b"bonne version " * 50, os.urandom(700)
    sha = hashlib.sha256(good).hexdigest()
    (data / "copies" / sha[:2]).mkdir(parents=True)
    (data / "copies" / sha[:2] / sha).write_bytes(good)
    (docs / "a.txt").write_bytes(bad)  # chiffré depuis
    lines = [{"op": "copie", "path": str(docs / "a.txt"), "sha": sha, "size": len(good), "mtime": 1, "ts": 10.0},
             {"op": "copie", "path": str(docs / "b.txt"), "sha": sha, "size": len(good), "mtime": 1, "ts": 10.0},
             {"op": "parti", "path": str(docs / "b.txt"), "ts": 20.0}]
    (data / "index.jsonl").write_text("\n".join(map(json.dumps, lines)) + '\n{"op":"co', encoding="utf-8")
    state = {"actif": True, "ts": time.time(), "dossiers": [str(docs)], "proteges": 2, "octets": len(good),
             "alerte": {"ts": 30.0, "depuis": 25.0, "regle": "chiffrement de masse", "raisons": ["3 fichiers"]},
             "fichiers": [str(docs / "a.txt")], "nb_fichiers": 1,
             "programmes": [{"pid": 7, "nom": "x.exe", "etat": "gelé"}]}
    (data / "etat.json").write_text(json.dumps(state), encoding="utf-8")

    seen = []
    sg = ServiceGuard(seen.append, data)
    assert seen and sg.alert.rule == "chiffrement de masse" and not sg.errors and sg.programs("gelé") == ["x.exe"]
    ok, failed = sg.recover(tmp_path / "rendus")
    assert (ok, failed) == (2, [])
    assert sorted(p.read_bytes() == good for p in (tmp_path / "rendus").rglob("*.txt")) == [True, True]
    state["ts"] = 0
    (data / "etat.json").write_text(json.dumps(state), encoding="utf-8")
    sg.refresh()
    assert sg.errors and len(seen) == 1  # une alerte n'est annoncée qu'une fois


def test_admin_command_outside_windows(monkeypatch, tmp_path: Path):
    """Un nom de dossier ne doit jamais pouvoir ajouter une commande à celle lancée en administrateur."""
    from vigie import service

    exe = tmp_path / "vigie-service"
    exe.touch()
    seen = []

    def run(cmd, **_):
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, *answer)

    monkeypatch.setattr(service, "binary", lambda: exe)
    monkeypatch.setattr(service.subprocess, "run", run)
    folder = 'Mes "docs"; echo $HOME \\'
    monkeypatch.setattr(service.sys, "platform", "linux")
    for answer, expected in (((0, "", ""), "ok"), ((126, "", ""), "refusé"), ((1, "", "trop vieux\n"), "trop vieux")):
        assert service.run_as_admin("installer", folder) == expected
        assert seen[-1] == ["pkexec", str(exe), "installer", folder]
    monkeypatch.setattr(service.sys, "platform", "darwin")
    for answer, expected in (((0, "", ""), "ok"), ((1, "", "User canceled. (-128)"), "refusé")):
        assert service.run_as_admin("installer", folder) == expected
        script = seen[-1][2].removeprefix('do shell script "').removesuffix('" with administrator privileges')
        text = re.sub(r"\\(.)", r"\1", script)  # ce qu'AppleScript transmet au shell
        assert shlex.split(text) == [str(exe), "installer", folder]
