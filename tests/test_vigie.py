"""Tests unitaires et d'intégration de Vigie."""

from __future__ import annotations

import gzip
import io
import json
import os
import sys
import zipfile
from pathlib import Path

import pytest

from vigie.bench import build_file_dataset
from vigie.corpus import generate_corpus
from vigie.engine import DetectionEngine
from vigie.events import FileEvent
from vigie.features import FEATURE_NAMES, analyze, chi2_uniform, feature_vector, shannon_entropy
from vigie.model import FileClassifier, heuristic_verdict
from vigie.sandbox import JOURNAL, MARKER, SandboxError, init_sandbox, require_sandbox
from vigie.simulator import MODES, SafeRansomwareSimulator, VirtualClock, restore
from vigie.workloads import WORKLOADS, run_workload


@pytest.fixture()
def sandbox(tmp_path: Path) -> Path:
    return generate_corpus(tmp_path / "sb", n_files=40, seed=5)


# --------------------------------------------------------------- statistiques
def test_entropy_bounds():
    assert shannon_entropy(b"\x00" * 4096) == 0.0
    assert shannon_entropy(os.urandom(65536)) > 7.99
    assert abs(shannon_entropy(bytes(range(256)) * 16) - 8.0) < 1e-9


def test_chi2_separates_random_from_text():
    rnd = chi2_uniform(os.urandom(4096))
    txt = chi2_uniform(b"le rapport budget du projet " * 150)
    assert 150 < rnd < 400
    assert txt > 10 * rnd


# --------------------------------------------------------------- analyse
def test_valid_zip_and_gzip_are_recognised(tmp_path: Path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("a.txt", os.urandom(20000).hex())
    (tmp_path / "a.zip").write_bytes(buf.getvalue())
    (tmp_path / "b.gz").write_bytes(gzip.compress(os.urandom(30000).hex().encode()))
    for name, fmt in (("a.zip", "zip"), ("b.gz", "gzip")):
        p = analyze(str(tmp_path / name))
        assert p.magic_format == fmt and p.structure_ok == 1.0 and p.deep_valid == 1.0
        assert not heuristic_verdict(p).suspicious


def test_corrupted_zip_fails_deep_validation(tmp_path: Path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("a.txt", "x" * 100000)
    data = bytearray(buf.getvalue())
    data[60:80] = os.urandom(20)  # corruption au milieu de l'entrée
    (tmp_path / "c.zip").write_bytes(bytes(data))
    assert analyze(str(tmp_path / "c.zip")).deep_valid == 0.0


@pytest.mark.parametrize("ext", ["pdf", "jpg", "png"])
def test_partial_encryption_behind_intact_header_is_seen(sandbox: Path, ext: str):
    """En-tête et fin intacts : seule la structure interne trahit le chiffrement."""
    f = max(sandbox.rglob(f"*.{ext}"), key=lambda p: p.stat().st_size)
    assert not heuristic_verdict(analyze(str(f))).suspicious
    data = bytearray(f.read_bytes())
    for i in range(4096, len(data) - 4096, 16384):
        data[i : i + 4096] = os.urandom(4096)
    f.write_bytes(bytes(data))
    assert heuristic_verdict(analyze(str(f))).suspicious


@pytest.mark.parametrize("name,body", [
    ("vieux.xls", b"\x09\x04\x06\x00" + bytes(range(64)) * 100),
    ("prefixe.pdf", b"\x00" * 128 + b"%PDF-1.4\n" + b"texte " * 900 + b"\n%%EOF"),
    ("export.txt", b"colonne;valeur\n" * 400 + b"\x00" * 8000 + b"suite du texte\n" * 400),
])
def test_unusual_but_healthy_real_files(tmp_path: Path, name: str, body: bytes):
    """Régressions trouvées sur de vrais fichiers intacts."""
    (tmp_path / name).write_bytes(body)
    assert not heuristic_verdict(analyze(str(tmp_path / name))).suspicious


def test_ciphertext_hidden_in_valid_zip(tmp_path: Path):
    for name, body, bad in (("a.zip", os.urandom(50000), True), ("b.zip", b"bonjour le monde " * 3000, False)):
        with zipfile.ZipFile(tmp_path / name, "w") as z:
            z.writestr("rapport.docx", body)
        assert heuristic_verdict(analyze(str(tmp_path / name))).suspicious is bad


def _locked_zip(path: Path, method: int | None = None) -> None:
    """ZIP dont l'entrée est marquée « mot de passe », ou compressée par une méthode inconnue."""
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("releve.pdf", os.urandom(40000))
    b = bytearray(path.read_bytes())
    for at in (b.find(b"PK\x03\x04") + 6, b.find(b"PK\x01\x02") + 8):
        if method is None:
            b[at] |= 1
        else:
            b[at + 2] = method
    path.write_bytes(bytes(b))


def test_password_zip_is_not_accused_unless_it_replaces_a_document(tmp_path: Path):
    _locked_zip(tmp_path / "prive.zip")
    p = analyze(str(tmp_path / "prive.zip"))
    assert p.inner_locked and not heuristic_verdict(p).suspicious
    (tmp_path / "avant.txt").write_text("compte rendu de la réunion\n" * 500, encoding="utf-8")
    assert heuristic_verdict(p, analyze(str(tmp_path / "avant.txt"))).suspicious


def test_zip_with_unsupported_method_is_unverifiable_not_broken(tmp_path: Path):
    _locked_zip(tmp_path / "a.zip", method=93)  # Zstandard
    assert not heuristic_verdict(analyze(str(tmp_path / "a.zip"))).suspicious


def test_decompression_bomb_is_bounded(tmp_path: Path, monkeypatch):
    from vigie import formats

    monkeypatch.setattr(formats, "EXPAND_MAX", 1 << 20)
    with zipfile.ZipFile(tmp_path / "b.zip", "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("zeros.bin", bytes(8 << 20))
    (tmp_path / "b.gz").write_bytes(gzip.compress(bytes(8 << 20)))
    for name in ("b.zip", "b.gz"):
        p = analyze(str(tmp_path / name))
        assert (p.structure_ok, p.deep_valid) == (1.0, 0.5)
        assert not heuristic_verdict(p).suspicious


def test_compressed_resources_in_old_office_file_are_legitimate():
    """Régression : 13 % de vrais fichiers intacts étaient accusés (images dans PowerPoint...)."""
    from vigie.features import ContentProfile

    p = ContentProfile("a.ppt", 10**6, "ppt", "ole", "ole", 7.5, 5.0, 5.0, block_uniform=[True] * 8 + [False] * 24,
                       structure_ok=1.0, deep_valid=1.0)
    assert not heuristic_verdict(p).suspicious
    before = ContentProfile("a.ppt", 10**6, "ppt", "ole", "ole", 5.0, 5.0, 5.0, block_uniform=[False] * 32,
                            structure_ok=1.0, deep_valid=1.0)
    assert heuristic_verdict(p, before).suspicious


def test_feature_vector_length(sandbox: Path):
    f = next(p for p in sandbox.rglob("*.docx"))
    p = analyze(str(f))
    assert len(feature_vector(p)) == len(FEATURE_NAMES)
    assert len(feature_vector(p, p)) == len(FEATURE_NAMES)


# --------------------------------------------------------------- garde-fous
def test_simulator_refuses_non_sandbox(tmp_path: Path):
    (tmp_path / "doc.txt").write_text("données réelles")
    with pytest.raises(SandboxError):
        SafeRansomwareSimulator(tmp_path)


def test_copied_marker_does_not_arm_other_dir(tmp_path: Path):
    sb = init_sandbox(tmp_path / "a")
    other = tmp_path / "b"
    other.mkdir()
    (other / MARKER).write_text((sb / MARKER).read_text())
    with pytest.raises(SandboxError):
        require_sandbox(other)


def test_forbidden_roots():
    with pytest.raises(SandboxError):
        init_sandbox(Path.home())
    with pytest.raises(SandboxError):
        init_sandbox(Path(Path.home().anchor))


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("strategy", ["inplace", "copy"])
def test_simulation_is_fully_reversible(sandbox: Path, mode: str, strategy: str):
    rep = SafeRansomwareSimulator(sandbox, mode=mode, strategy=strategy).run()
    assert rep.files_encrypted
    n, ok = restore(sandbox)
    assert n == ok == len(rep.files_encrypted)
    assert not list(sandbox.rglob("*.vigie"))


def test_restore_after_interruption_between_journal_and_write(sandbox: Path):
    """Processus tué après le journal mais avant l'écriture : l'original doit survivre."""
    sim = SafeRansomwareSimulator(sandbox, on_event=lambda e: None, should_stop=lambda: len(seen) >= 2)
    seen: list = []
    sim.on_event = lambda e: seen.append(e) if e.op == "write" else None
    sim.run()
    victim = next(p for p in sandbox.rglob("*.docx"))
    with open(sandbox / JOURNAL, "a", encoding="utf-8") as j:
        j.write(json.dumps({"orig": str(victim.relative_to(sandbox)), "dest": str(victim.relative_to(sandbox)) + ".vigie",
                            "mode": "full", "size": victim.stat().st_size, "nonce": "00" * 16}) + "\n")
    before = victim.read_bytes()
    assert restore(sandbox) == (3, 3)
    assert victim.read_bytes() == before


def test_dataset_does_not_leak_label_through_extension(sandbox: Path):
    """Régression : toutes les attaques portaient .vigie, le modèle apprenait l'extension."""
    samples, _ = build_file_dataset(sandbox, log=None)
    known = {lab: {s.profile.expected_format is None for s in samples if s.label == lab} for lab in (0, 1)}
    assert known[0] == known[1] == {True, False}


# --------------------------------------------------------------- détection
def _run(sandbox: Path, clf, **kw):
    eng = DetectionEngine(clf)
    eng.index(sandbox)
    sim = SafeRansomwareSimulator(sandbox, on_event=eng.handle, clock=VirtualClock(),
                                  should_stop=lambda: bool(eng.alerts), **kw)
    return eng, sim.run()


@pytest.mark.parametrize("mode", MODES)
def test_engine_stops_every_mode_early(sandbox: Path, mode: str):
    eng, rep = _run(sandbox, FileClassifier(use_ml=False), mode=mode)
    assert eng.alerts, f"mode {mode} non détecté"
    assert rep.stopped_early
    assert len(rep.files_encrypted) <= 8


def test_slow_attack_caught_by_cumulative_score(sandbox: Path):
    eng, rep = _run(sandbox, FileClassifier(use_ml=False), mode="full", delay=600.0)
    assert eng.alerts and eng.alerts[0].rule == "chiffrement lent"


def test_honeyfile_triggers_critical(sandbox: Path):
    from vigie.response import deploy_honeyfiles

    honey = deploy_honeyfiles(sandbox)
    eng = DetectionEngine(FileClassifier(use_ml=False), honeyfiles=honey)
    h = sorted(honey)[0]
    a = eng.handle(FileEvent(1.0, "write", h, pid=1234, process="x.exe"))
    assert a and a.severity == "CRITICAL"
    assert eng.handle(FileEvent(2.0, "write", h, pid=1234, process="x.exe")) is None  # pas de rafale
    assert eng.handle(FileEvent(500.0, "write", h, pid=1234, process="x.exe"))  # réarmé


def test_response_without_pid_only_logs(tmp_path: Path):
    from vigie.engine import Alert
    from vigie.response import Responder

    a = Alert(1.0, "proc:inconnu", None, None, "HIGH", "r", 1.0, [], [])
    assert Responder("kill", tmp_path / "a.jsonl", verbose=False)(a)["result"] == "logged"


@pytest.mark.parametrize("name", sorted(WORKLOADS))
def test_no_false_positive_on_legit_workloads(sandbox: Path, name: str):
    eng = DetectionEngine(FileClassifier(use_ml=False))
    eng.index(sandbox)
    run_workload(name, sandbox, on_event=eng.handle, clock=VirtualClock())
    assert not eng.alerts, f"faux positif sur {name}: {eng.alerts[0].reasons if eng.alerts else ''}"


@pytest.mark.parametrize("delete_originals", [False, True])
def test_new_encrypted_files_alert_only_if_originals_are_destroyed(sandbox: Path, delete_originals: bool):
    """Copies chiffrées au nom sans rapport avec l'original : seule la destruction fait l'attaque."""
    eng = DetectionEngine(FileClassifier(use_ml=False))
    eng.index(sandbox)
    for i, p in enumerate(sorted(sandbox.rglob("*.docx"))[:4]):
        new = sandbox / f"{i:08x}.q9"
        new.write_bytes(os.urandom(20000))
        eng.handle(FileEvent(float(i), "write", str(new), 77, "x.exe"))
        if delete_originals:
            p.unlink()
            eng.handle(FileEvent(i + 0.1, "delete", str(p), 77, "x.exe"))
    assert bool(eng.alerts) is delete_originals


def test_alert_is_valid_ecs(sandbox: Path):
    eng, _ = _run(sandbox, FileClassifier(use_ml=False), mode="intermittent")
    doc = eng.alerts[0].to_ecs()
    json.dumps(doc)
    assert doc["event"]["kind"] == "alert"
    assert doc["threat"]["technique"]["id"] == ["T1486"]


@pytest.mark.parametrize("mode", MODES)
def test_replacing_the_original_is_detected(sandbox: Path, mode: str):
    """Chiffrer à côté puis renommer par-dessus l'original : il disparaît sans « suppression »."""
    eng = DetectionEngine(FileClassifier(use_ml=False))
    eng.index(sandbox)
    SafeRansomwareSimulator(sandbox, mode=mode, strategy="replace", drop_notes=False, on_event=eng.handle,
                            clock=VirtualClock(), should_stop=lambda: bool(eng.alerts)).run()
    assert eng.alerts
    done, same = restore(sandbox)
    assert done == same <= 6


def test_saving_through_a_temporary_file_is_normal(sandbox: Path):
    """Word et Excel enregistrent ainsi : fichier temporaire, puis renommage sur l'original."""
    eng = DetectionEngine(FileClassifier(use_ml=False))
    eng.index(sandbox)
    for i, p in enumerate(x for x in sandbox.rglob("*") if x.suffix in (".docx", ".xlsx", ".txt", ".pdf", ".jpg")):
        tmp = p.with_name(f"~{i}.tmp")
        tmp.write_bytes(p.read_bytes() + (b"\najout\n" if p.suffix == ".txt" else b""))
        eng.handle(FileEvent(1000.0 + i, "write", str(tmp), 7))
        os.replace(tmp, p)
        eng.handle(FileEvent(1000.1 + i, "rename", str(tmp), 7, dest=str(p)))
    assert i > 5 and not eng.alerts


def test_empty_document_is_not_accused(tmp_path: Path):
    """« Nouveau > Document Word » crée un fichier de 0 octet."""
    p = tmp_path / "nouveau.docx"
    p.write_bytes(b"")
    assert not heuristic_verdict(analyze(str(p))).suspicious
    p.write_bytes(os.urandom(20000))
    empty = tmp_path / "vide.docx"
    empty.write_bytes(b"")
    assert heuristic_verdict(analyze(str(p)), analyze(str(empty))).suspicious


def test_tar_zlib_and_windows_patches_are_recognised(tmp_path: Path):
    """Faux positifs trouvés sur NapierOne : tar de fichiers compressés, flux zlib, correctifs PA30."""
    import tarfile
    import zlib
    text, rnd = b"le rapport du projet " * 3000, os.urandom(60000)
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as t:
        for i, m in enumerate([text[: 3000 + i] for i in range(40)] + [rnd]):
            info = tarfile.TarInfo(f"f{i}")
            info.size = len(m)
            t.addfile(info, io.BytesIO(m))
    healthy = {"a.tar": b.getvalue(), "a.tgz": gzip.compress(b.getvalue()), "a.zlib": zlib.compress(text),
               "patch.dll": b"\x12\x34\x56\x78PA30" + rnd}
    for name, data in healthy.items():
        (tmp_path / name).write_bytes(data)
        assert not heuristic_verdict(analyze(str(tmp_path / name))).suspicious, name
    # Chiffré rangé dans un flux zlib valide, et tar chiffré un bloc sur deux après le premier.
    (tmp_path / "cache.zlib").write_bytes(zlib.compress(rnd))
    tar = bytearray(healthy["a.tar"])
    for off in range(4096, len(tar) - 4096, 8192):
        tar[off : off + 4096] = os.urandom(4096)
    (tmp_path / "chiffre.tar").write_bytes(tar)
    for name in ("cache.zlib", "chiffre.tar"):
        assert heuristic_verdict(analyze(str(tmp_path / name))).suspicious, name


def test_app_module_loads():
    """L'application n'est pas lancée par les tests : au moins, son code doit se charger."""
    pytest.importorskip("tkinter")
    import vigie.app  # noqa: F401


@pytest.mark.skipif(sys.platform == "win32", reason="Linux et macOS")
def test_autostart_and_folders_outside_windows(tmp_path: Path, monkeypatch):
    pytest.importorskip("tkinter")
    from vigie import app
    from vigie.guard import folder_problem

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    assert not app.autostart()
    assert app.autostart(True) and "--reduit" in app._autostart_file().read_text(encoding="utf-8")
    assert not app.autostart(False)
    assert folder_problem("/usr/share", tmp_path / "donnees")
    (tmp_path / "Documents").mkdir()
    assert folder_problem(tmp_path / "Documents", tmp_path / "donnees") is None


def test_version_order():
    """Le bouton « Vérifier les mises à jour » compare l'étiquette GitHub à la version installée."""
    from vigie.app import version_key as k

    assert k("v2.0.0-alpha.6") == k("2.0.0a6") > k("v2.0.0-alpha.5")
    assert k("v2.0.0") > k("v2.0.0-alpha.9") and k("v2.1.0-alpha.1") > k("v2.0.0")
    assert k("v2.0.0-alpha.10") > k("v2.0.0-alpha.9") and k("autre") < k("v0.0.1")


def test_tls_without_build_machine_certs(monkeypatch):
    """Paquet lancé chez l'utilisateur : le dossier de certificats de la machine de construction n'existe pas.
    La vérification HTTPS reste complète, avec les certificats du système (hors Windows : son magasin)."""
    import ssl
    from vigie.app import tls_context
    monkeypatch.setenv("SSL_CERT_FILE", "/nulle/part/cert.pem")
    monkeypatch.setenv("SSL_CERT_DIR", "/nulle/part")
    ctx = tls_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    if sys.platform != "win32":
        assert ctx.cert_store_stats()["x509_ca"] > 0


def test_restore_library_path(monkeypatch):
    """Paquet Linux : les programmes lancés par Vigie retrouvent le LD_LIBRARY_PATH d'avant PyInstaller."""
    from vigie.app import restore_library_path
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "platform", "linux")
    env = {"LD_LIBRARY_PATH": "/tmp/_MEI", "LD_LIBRARY_PATH_ORIG": "/opt/lib"}
    restore_library_path(env)
    assert env == {"LD_LIBRARY_PATH": "/opt/lib"}
    env = {"LD_LIBRARY_PATH": "/tmp/_MEI", "HOME": "/h"}
    restore_library_path(env)
    assert env == {"HOME": "/h"}
    monkeypatch.setattr(sys, "platform", "win32")
    env = {"LD_LIBRARY_PATH": "/x"}
    restore_library_path(env)
    assert env == {"LD_LIBRARY_PATH": "/x"}


def test_latest_release_reads_feed(monkeypatch):
    """Le flux Atom de GitHub (pas l'API, limitée par adresse IP) : la plus haute étiquette, alphas comprises."""
    import io
    import urllib.request
    from vigie import app
    feed = (b'<link href="https://github.com/x/vigie/releases/tag/v2.0.0-alpha.9"/>'
            b'<link href="https://github.com/x/vigie/releases/tag/v2.0.0-alpha.10"/>'
            b'<link href="https://github.com/x/vigie/releases/tag/v1.1.0"/>')
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: io.BytesIO(feed))
    assert app.latest_release() == "v2.0.0-alpha.10"
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: io.BytesIO(b"<feed/>"))
    assert app.latest_release() is None


def test_update_check_without_window(monkeypatch, tmp_path):
    """« --essai-maj » : le paquet construit vérifie les mises à jour sans fenêtre (essai de paquets.yml)."""
    from vigie import app
    out = tmp_path / "maj.txt"
    monkeypatch.setattr(sys, "argv", ["vigie-app", "--essai-maj", str(out)])
    monkeypatch.setattr(app, "latest_release", lambda: "v2.0.0-alpha.6")
    app.main()
    assert out.read_text(encoding="utf-8").startswith("v2.0.0-alpha.6\nLD_LIBRARY_PATH=")
    monkeypatch.setattr(app, "latest_release", lambda: 1 / 0)
    app.main()
    assert out.read_text(encoding="utf-8").startswith("erreur : ZeroDivisionError")
