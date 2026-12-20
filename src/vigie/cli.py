"""Interface en ligne de commande : ``vigie <commande>``."""

from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from . import __version__


def _cmd_corpus(a):
    from .corpus import generate_corpus

    root = generate_corpus(a.dir, a.files, a.seed)
    print(f"Bac à sable créé : {root} ({a.files} fichiers, graine {a.seed})")


def _cmd_simulate(a):
    from .simulator import SafeRansomwareSimulator

    sim = SafeRansomwareSimulator(a.dir, mode=a.mode, strategy=a.strategy, delay=a.delay,
                                  order=a.order, seed=a.seed)
    print(f"[simulateur] pid {sim.pid} — mode {a.mode}, stratégie {a.strategy}, bac à sable {sim.root}")
    rep = sim.run()
    print(f"[simulateur] {len(rep.files_encrypted)} fichiers chiffrés (réversible : vigie restore {a.dir})")


def _cmd_restore(a):
    from .simulator import restore

    n, ok = restore(a.dir)
    print(f"{n} fichiers restaurés, {ok} vérifiés identiques à l'original (SHA-256)")
    if n != ok:
        sys.exit(1)


def _cmd_analyze(a):
    from .features import analyze
    from .model import FileClassifier

    clf = FileClassifier(use_ml=not a.no_ml)
    for f in a.files:
        p = analyze(f)
        if p is None:
            print(f"{f}: illisible")
            continue
        v = clf.verdict(p)
        flag = "SUSPECT" if v.suspicious else "ok"
        print(f"{f}\n  verdict : {flag} (score {v.score:.2f}, moteur {clf.mode})")
        print(f"  format : {p.magic_format} (attendu {p.expected_format}), entropie {p.sampled_entropy:.2f}, "
              f"blocs aléatoires {p.frac_uniform_blocks:.0%}, structure {p.structure_ok}, contrôle profond {p.deep_valid}")
        for r in v.reasons:
            print(f"  • {r}")


def _cmd_bench(a):
    from .bench import run_benchmark

    run_benchmark(a.out, a.model, a.train_files, a.proc_files, tuple(a.seeds), a.train_seed, a.real_dir,
                  a.valid_dir)


def _start(a, root: Path, pid_source=lambda: None):
    """Moteur + capteur. ``pid_source`` : PID connu par ailleurs (démo), sinon celui du capteur."""
    from .engine import DetectionEngine
    from .model import FileClassifier
    from .response import Responder, deploy_honeyfiles

    responder = Responder(a.response, a.log)
    clf = FileClassifier(use_ml=not a.no_ml)
    honey = deploy_honeyfiles(root) if a.honeyfiles else set()
    engine = DetectionEngine(clf, on_alert=lambda al: responder(al, pid=pid_source()), honeyfiles=honey)
    n = engine.index(root)
    print(f"[vigie] {n} fichiers indexés (pré-images), {len(honey)} fichiers-pièges, moteur {clf.mode}, "
          f"capteur {a.sensor}, réponse {a.response}")
    if a.sensor == "etw":
        from .sensors.etw_sensor import EtwSensor as Sensor
    else:
        from .sensors.watchdog_sensor import WatchdogSensor as Sensor
    return engine, Sensor(str(root), engine.handle)


def _cmd_watch(a):
    if a.sensor == "watchdog" and a.response != "alert":
        sys.exit("Le capteur watchdog ne connaît pas le PID : --response suspend/kill exige --sensor etw (administrateur).")
    root = Path(a.dir).resolve()
    engine, sensor = _start(a, root)
    print(f"[vigie] surveillance de {root} — Ctrl+C pour arrêter")
    try:
        sensor.run(a.duration)
    except KeyboardInterrupt:
        pass
    print(f"[vigie] arrêt — {len(engine.alerts)} alerte(s)")


def _cmd_demo(a):
    """Démo de bout en bout : corpus, surveillance, attaque simulée dans un
    processus séparé, gel du processus par Vigie, bilan, restauration."""
    import psutil

    from .corpus import generate_corpus
    from .simulator import restore

    root = Path(a.dir or tempfile.mkdtemp(prefix="vigie_demo_")) / "victime"
    generate_corpus(root, a.files, seed=42)
    total = sum(1 for p in root.rglob("*") if p.is_file() and not p.name.startswith("."))
    child: list[subprocess.Popen] = []

    def tree() -> list[psutil.Process]:
        try:  # le python.exe d'un venv relance un enfant : c'est lui qui chiffre
            p = psutil.Process(child[0].pid)
            return [p] + p.children(recursive=True)
        except (IndexError, psutil.Error):
            return []

    # Sans ETW, la démo fournit elle-même le PID du simulateur qu'elle a lancé.
    engine, sensor = _start(a, root, lambda: tree()[-1].pid if tree() else None)
    threading.Thread(target=sensor.run, daemon=True).start()
    time.sleep(1.0)
    print(f"\n[démo] lancement du simulateur ({a.mode}) dans un processus séparé…")
    child.append(subprocess.Popen([sys.executable, "-m", "vigie", "simulate", str(root), "--mode", a.mode,
                                   "--delay", str(a.delay)], stdout=subprocess.DEVNULL))
    try:
        t0 = time.time()
        while child[0].poll() is None and not engine.alerts and time.time() - t0 < 120:
            time.sleep(0.05)
        time.sleep(1.0)  # laisse les derniers événements arriver
    finally:
        sensor.stop()
        for p in tree():
            try:
                p.kill()
            except psutil.Error:
                pass
        child[0].wait(10)
    journal = root / ".vigie-journal.jsonl"
    lost = len(journal.read_text(encoding="utf-8").splitlines()) if journal.exists() else 0
    print(f"\n[démo] {'attaque stoppée' if engine.alerts else 'ATTAQUE NON DÉTECTÉE'} : {lost} fichier(s) "
          f"chiffré(s) sur {total}")
    n, ok = restore(root)
    print(f"[démo] restauration : {ok}/{n} fichiers vérifiés identiques. Dossier : {root}")
    if not engine.alerts or n != ok:
        sys.exit(1)


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(prog="vigie", description="Détection précoce de ransomware")
    ap.add_argument("--version", action="version", version=f"vigie {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("corpus", help="créer un bac à sable peuplé de fichiers réalistes")
    p.add_argument("dir")
    p.add_argument("--files", type=int, default=200)
    p.add_argument("--seed", type=int, default=1)
    p.set_defaults(fn=_cmd_corpus)

    from .simulator import MODES, STRATEGIES

    p = sub.add_parser("simulate", help="lancer le simulateur de ransomware (bac à sable uniquement)")
    p.add_argument("dir")
    p.add_argument("--mode", choices=MODES, default="full")
    p.add_argument("--strategy", choices=STRATEGIES, default="inplace")
    p.add_argument("--delay", type=float, default=0.0, help="pause entre deux fichiers (s)")
    p.add_argument("--order", choices=("sorted", "random"), default="sorted")
    p.add_argument("--seed", type=int, default=0)
    p.set_defaults(fn=_cmd_simulate)

    p = sub.add_parser("restore", help="restaurer un bac à sable chiffré par le simulateur")
    p.add_argument("dir")
    p.set_defaults(fn=_cmd_restore)

    p = sub.add_parser("analyze", help="analyser des fichiers et expliquer le verdict")
    p.add_argument("files", nargs="+")
    p.add_argument("--no-ml", action="store_true")
    p.set_defaults(fn=_cmd_analyze)

    p = sub.add_parser("bench", help="banc d'essai complet + entraînement du modèle")
    p.add_argument("--out", default="results")
    p.add_argument("--model", default="models/vigie_rf.joblib")
    p.add_argument("--train-files", type=int, default=300)
    p.add_argument("--proc-files", type=int, default=120)
    p.add_argument("--seeds", type=int, nargs="+", default=[41, 42, 43])
    p.add_argument("--train-seed", type=int, default=2)
    p.add_argument("--real-dir", default=None,
                   help="vrais fichiers ajoutés à l'entraînement")
    p.add_argument("--valid-dir", default=None, help="autres vrais fichiers, pour la validation seulement")
    p.set_defaults(fn=_cmd_bench)

    for name, fn, hlp in (("watch", _cmd_watch, "surveiller un dossier en temps réel"),
                          ("demo", _cmd_demo, "démonstration de bout en bout")):
        p = sub.add_parser(name, help=hlp)
        if name == "watch":
            p.add_argument("dir")
            p.add_argument("--duration", type=float, default=None)
        else:
            p.add_argument("--dir", default=None)
            p.add_argument("--files", type=int, default=150)
            p.add_argument("--mode", choices=MODES, default="intermittent")
            p.add_argument("--delay", type=float, default=0.05)
        p.add_argument("--sensor", choices=("watchdog", "etw"), default="watchdog")
        p.add_argument("--honeyfiles", action="store_true", help="déposer des fichiers-pièges")
        p.add_argument("--response", choices=("alert", "suspend", "kill"),
                       default="suspend" if name == "demo" else "alert")
        p.add_argument("--log", default="results/alerts.jsonl")
        p.add_argument("--no-ml", action="store_true")
        p.set_defaults(fn=fn)

    a = ap.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
