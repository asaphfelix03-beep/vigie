"""Essai réel du service (sous Windows, demande une fois les droits administrateur ; ailleurs, passe par sudo).

De vrais programmes chiffrent des bacs à sable jetables ; le service doit les geler. Mesure le nombre de
fichiers touchés avant le gel. Hors de pytest : il faut accepter la fenêtre de Windows.

    python tests/essai_service.py <vigie-service> <dossier de travail> [scénario...]

Le scénario « installation » installe le service pour de vrai (Linux et macOS, machine jetable) : gel, ordres,
récupération des fichiers, désinstallation.

Sous Windows, le lanceur administrateur reste ouvert (2 h au plus, ou jusqu'au fichier « fin ») : relancer le script réutilise
le même accord. Il n'exécute que vigie-service.exe.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import mmap
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from vigie.corpus import generate_corpus  # noqa: E402
from vigie.sandbox import iter_sandbox_files, require_sandbox  # noqa: E402

ATTACKS = {  # scénario -> nombre de programmes qui attaquent ensemble
    "inplace": 1, "copy": 1, "replace": 1, "projection": 1, "nom-court": 1, "jamais-ferme": 1, "reparti": 4,
}
SCENARIOS = [*ATTACKS, "normal"]
if sys.platform != "win32":
    SCENARIOS.remove("nom-court")  # noms courts : Windows seulement


def short(path: Path) -> Path:
    buf = ctypes.create_unicode_buffer(1024)
    ctypes.windll.kernel32.GetShortPathNameW(str(path), buf, 1024)
    return Path(buf.value)


def act(kind: str, root: Path, part: int, parts: int) -> None:
    """Le programme attaquant (ou normal), dans son propre processus."""
    root = require_sandbox(root)
    files = sorted(iter_sandbox_files(root))[part::parts]
    if kind in ("inplace", "copy", "replace"):
        from vigie.simulator import SafeRansomwareSimulator

        SafeRansomwareSimulator(root, strategy=kind).run()
        return
    if kind == "nom-court":
        files = [short(p.parent) / p.name for p in files]
    kept = []
    for p in files:
        if kind == "normal":  # enregistre, renomme et supprime comme un logiciel ordinaire
            data = p.read_bytes()
            tmp = p.with_name("~" + p.name)
            tmp.write_bytes(data)
            os.replace(tmp, p)
            p.with_name("copie " + p.name).write_bytes(data)
            p.with_name("copie " + p.name).unlink()
            continue
        f = open(p, "r+b")
        noise = os.urandom(p.stat().st_size)
        if kind == "projection" and noise:
            with mmap.mmap(f.fileno(), 0) as m:
                m[:] = noise
        else:
            f.write(noise)
            f.flush()
        if kind == "jamais-ferme":
            kept.append(f)
        else:
            f.close()
    time.sleep(8)  # laisse au service le temps de juger avant la fin du programme


def hashes(root: Path) -> dict[Path, str]:
    return {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in iter_sandbox_files(root)}


def state(data: Path) -> dict:
    try:
        return json.loads((data / "etat.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def wait(what, seconds: float):
    end = time.time() + seconds
    while time.time() < end:
        if r := what():
            return r
        time.sleep(0.05)
    return None


def ask(work: Path, *args: str, stop: Path | None = None) -> Path:
    """Fait lancer le service en administrateur. Renvoie le fichier qui recevra son code."""
    n = len(list(work.glob("*.json"))) + len(list(work.glob("*.fait")))
    req = work / f"demande-{n:03d}.json"
    if sys.platform != "win32":
        req.touch()
        p = subprocess.Popen(["sudo", "-n", os.environ["VIGIE_SERVICE"], *args])

        def follow():
            while p.poll() is None and not (stop and stop.exists()):
                time.sleep(0.1)
            if p.poll() is None:
                # Le service lui-même : sudo ne transmet pas toujours l'arrêt.
                subprocess.run(["sudo", "-n", "pkill", "-f", " ".join(args)])
            req.with_suffix(".fait").write_text(str(p.wait()))

        threading.Thread(target=follow, daemon=True).start()
        return req.with_suffix(".fait")
    req.with_suffix(".tmp").write_text(json.dumps({"args": list(args), "arret": str(stop or "")}), encoding="utf-8")
    req.with_suffix(".tmp").replace(req)
    return req.with_suffix(".fait")


def done(answer: Path, seconds: float = 600) -> int | None:
    def read():
        try:
            return answer.read_text(encoding="utf-8-sig").strip()
        except OSError:  # pas encore écrit, ou encore ouvert par le lanceur
            return None

    code = wait(read, seconds)
    return None if code is None else int(code)


def scenario(kind: str, base: Path, work: Path) -> dict:
    docs, data = base / "documents", base / "donnees"
    t_start = time.time()
    answer = ask(work, "essai", str(docs), str(data), "900", str(base / "journal.jsonl"), stop=base / "arret")
    # Premier lancement d'un programme non signé : l'antivirus peut le retenir plusieurs minutes.
    if not wait(lambda: state(data).get("proteges") and not state(data)["inventaire"], 600):
        (base / "arret").touch()
        return {"scenario": kind, "echec": "le service n'a pas démarré", "code": done(answer, 30)}
    started = round(time.time() - t_start, 1)
    time.sleep(1)
    before, n = hashes(docs), ATTACKS.get(kind, 1)
    # sys._base_executable : le python d'un venv relance un enfant, dont le numéro serait inconnu.
    python = getattr(sys, "_base_executable", sys.executable)
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(p for p in sys.path if p)}
    t0 = time.time()
    procs = [subprocess.Popen([python, __file__, "--agir", kind, str(docs), str(i), str(n)], env=env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for i in range(n)]
    pids = {p.pid for p in procs}

    def settled():
        frozen = {p["pid"] for p in state(data).get("programmes", []) if p["etat"] == "gelé"}
        return all(p.pid in frozen or p.poll() is not None for p in procs)

    wait(settled, 120)
    time.sleep(1)  # un programme gelé ne doit plus rien écrire
    s = state(data)
    frozen = {p["pid"] for p in s.get("programmes", []) if p["etat"] == "gelé"}
    for p in procs:  # nos propres attaquants, gelés ou non
        if p.poll() is None:
            p.kill()
        p.wait()
    after = hashes(docs)
    (base / "arret").touch()
    code = done(answer, 60)
    log = [json.loads(x) for x in (base / "journal.jsonl").read_text(encoding="utf-8").splitlines() if x.endswith("}")]
    delays = sorted(x["recu"] - x["ts"] for x in log if "recu" in x)
    return {
        "scenario": kind, "fichiers": len(before), "touches": sum(after.get(p) != h for p, h in before.items()),
        "programmes": n, "geles": len(frozen & pids), "geles_a_tort": len(frozen - pids),
        "alerte": (s.get("alerte") or {}).get("regle"), "perdus": s.get("perdus"), "duree_s": round(time.time() - t0, 1),
        "demarrage_s": started, "retard_median_ms": round(1000 * delays[len(delays) // 2]) if delays else None,
        "evenements": len(delays), "bruts": sum(x.get("op") == "brut" for x in log), "code": code,
    }


def installation(exe: str, base: Path) -> dict:
    """Le service installé pour de vrai, vu depuis l'application, avec les droits de l'utilisateur."""
    from vigie import service

    docs = [base / "un", base / "deux"]
    for i, d in enumerate(docs):
        generate_corpus(d, 60, seed=200 + i)
    originals = {p.name: h for p, h in hashes(docs[0]).items()}

    def admin(*args: str) -> int:
        return subprocess.run(["sudo", "-n", exe, *args]).returncode

    def attack(root: Path) -> subprocess.Popen:
        env = {**os.environ, "PYTHONPATH": os.pathsep.join(p for p in sys.path if p)}
        p = subprocess.Popen([getattr(sys, "_base_executable", sys.executable), __file__, "--agir", "reparti", str(root), "0", "1"], env=env)
        frozen = wait(lambda: any(x["pid"] == p.pid and x["etat"] == "gelé" for x in state(service.DATA).get("programmes", [])), 30)
        assert frozen, state(service.DATA)
        return p

    def stopped(p: subprocess.Popen) -> bool:
        return subprocess.run(["ps", "-o", "stat=", "-p", str(p.pid)], capture_output=True, text=True).stdout.startswith("T")

    out: dict = {"scenario": "installation"}
    if os.environ.get("VIGIE_PKEXEC"):  # comme le bouton de l'application, sans la fenêtre du mot de passe
        service.binary = lambda: Path(exe).resolve()
        assert (r := service.install([str(d) for d in docs])) == "ok", r
    else:
        assert admin("installer", "--uid", str(os.getuid()), *map(str, docs)) == 0, "installation"
    try:
        assert service.installed()
        if sys.platform == "darwin" and (refused := service.ServiceGuard(lambda a: None).errors):
            # L'autorisation que l'utilisateur donnerait dans Réglages Système. Les Mac de GitHub ne l'exigent pas.
            assert "autorisation" in refused[0], refused
            row = f"VALUES('kTCCServiceSystemPolicyAllFiles','{service.PROGRAM}',1,2,4,1,'UNUSED',0)"
            cols = "service,client,client_type,auth_value,auth_reason,auth_version,indirect_object_identifier,flags"
            subprocess.run(["sudo", "sqlite3", "/Library/Application Support/com.apple.TCC/TCC.db",
                            f"INSERT INTO access({cols}) {row}"], check=True)
            assert wait(lambda: not service.ServiceGuard(lambda a: None).errors, 90), "autorisation sans effet"
            time.sleep(3)
            assert not service.ServiceGuard(lambda a: None).errors
        assert wait(lambda: not state(service.DATA).get("inventaire", True), 60), "inventaire"
        time.sleep(1)
        for f in ("ordre", "etat.json", "config.json"):
            try:
                (service.DATA / f).write_text("normal")
                raise AssertionError(f"{f} : modifiable sans être administrateur")
            except PermissionError:
                pass
        assert subprocess.run([service.PROGRAM, "normal"], capture_output=True).returncode != 0, "ordre sans droits"

        p = attack(docs[0])
        assert stopped(p), "le programme tourne encore"
        out["touches"] = sum(originals[q.name] != h for q, h in hashes(docs[0]).items())
        guard = service.ServiceGuard(lambda a: None)
        assert guard.alert and not guard.errors
        ok, failed = guard.recover(base / "recupere")
        back = {hashlib.sha256(q.read_bytes()).hexdigest() for q in (base / "recupere").rglob("*") if q.is_file()}
        assert not failed and ok >= out["touches"] and back <= set(originals.values()), (ok, failed)
        out["recuperes"] = ok
        assert admin("normal") == 0 and wait(lambda: not stopped(p), 5), "le programme devait repartir"
        p.kill()
        p.wait()

        p = attack(docs[1])
        assert admin("terminer") == 0 and wait(lambda: p.poll() is not None, 5) and p.returncode == -9, "arrêt définitif"
        assert admin("fini") == 0 and wait(lambda: state(service.DATA).get("alerte", 1) is None, 5), "fin de l'attaque"
        out["ordres"], out["perdus"] = "ok", state(service.DATA).get("perdus")
    finally:
        assert admin("desinstaller", "--copies") == 0
    assert not service.PROGRAM.exists() and not service.DATA.exists()
    return out


# Lanceur administrateur : n'exécute que vigie-service.exe, à la demande de ce script, 2 h au plus.
LAUNCHER = """$work = '{work}'
$exe = '{exe}'
$end = (Get-Date).AddHours(2)
Set-Content "$work\\lanceur.actif" $PID
while ((Get-Date) -lt $end -and -not (Test-Path "$work\\fin")) {{
    $req = Get-ChildItem "$work\\demande-*.json" | Sort-Object Name | Select-Object -First 1
    if (-not $req) {{ Start-Sleep -Milliseconds 200; continue }}
    $job = Get-Content $req.FullName -Raw | ConvertFrom-Json
    $out = [IO.Path]::ChangeExtension($req.FullName, '.sortie')
    $quoted = ($job.args | ForEach-Object {{ '"' + $_ + '"' }}) -join ' '
    $p = Start-Process $exe -ArgumentList $quoted -PassThru -WindowStyle Hidden -RedirectStandardError $out
    $null = $p.Handle  # sans cela, PowerShell perd le code de sortie
    while (-not $p.HasExited -and -not ($job.arret -and (Test-Path $job.arret))) {{ Start-Sleep -Milliseconds 100 }}
    if (-not $p.HasExited) {{ Stop-Process -Id $p.Id -Force }}
    $p.WaitForExit()
    Remove-Item $req.FullName
    Set-Content ([IO.Path]::ChangeExtension($req.FullName, '.fait')) $p.ExitCode
}}
logman stop Vigie-Fichiers -ets
Remove-Item "$work\\lanceur.actif"
"""


def launcher(work: Path, exe: str) -> None:
    """Demande une fois les droits administrateur ; le lanceur sert ensuite tout l'essai."""
    if (work / "lanceur.actif").exists():
        return
    script = work / "lanceur.ps1"
    script.write_text(LAUNCHER.format(work=work, exe=Path(exe).resolve()), encoding="utf-8-sig")
    args = f'-NoProfile -ExecutionPolicy Bypass -File "{script}"'
    if ctypes.windll.shell32.ShellExecuteW(None, "runas", "powershell.exe", args, None, 0) <= 32:
        sys.exit("Droits administrateur refusés : essai annulé.")
    if not wait(lambda: (work / "lanceur.actif").exists(), 3600):
        sys.exit("Le lanceur administrateur n'a pas démarré.")


def main(exe: str, work: str, *names: str) -> None:
    work = Path(work).resolve()
    work.mkdir(parents=True, exist_ok=True)
    # « tour2 » en premier : nouveaux bacs à sable, même lanceur.
    tour = work / names[0] if names and names[0].startswith("tour") else work
    names = [n for n in names if not n.startswith("tour")] or SCENARIOS
    if "installation" in names:
        names.remove("installation")
        print(json.dumps(installation(exe, work / "installation"), ensure_ascii=False), flush=True)
    for s in names:
        if not (tour / s / "documents").exists():
            generate_corpus(tour / s / "documents", 150, seed=100 + SCENARIOS.index(s))
    if sys.platform == "win32":
        launcher(work, exe)
    os.environ["VIGIE_SERVICE"] = str(Path(exe).resolve())
    failed = []
    for s in names:
        r = scenario(s, tour / s, work)
        print(json.dumps(r, ensure_ascii=False), flush=True)
        if r.get("echec") or r["geles_a_tort"] or r["geles"] != (r["programmes"] if s in ATTACKS else 0):
            failed.append(s)
    if failed:
        sys.exit(f"Échec : {', '.join(failed)}")


if __name__ == "__main__":
    if sys.argv[1] == "--agir":
        act(sys.argv[2], Path(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]))
    else:
        main(*sys.argv[1:])
