"""Essai réel du service (Windows, demande une fois les droits administrateur).

De vrais programmes chiffrent des bacs à sable jetables ; le service doit les geler. Mesure le nombre de
fichiers touchés avant le gel. Hors de pytest : il faut accepter la fenêtre de Windows.

    python tests/essai_service.py <vigie-service.exe> <dossier de travail> [scénario...]

Le lanceur administrateur reste ouvert (2 h au plus, ou jusqu'au fichier « fin ») : relancer le script réutilise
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
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from vigie.corpus import generate_corpus  # noqa: E402
from vigie.sandbox import iter_sandbox_files, require_sandbox  # noqa: E402

ATTACKS = {  # scénario -> nombre de programmes qui attaquent ensemble
    "inplace": 1, "copy": 1, "replace": 1, "projection": 1, "nom-court": 1, "jamais-ferme": 1, "reparti": 4,
}
SCENARIOS = [*ATTACKS, "normal"]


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
    """Fait lancer vigie-service.exe par le lanceur administrateur. Renvoie le fichier qui recevra son code."""
    n = len(list(work.glob("*.json"))) + len(list(work.glob("*.fait")))
    req = work / f"demande-{n:03d}.json"
    req.with_suffix(".tmp").write_text(json.dumps({"args": list(args), "arret": str(stop or "")}), encoding="utf-8")
    req.with_suffix(".tmp").replace(req)
    return req.with_suffix(".fait")


def done(answer: Path, seconds: float = 600) -> int | None:
    code = wait(lambda: answer.exists() and answer.read_text(encoding="utf-8-sig").strip(), seconds)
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
    for s in names:
        if not (tour / s / "documents").exists():
            generate_corpus(tour / s / "documents", 150, seed=100 + SCENARIOS.index(s))
    launcher(work, exe)
    for s in names:
        print(json.dumps(scenario(s, tour / s, work), ensure_ascii=False), flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "--agir":
        act(sys.argv[2], Path(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]))
    else:
        main(*sys.argv[1:])
