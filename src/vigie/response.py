"""Réponse automatique et fichiers-pièges.

Vigie n'agit que sur un PID fourni par le capteur, jamais sur un PID deviné :
geler le mauvais processus ferait plus de dégâts que de ne pas réagir.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

import psutil

from .engine import Alert

# Jamais suspendus ni tués : les arrêter ferait tomber le système.
PROTECTED = frozenset({
    "system", "system idle process", "registry", "smss.exe", "csrss.exe", "wininit.exe",
    "services.exe", "lsass.exe", "winlogon.exe", "svchost.exe", "fontdrvhost.exe", "dwm.exe",
    "memory compression", "secure system",
})


class Responder:
    """Journalise l'alerte (JSON ECS, une ligne par alerte) et agit sur le processus.

    Modes : ``alert`` (journal seul), ``suspend`` (gèle le processus : réversible,
    préserve la mémoire pour l'investigation et la récupération de clé),
    ``kill`` (termine le processus).
    """

    def __init__(self, mode: str = "alert", log_path: Optional[str | Path] = None, verbose: bool = True):
        if mode not in ("alert", "suspend", "kill"):
            raise ValueError("mode de réponse : alert | suspend | kill")
        self.mode, self.verbose = mode, verbose
        self.log_path = Path(log_path) if log_path else None
        self.actions: list[dict] = []

    def __call__(self, alert: Alert, pid: Optional[int] = None) -> dict:
        pid = alert.pid if alert.pid is not None else pid
        action = {"mode": self.mode, "pid": pid, "result": "logged"}
        if self.mode != "alert" and pid is not None:
            action["result"] = self._act(pid)
        record = alert.to_ecs()
        record["vigie"]["response"] = action
        if pid is not None and record["process"]["pid"] is None:
            record["process"]["pid"] = pid
        if self.log_path:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
        if self.verbose:
            print(f"\n[VIGIE] ALERTE {alert.severity} — {alert.rule} — processus {alert.process or '?'} (pid {pid})")
            for r in alert.reasons:
                print(f"        • {r}")
            print(f"        réponse : {action['result']}")
        self.actions.append(action)
        return action

    def _act(self, pid: int) -> str:
        if pid in (0, 4, os.getpid()):
            return "refusé (processus protégé)"
        try:
            proc = psutil.Process(pid)
            if proc.name().lower() in PROTECTED:
                return f"refusé (processus système protégé : {proc.name()})"
            if self.mode == "suspend":
                proc.suspend()
                return "processus suspendu"
            proc.kill()
            return "processus terminé"
        except psutil.NoSuchProcess:
            return "processus déjà terminé"
        except psutil.AccessDenied:
            return "accès refusé (relancer Vigie en administrateur)"


HONEY_NAMES = ["!0000-comptes-bancaires.docx", "~zzzz-mots-de-passe.xlsx"]


def deploy_honeyfiles(root: str | Path, max_dirs: int = 50) -> set[str]:
    """Dépose des fichiers-pièges en tête et en fin d'ordre alphabétique de
    chaque dossier (les ransomwares parcourent souvent les dossiers triés)."""
    from .corpus import _ooxml
    import random

    rng = random.Random(7)
    created: set[str] = set()
    dirs = [Path(d) for d, _, _ in os.walk(root)][:max_dirs]
    for d in dirs:
        for name in HONEY_NAMES:
            p = d / name
            if not p.exists():
                p.write_bytes(_ooxml(rng, "docx" if name.endswith("docx") else "xlsx", 6000))
            created.add(str(p))
    return created
