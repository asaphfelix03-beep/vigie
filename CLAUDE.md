# Vigie : détection de ransomware (projet de fin d'études)

Python 3.13, venv `.venv`. Docs en français. Code dans `src/vigie`, point d'entrée `cli.py`.

- Tests : `.venv/Scripts/python -m pytest -q` (~1-2 min). Banc : `vigie bench` (~8 min, réécrit `models/` et `results/`).
- Règles d'abord, ML en renfort (`model.py`) : le ML seul ne généralise pas aux modes d'attaque inédits.
- Ne jamais marquer les fichiers attaqués (extension, pied de page) dans `bench.py` : fuite d'étiquette déjà arrivée.
- Ne jamais geler un PID deviné (`response.py`).
- Réglage modifié après lecture des résultats : valider sur de nouvelles graines (1, 2, 3, 5, 11-13, 21-23 déjà vues).

## État / Suite
- Fait : moteur, simulateur réversible, banc, 41 tests, règles SOC, docs, démo.
- À faire : tester le capteur ETW en administrateur ; banc sur corpus réel ; exécuter les règles dans un SIEM.
- Idées : inspecter le contenu des ZIP, agréger par arbre de processus.
- Projet 2 prévu : diagnostic de préparation post-quantique.
