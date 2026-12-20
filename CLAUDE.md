# Vigie : détection de ransomware (projet de fin d'études)

Python 3.13, venv `.venv`. Docs en français. Code dans `src/vigie`, point d'entrée `cli.py`.

- Tests : `.venv/Scripts/python -m pytest -q` (~3 min). Banc : `vigie bench` (15-40 min, réécrit `models/` et `results/`).
- Vrais fichiers : `--real-dir` (réglage, Govdocs1 thread0) et `--valid-dir` (validation, thread1). Non conservés sur le disque. `models/real_features.npz` garde les mesures de thread0 : à régénérer si `FEATURE_NAMES` change.
- App grand public : `app.py` (fenêtre) + `guard.py` (logique) + `vault.py` (copies). Règles seules, sans ML. Ne jamais exécuter `halt_computer` pour de vrai dans un test.
- Exe : `construire-exe.ps1` (dossier + zip ; le mode fichier unique démarre en 20 s).
- Règles d'abord (`model.py`) ; ML seulement sans pré-image, seuil 0,9 : ailleurs il n'apporte rien ou accuse à tort.
- Ne jamais marquer les fichiers attaqués (extension, pied de page) dans `bench.py` : fuite d'étiquette déjà arrivée.
- Ne jamais geler un PID deviné (`response.py`).
- Réglage modifié après lecture des résultats : valider sur de nouvelles graines (1, 2, 3, 5, 11-13, 21-23, 31-33, 41-43 déjà vues ; thread0 et thread1 aussi).

## État / Suite
- Fait (1.1) : contrôles de structure par format, contenu des ZIP, validation sur vrais fichiers, application grand public, exe, 63 tests.
- À faire : tester le capteur ETW en administrateur ; vrais DOCX/XLSX et vidéos ; exécuter les règles dans un SIEM ; signer l'exe.
- Idées : agréger par arbre de processus, icône près de l'horloge.
- Projet 2 prévu : diagnostic de préparation post-quantique.
