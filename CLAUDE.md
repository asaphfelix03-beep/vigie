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
- Moteur Rust : `moteur/`. Compiler avec `CARGO_TARGET_DIR=C:/Users/hp/AppData/Local/vigie-target` (l'accent du chemin casse `ld`). `tests/test_moteur.py` (~6 min) compare Rust et Python : toute règle changée d'un côté l'est aussi de l'autre.

## État / Suite
- Vigie 2 (branche `vigie-2`), 5 étapes : 1. moteur Rust (fait, 0 écart avec Python) ; 2. service Windows qui gèle l'attaquant : d'abord un petit essai ETW en administrateur ; 3. copies réservées au service ; 4. application + installateur ; 5. validation sur DOCX, vidéos et archives récents. Puis publication : rien en ligne sans accord explicite.
- Corrigé après 1.1 (absent de l'étiquette `v1.1.0`) : ZIP à mot de passe ou méthode inconnue accusés à tort, bombe de décompression non bornée.
- Défaut connu, dans les deux moteurs : un fichier déjà sans en-tête avant (DOCX vide créé par Windows) reste noté 0,5. Le corriger demande de revalider sur de nouveaux fichiers (étape 5).
- Fait (1.1) : contrôles de structure par format, contenu des ZIP, validation sur vrais fichiers, application grand public, exe, 63 tests.
- À faire : tester le capteur ETW en administrateur ; vrais DOCX/XLSX et vidéos ; exécuter les règles dans un SIEM ; signer l'exe.
- Idées : agréger par arbre de processus, icône près de l'horloge.
- Projet 2 prévu : diagnostic de préparation post-quantique.
