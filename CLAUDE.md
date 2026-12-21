# Vigie : détection de ransomware (projet personnel, open source)

Python 3.13, venv `.venv`. Docs en français. Code dans `src/vigie`, point d'entrée `cli.py`.

- Tests : `.venv/Scripts/python -m pytest -q` (~3 min). Banc : `vigie bench` (15-40 min, réécrit `models/` et `results/`).
- Vrais fichiers : `--real-dir` (réglage, Govdocs1 thread0) et `--valid-dir` (validation, thread1). Non conservés sur le disque. `models/real_features.npz` garde les mesures de thread0 : à régénérer si `FEATURE_NAMES` change.
- App grand public : `app.py` (fenêtre) + `guard.py` (logique) + `vault.py` (copies). Règles seules, sans ML. Ne jamais exécuter `halt_computer` pour de vrai dans un test.
- Exe : `construire-exe.ps1` (dossier + zip ; le mode fichier unique démarre en 20 s).
- Règles d'abord (`model.py`) ; ML seulement sans pré-image, seuil 0,9 : ailleurs il n'apporte rien ou accuse à tort.
- Ne jamais marquer les fichiers attaqués (extension, pied de page) dans `bench.py` : fuite d'étiquette déjà arrivée.
- Ne jamais geler un PID deviné (`response.py`).
- Réglage modifié après lecture des résultats : valider sur de nouvelles graines (1, 2, 3, 5, 11-13, 21-23, 31-33, 41-43 déjà vues ; thread0 et thread1 aussi).
- Service Windows (Rust) : `service/`. Compiler aussi avec `CARGO_ENCODED_RUSTFLAGS="-Cdlltool=C:/Program Files/LLVM/bin/llvm-dlltool.exe"` (windows-sys en raw-dylib ; le dlltool de rustup échoue faute de `as`). Tout le `unsafe` dans `win.rs`. Essai réel : `tests/essai_service.py` (lanceur administrateur, une demande UAC).
- Moteur Rust : `moteur/`. Compiler avec `CARGO_TARGET_DIR=C:/Users/hp/AppData/Local/vigie-target` (l'accent du chemin casse `ld`). `tests/test_moteur.py` (~6 min) compare Rust et Python : toute règle changée d'un côté l'est aussi de l'autre.

## État / Suite
- Multiplateforme (21 décembre 2026) : l'application tourne sous Windows, Linux et macOS ; la protection renforcée (gel, ETW) reste Windows seulement. CI GitHub Actions `tests.yml` (3 systèmes, parité Rust incluse) ; `paquets.yml` construit Vigie-windows.zip, Vigie-linux.tar.gz, Vigie-macos.zip à chaque étiquette v*. macOS jamais lancé à la main.
- Vigie 2 (branche `vigie-2`) : moteur Rust (0 écart avec Python), service Windows qui gèle l'auteur (essais réels : 7 façons de chiffrer gelées, 0 fausse alerte ; installation réelle validée), copies réservées au service, application reliée au service, validation NapierOne (30 familles réelles). Résultats dans README et ARCHITECTURE.
- NapierOne : TAR, ZLIB et correctifs PA30 reconnus après lecture des résultats ; validés sur 977 fichiers NapierOne neufs (3 accusés : CSS/SVG en Base64, règle non retouchée ; tout nouveau réglage demande encore d'autres fichiers). PNG tronqués à 1 Mio par le corpus : accusés à juste titre.
- Publié le 20 décembre 2026 : github.com/asaphfelix03-beep/vigie (public, branche par défaut vigie-2, release v2.0.0-alpha.1 avec Vigie.zip, licence MIT au pseudonyme asaphfelix03-beep). Pousser avec `git -c http.sslBackend=schannel push` (OpenSSL refuse le certificat). Reste : clic manuel dans l'application avec le vrai service ; signer les exe.
- Limites connues : gel après coup (pas de pilote), attaquant administrateur, un seul utilisateur par PC, partage SMB = alerte sans gel.
- Idées : icône près de l'horloge, règles dans un SIEM.
- Projet 2 prévu : diagnostic de préparation post-quantique.
