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
- Service (Rust) : `service/`, commun aux 3 systèmes (`guard.rs`, `vault.rs`) ; propres au système : `win.rs`/`unix.rs` (tout le `unsafe`), `watch*.rs` (ETW, fanotify, eslogger), `setup*.rs`. Sous Windows, compiler avec `CARGO_ENCODED_RUSTFLAGS="-Cdlltool=C:/Program Files/LLVM/bin/llvm-dlltool.exe"` (windows-sys en raw-dylib). Linux et macOS se vérifient d'ici avec `cargo check --tests --target x86_64-unknown-linux-gnu` et `aarch64-apple-darwin` (sans ces RUSTFLAGS). Essai réel : `tests/essai_service.py`, lancé par la tâche `gel` de `tests.yml` sur des machines jetables ; ne pas l'exécuter en root sur le PC.
- Moteur Rust : `moteur/`. Compiler avec `CARGO_TARGET_DIR=C:/Users/hp/AppData/Local/vigie-target` (l'accent du chemin casse `ld`). `tests/test_moteur.py` (~6 min) compare Rust et Python : toute règle changée d'un côté l'est aussi de l'autre.

## État / Suite
- Gel sur les 3 systèmes (21 décembre 2026, alpha.4) : essais réels en CI, tous les attaquants gelés, 0 gel à tort, copies récupérées. Reste non essayé : autorisation « Accès complet au disque » sur un vrai Mac (les Mac de GitHub ne l'exigent pas), fenêtre de mot de passe cliquée à la main (pkexec, osascript). `eslogger` ignore les programmes de son propre groupe de processus et écrit « \/ » dans les chemins.
- `paquets.yml` construit Windows, Linux, macOS (puce Apple et Intel) à chaque étiquette v*. File d'attente des Mac GitHub parfois > 15 min : la tâche est alors annulée, il suffit de la relancer.
- Affiche LinkedIn : `docs/affiche/affiche-linkedin.html` → `affiche-linkedin.png` (1080×1350, rendu ×2). `affiche-linkedin.html?large` → `apercu-github.png` (1280×640) : aperçu des liens du site et de GitHub (posé dans Settings). `docs/affiche/affiche.html` (ancien dessin) ne sert plus qu'aux versions anglaises (`?-en`, `?large-en`).
- Post LinkedIn publié le 22 décembre 2026 (texte dans `../publications/linkedin.txt`) ; l'affiche y figure deux fois par erreur, LinkedIn ne permet pas de retirer une image après publication. X publié le même jour (compte @pholdere3xf : post épinglé, réponse avec l'affiche, profil sans école ni ville, 15 comptes cyber suivis ; X refuse d'autres abonnements rapides, ne pas insister). Textes Hacker News, Reddit, LinuxFr prêts dans `../publications/autres-sites.txt`, non publiés (pas de compte connecté ; Reddit inaccessible à Claude).
- Site : `docs/index.html`, `docs/en/index.html`, servis par GitHub Pages (branche vigie-2, dossier /docs) : asaphfelix03-beep.github.io/vigie. **À chaque version, changer `VERSION` dans `docs/site.js`.** README anglais : `README.en.md`. Commit de documentation seule : `[skip ci]`.
- alpha.4 publiée le 21 décembre 2026 (4 paquets, empreintes vérifiées). Signature : `docs/SIGNATURE.md` prêt ; SignPath Foundation exige une réputation vérifiable, à demander quand le dépôt aura des utilisateurs. Tickets 1 à 4 : anglais, vrai Mac, signature, icône près de l'horloge.
- Vigie 2 (branche `vigie-2`) : moteur Rust (0 écart avec Python), service Windows qui gèle l'auteur (essais réels : 7 façons de chiffrer gelées, 0 fausse alerte ; installation réelle validée), copies réservées au service, application reliée au service, validation NapierOne (30 familles réelles). Résultats dans README et ARCHITECTURE.
- NapierOne : TAR, ZLIB et correctifs PA30 reconnus après lecture des résultats ; validés sur 977 fichiers NapierOne neufs (3 accusés : CSS/SVG en Base64, règle non retouchée ; tout nouveau réglage demande encore d'autres fichiers). PNG tronqués à 1 Mio par le corpus : accusés à juste titre.
- Publié le 20 décembre 2026 : github.com/asaphfelix03-beep/vigie (public, branche par défaut vigie-2, release v2.0.0-alpha.1 avec Vigie.zip, licence MIT au pseudonyme asaphfelix03-beep). Pousser avec `git -c http.sslBackend=schannel push` (OpenSSL refuse le certificat). Reste : clic manuel dans l'application avec le vrai service ; signer les exe.
- Limites connues : gel après coup (pas de pilote), attaquant administrateur, un seul utilisateur par PC, partage SMB = alerte sans gel.
- Idées : icône près de l'horloge, règles dans un SIEM.
- Projet 2 prévu : diagnostic de préparation post-quantique.
