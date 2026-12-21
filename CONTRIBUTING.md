# Contribuer à Vigie

*English below.*

Les retours les plus utiles :

- **une fausse alerte** : un usage normal que Vigie a pris pour une attaque ;
- **un contournement** : une façon de chiffrer que Vigie ne voit pas ;
- **un essai sur votre système**, surtout l'autorisation « Accès complet au disque » sous macOS ;
- **une traduction** de l'interface.

Ouvrez un [ticket](https://github.com/asaphfelix03-beep/vigie/issues/new/choose), ou une
[discussion](https://github.com/asaphfelix03-beep/vigie/discussions) pour une question. Une faille se
signale [en privé](SECURITY.md). N'envoyez jamais de fichier personnel ni d'échantillon de rançongiciel.

## Proposer du code

1. Installez le projet comme l'explique le [README](README.md#pour-les-développeurs).
2. Lancez `pytest`, et `cargo test` dans `moteur/` et `service/`.
3. Une règle changée dans le moteur Python doit l'être aussi dans le moteur Rust :
   `tests/test_moteur.py` vérifie que les verdicts sont identiques.
4. Une règle réglée après lecture des résultats se valide sur des fichiers jamais vus.
5. Ne lancez pas `tests/essai_service.py` sur votre ordinateur de travail : la tâche `gel` de GitHub
   Actions l'exécute sur des machines jetables.

Le simulateur ne sort jamais de son bac à sable ; une modification qui l'affaiblit sera refusée.
Restez courtois : on critique le code, pas les personnes.

---

# Contributing to Vigie

The most useful reports are **false alarms**, **bypasses**, **trials on your own system** (especially
Full Disk Access on macOS) and **translations** of the interface. English is welcome in issues and
pull requests. Report vulnerabilities [privately](SECURITY.md), and never send personal files or
ransomware samples.

Run `pytest`, plus `cargo test` in `moteur/` and `service/`. The Python and Rust engines must give the
same verdicts. Do not run `tests/essai_service.py` on your own computer: GitHub Actions runs it on
disposable machines. Be kind: criticise code, not people.
