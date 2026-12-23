# Politique de signature du code (Code signing policy)

**Windows** : Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by
[SignPath Foundation](https://signpath.org). *Signature en cours de mise en place : les programmes publiés
jusqu'ici ne sont pas encore signés.*

**macOS** : pas de signature Apple pour l'instant (elle exige un compte développeur payant, au nom de
l'auteur). macOS demande une confirmation au premier lancement.

Chaque version est accompagnée de `SHA256SUMS.txt`, qui permet de vérifier que le fichier téléchargé est
bien celui qui a été construit.

**Attestations de provenance** (depuis l'alpha.5) : GitHub signe, pour chaque paquet, une preuve qu'il a été
construit par [paquets.yml](../.github/workflows/paquets.yml) à partir de ce dépôt, à une version précise du
code. La preuve est enregistrée dans le journal public Sigstore. Pour la vérifier, avec
[GitHub CLI](https://cli.github.com) :

```
gh attestation verify Vigie-windows.zip --repo asaphfelix03-beep/vigie
```

## Construction (Build)

Les paquets sont fabriqués par GitHub Actions ([paquets.yml](../.github/workflows/paquets.yml)) à partir du
code public, à chaque étiquette de version. Aucun paquet n'est construit sur un ordinateur personnel. Les
actions utilisées sont fixées par empreinte de commit.

Chaque modification est analysée par CodeQL (Python, Rust, workflows GitHub). Dependabot signale les
bibliothèques vulnérables et propose les correctifs. Les tests et l'essai réel du gel tournent sur
Windows, Linux et macOS ([tests.yml](../.github/workflows/tests.yml)).

## Équipe (Team roles)

- **Auteurs (Committers)** : [asaphfelix03-beep](https://github.com/asaphfelix03-beep).
- **Relecteurs (Reviewers)** : [asaphfelix03-beep](https://github.com/asaphfelix03-beep). Toute contribution
  extérieure est relue avant d'être acceptée.
- **Approbateurs (Approvers)** : [asaphfelix03-beep](https://github.com/asaphfelix03-beep). Chaque demande de
  signature est approuvée à la main.

## Vie privée (Privacy policy)

Vigie ne transmet aucune information à d'autres systèmes en réseau. L'analyse, les copies de secours et
les journaux restent sur votre ordinateur. Seul le bouton « Vérifier les mises à jour », quand vous cliquez
dessus, demande à GitHub le numéro de la dernière version publiée : rien sur vous ni sur vos fichiers n'est envoyé.

*This program will not transfer any information to other networked systems unless specifically requested
by the user or the person installing or operating it.*
