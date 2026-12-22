# Politique de signature du code (Code signing policy)

**État : les programmes publiés ne sont pas encore signés.** Chaque version est accompagnée de
`SHA256SUMS.txt`, qui permet de vérifier que le fichier téléchargé est bien celui qui a été construit.

**Attestations de provenance** (depuis l'alpha.5) : GitHub signe, pour chaque paquet, une preuve qu'il a été
construit par [paquets.yml](../.github/workflows/paquets.yml) à partir de ce dépôt, à une version précise du
code. La preuve est enregistrée dans le journal public Sigstore. Pour la vérifier, avec
[GitHub CLI](https://cli.github.com) :

```
gh attestation verify Vigie-windows.zip --repo asaphfelix03-beep/vigie
```

Une attestation ne remplace pas une signature Authenticode ou Apple : Windows et macOS demandent toujours
une confirmation au premier lancement. Une signature de ce type sera demandée à SignPath Foundation
quand le projet aura des utilisateurs réguliers.

- **Construction** : les paquets sont fabriqués par GitHub Actions
  ([paquets.yml](../.github/workflows/paquets.yml)) à partir du code public, à chaque étiquette de
  version. Depuis l'alpha.4, aucun paquet n'est construit sur un ordinateur personnel.
- **Auteurs et relecteurs** : [asaphfelix03-beep](https://github.com/asaphfelix03-beep). Toute
  contribution extérieure est relue avant d'être acceptée.
- **Approbation des versions** : [asaphfelix03-beep](https://github.com/asaphfelix03-beep).

## Vie privée (Privacy policy)

Vigie ne transmet aucune information à d'autres systèmes en réseau. L'analyse, les copies de secours et
les journaux restent sur votre ordinateur.

*This program will not transfer any information to other networked systems unless specifically requested
by the user or the person installing or operating it.*
