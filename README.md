# Vigie

**Détection précoce de ransomware, y compris quand le chiffrement est partiel ou déguisé.**

Beaucoup de détecteurs cherchent des fichiers devenus « aléatoires » (entropie élevée). Deux
problèmes : les archives et les photos ont l'air aléatoires sans être chiffrées, et les ransomwares
récents ne chiffrent qu'une partie des fichiers pour rester discrets. Vigie regarde plutôt si le
fichier est **encore valide**, **bloc par bloc**, et le compare à son état d'**avant**.

## Résultats

Corpus synthétique, graines jamais utilisées pendant la mise au point. 14 scénarios d'attaque et 10
usages légitimes, 3 essais chacun, 120 fichiers par essai. Le processus est gelé à la première alerte.

| | Entropie seule (B1) | Entropie + type de fichier (B2) | **Vigie** |
|---|---|---|---|
| Attaques stoppées | 36/42 | 36/42 | **42/42** |
| Fichiers perdus, en-tête épargné (médiane) | 3 | 43 | **3** |
| Fichiers perdus, chiffré encodé en Base64 | 120 (tous) | 120 (tous) | **3** |
| Fichiers perdus, attaque lente (médiane) | 11 | 11 | **7** |
| Fausses alertes sur usages légitimes | 12/30 | 3/30 | **0/30** |

B1 et B2 utilisent le même moteur comportemental que Vigie : l'écart mesure donc la seule analyse
de contenu. Tableaux complets : [results/BENCHMARK.md](results/BENCHMARK.md).

**Attaque absente de l'entraînement.** Le modèle d'IA seul s'effondre (0 % sur Base64, 1 % sur
l'en-tête épargné). Avec les règles explicables, Vigie reste à 100 % et 71 %. C'est pourquoi les
règles passent en premier et l'IA ne vient qu'en renfort.

## Essayer

```powershell
python -m venv .venv
.venv\Scripts\pip install -e ".[dev]"

.venv\Scripts\vigie demo --mode intermittent   # attaque simulée, gelée, puis restaurée
.venv\Scripts\vigie demo --mode base64
.venv\Scripts\vigie analyze mon_fichier.docx   # verdict expliqué
.venv\Scripts\vigie bench                      # refait toutes les mesures (environ 8 min)
.venv\Scripts\pytest
```

Surveiller un vrai dossier :

```powershell
vigie watch C:\Donnees --honeyfiles                                  # alerte seulement
pip install -e ".[etw]"
vigie watch C:\Donnees --honeyfiles --sensor etw --response suspend  # administrateur, expérimental
```

`--honeyfiles` crée des fichiers-pièges dans le dossier surveillé.

## Comment ça marche

1. **Contenu** : entropie et test du χ² sur 16 blocs, validité du format, sommes de contrôle internes.
2. **Avant / après** : un JPEG devenu du texte, un document devenu illisible.
3. **Comportement** : 3 originaux détruits en 60 s, ou un score cumulé pour les attaques lentes. Une
   copie qui ne détruit rien ne déclenche rien.
4. **Réponse** : gel du processus (réversible) et alerte JSON au format ECS pour un SIEM.

## Limites

- **Corpus synthétique et ransomware simulé.** Aucun échantillon réel n'a été exécuté. Les chiffres
  comparent des méthodes entre elles ; ils ne prédisent pas un taux de détection en production.
  Première étape suivante : `vigie bench --corpus-dir` sur des fichiers réels.
- **Contournement connu** : placer le chiffré dans un ZIP valide, ou recalculer les CRC.
- **Binaires sans format connu, déjà aléatoires** : leur chiffrement est indiscernable d'une
  réécriture normale. Sans état antérieur connu, Vigie les signale à tort.
- **Attaque répartie sur de nombreux processus** : le comptage par processus est contourné.
- **Capteur ETW non testé.** Il exige les droits administrateur. La démo utilise `watchdog`, qui
  ignore le PID : c'est la démo qui fournit celui du simulateur qu'elle a lancé.
- **Règles Sysmon, Sigma, EQL et osquery** : syntaxe de fichier vérifiée (sauf EQL), jamais
  exécutées dans un SIEM.
- **En réel, la perte est plus élevée** que dans le banc (10 à 11 fichiers sur 150 en démo) :
  `watchdog` attend 250 ms avant d'analyser. L'analyse coûte environ 100 ms par fichier.

## Documentation

- [État de l'art et limites comblées](docs/ETAT_DE_L_ART.md)
- [Architecture et modèle de menace](docs/ARCHITECTURE.md)
- [Sécurité du simulateur et éthique](docs/SECURITE_ET_ETHIQUE.md)
- [Guide de soutenance](docs/SOUTENANCE.md)
