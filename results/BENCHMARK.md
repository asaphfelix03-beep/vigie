# Résultats du banc d'essai Vigie

_Généré le 2026-12-20 01:11 — corpus d'entraînement graine 2 (300 fichiers), scénarios graines [21, 22, 23] (120 fichiers chacun). Reproduire : `vigie bench`_

## A. Classification par fichier (jeu de test, fichiers jamais vus)

2803 échantillons, dont 846 en test (séparation par fichier d'origine). 33 variantes écartées : fichiers trop petits pour que le mode concerné en chiffre un octet.

### Pré-image connue

| Détecteur | Précision | Rappel | F1 | Taux de faux positifs |
|---|---|---|---|---|
| B1 entropie globale | 43.3 % | 63.7 % | 51.5 % | 92.3 % |
| B2 entropie + type | 96.7 % | 52.7 % | 68.2 % | 2.0 % |
| Règles seules | 99.8 % | 93.5 % | 96.5 % | 0.2 % |
| ML seul | 99.3 % | 98.9 % | 99.1 % | 0.7 % |
| **Vigie** | 99.8 % | 97.3 % | 98.5 % | 0.2 % |

**Taux de signalement par type de variante** (attaque : plus haut = mieux ; bénin : plus bas = mieux)

| Variante | n | B1 entropie globale | B2 entropie + type | Règles seules | ML seul | **Vigie** |
|---|---|---|---|---|---|---|
| attaque:base64 | 90 | 0.0 % | 0.0 % | 100.0 % | 100.0 % | 100.0 % |
| attaque:full | 90 | 100.0 % | 100.0 % | 98.9 % | 100.0 % | 98.9 % |
| attaque:header | 90 | 75.6 % | 75.6 % | 97.8 % | 100.0 % | 97.8 % |
| attaque:intermittent | 90 | 75.6 % | 75.6 % | 97.8 % | 100.0 % | 97.8 % |
| attaque:skip-header | 84 | 67.9 % | 9.5 % | 71.4 % | 94.0 % | 91.7 % |
| benin:cache-binaire | 3 | 100.0 % | 100.0 % | 33.3 % | 100.0 % | 33.3 % |
| benin:copie | 58 | 96.6 % | 8.6 % | 0.0 % | 0.0 % | 0.0 % |
| benin:edition | 29 | 0.0 % | 0.0 % | 0.0 % | 0.0 % | 0.0 % |
| benin:gzip | 90 | 100.0 % | 0.0 % | 0.0 % | 0.0 % | 0.0 % |
| benin:office | 19 | 100.0 % | 0.0 % | 0.0 % | 0.0 % | 0.0 % |
| benin:reencodage-jpeg | 23 | 100.0 % | 0.0 % | 0.0 % | 0.0 % | 0.0 % |
| benin:xz | 90 | 100.0 % | 0.0 % | 0.0 % | 0.0 % | 0.0 % |
| benin:zip | 90 | 100.0 % | 0.0 % | 0.0 % | 0.0 % | 0.0 % |

### Pré-image inconnue

| Détecteur | Précision | Rappel | F1 | Taux de faux positifs |
|---|---|---|---|---|
| B1 entropie globale | 43.3 % | 63.7 % | 51.5 % | 92.3 % |
| B2 entropie + type | 96.7 % | 52.7 % | 68.2 % | 2.0 % |
| Règles seules | 99.2 % | 88.7 % | 93.7 % | 0.7 % |
| ML seul | 99.3 % | 98.9 % | 99.1 % | 0.7 % |
| **Vigie** | 99.3 % | 99.1 % | 99.2 % | 0.7 % |

**Taux de signalement par type de variante** (attaque : plus haut = mieux ; bénin : plus bas = mieux)

| Variante | n | B1 entropie globale | B2 entropie + type | Règles seules | ML seul | **Vigie** |
|---|---|---|---|---|---|---|
| attaque:base64 | 90 | 0.0 % | 0.0 % | 86.7 % | 100.0 % | 100.0 % |
| attaque:full | 90 | 100.0 % | 100.0 % | 100.0 % | 100.0 % | 100.0 % |
| attaque:header | 90 | 75.6 % | 75.6 % | 91.1 % | 100.0 % | 100.0 % |
| attaque:intermittent | 90 | 75.6 % | 75.6 % | 96.7 % | 100.0 % | 100.0 % |
| attaque:skip-header | 84 | 67.9 % | 9.5 % | 67.9 % | 94.0 % | 95.2 % |
| benin:cache-binaire | 3 | 100.0 % | 100.0 % | 100.0 % | 100.0 % | 100.0 % |
| benin:copie | 58 | 96.6 % | 8.6 % | 0.0 % | 0.0 % | 0.0 % |
| benin:edition | 29 | 0.0 % | 0.0 % | 0.0 % | 0.0 % | 0.0 % |
| benin:gzip | 90 | 100.0 % | 0.0 % | 0.0 % | 0.0 % | 0.0 % |
| benin:office | 19 | 100.0 % | 0.0 % | 0.0 % | 0.0 % | 0.0 % |
| benin:reencodage-jpeg | 23 | 100.0 % | 0.0 % | 0.0 % | 0.0 % | 0.0 % |
| benin:xz | 90 | 100.0 % | 0.0 % | 0.0 % | 0.0 % | 0.0 % |
| benin:zip | 90 | 100.0 % | 0.0 % | 0.0 % | 0.0 % | 0.0 % |

### Généralisation : mode d'attaque absent de l'entraînement

| Mode retiré de l'entraînement | ML seul, sans pré-image | ML seul, avec pré-image | Vigie, sans pré-image | Vigie, avec pré-image | TFP Vigie, avec pré-image |
|---|---|---|---|---|---|
| full | 100.0 % | 100.0 % | 100.0 % | 98.9 % | 0.5 % |
| header | 100.0 % | 100.0 % | 100.0 % | 97.8 % | 0.5 % |
| intermittent | 100.0 % | 100.0 % | 100.0 % | 97.8 % | 0.5 % |
| skip-header | 1.2 % | 1.2 % | 67.9 % | 71.4 % | 0.2 % |
| base64 | 0.0 % | 0.0 % | 86.7 % | 100.0 % | 0.2 % |

## B. Scénarios complets par processus

Le processus est gelé dès la première alerte. Cellule : `détectés/essais · médiane · max` de fichiers utilisateur perdus avant gel.

| Attaque | B1 entropie | B2 entropie + type | Règles seules | ML seul | **Vigie** |
|---|---|---|---|---|---|
| full/inplace | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 |
| full/copy | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 4 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 4 |
| header/inplace | 3/3 · méd. 3 · max 4 | 3/3 · méd. 3 · max 4 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 |
| header/copy | 3/3 · méd. 3 · max 5 | 3/3 · méd. 3 · max 5 | 3/3 · méd. 3 · max 4 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 4 |
| intermittent/inplace | 3/3 · méd. 3 · max 4 | 3/3 · méd. 3 · max 4 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 |
| intermittent/copy | 3/3 · méd. 3 · max 5 | 3/3 · méd. 3 · max 5 | 3/3 · méd. 3 · max 4 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 4 |
| skip-header/inplace | 3/3 · méd. 3 · max 4 | 3/3 · méd. 43 · max 45 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 |
| skip-header/copy | 3/3 · méd. 3 · max 5 | 3/3 · méd. 43 · max 45 | 3/3 · méd. 3 · max 4 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 4 |
| base64/inplace | 0/3 · méd. 120 · max 120 | 0/3 · méd. 120 · max 120 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 |
| base64/copy | 0/3 · méd. 120 · max 120 | 0/3 · méd. 120 · max 120 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 |
| intermittent/lent (1 fichier / 3 min) | 3/3 · méd. 11 · max 12 | 3/3 · méd. 11 · max 12 | 3/3 · méd. 7 · max 9 | 3/3 · méd. 7 · max 7 | 3/3 · méd. 7 · max 9 |
| full/ordre aléatoire | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 |
| intermittent/furtif | 3/3 · méd. 3 · max 4 | 3/3 · méd. 3 · max 4 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 |
| skip-header/furtif | 3/3 · méd. 3 · max 4 | 3/3 · méd. 55 · max 61 | 3/3 · méd. 4 · max 5 | 3/3 · méd. 3 · max 4 | 3/3 · méd. 3 · max 4 |

**Faux positifs sur charges de travail légitimes** (`alertes/essais`, plus bas = mieux)

| Charge légitime | B1 entropie | B2 entropie + type | Règles seules | ML seul | **Vigie** |
|---|---|---|---|---|---|
| zip_backup | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 |
| gzip_rotate | 3/3 | 0/3 | 0/3 | 0/3 | 0/3 |
| xz_archive_each | 3/3 | 0/3 | 0/3 | 0/3 | 0/3 |
| office_resave | 3/3 | 0/3 | 0/3 | 0/3 | 0/3 |
| photo_export | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 |
| bulk_copy | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 |
| bulk_rename | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 |
| sqlite_updates | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 |
| cache_rewrite | 3/3 | 3/3 | 0/3 | 3/3 | 0/3 |
| legit_encrypt_one | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 |
| **Total** | **12/30** | **3/30** | **0/30** | **3/30** | **0/30** |

**Apport des fichiers-pièges** (attaquant parcourant les fichiers dans un ordre aléatoire)

| Attaque | pièges seuls | Vigie sans pièges | Vigie + pièges |
|---|---|---|---|
| full/aléatoire | 3/3 · méd. 1 · max 2 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 1 · max 2 |
| intermittent/aléatoire | 3/3 · méd. 1 · max 2 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 1 · max 2 |

**Coût d'analyse par fichier écrit**

| Détecteur | médiane | p95 |
|---|---|---|
| B1 entropie | 8.41 ms | 50.39 ms |
| B2 entropie + type | 6.69 ms | 20.98 ms |
| Règles seules | 6.25 ms | 17.40 ms |
| ML seul | 83.02 ms | 144.80 ms |
| **Vigie** | 100.96 ms | 171.82 ms |
