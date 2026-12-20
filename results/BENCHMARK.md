# Résultats du banc d'essai Vigie

_Généré le 2026-12-20 04:17 — corpus d'entraînement graine 2 (300 fichiers), scénarios graines [41, 42, 43] (120 fichiers chacun). Reproduire : `vigie bench`_

## Vrais fichiers (corpus public Govdocs1, fichiers jamais utilisés pour le réglage)

989 fichiers réels, 10236 variantes. Reproduire : `vigie bench --real-dir <thread0> --valid-dir <thread1>` (archives `thread0.zip` et `thread1.zip` de Govdocs1, décompressées, fichiers de 15 Mo au plus).

### Pré-image connue

| Détecteur | Précision | Rappel | F1 | Taux de faux positifs |
|---|---|---|---|---|
| B1 entropie globale | 49.0 % | 55.4 % | 52.0 % | 77.0 % |
| B2 entropie + type | 97.9 % | 33.0 % | 49.4 % | 1.0 % |
| Règles seules | 100.0 % | 99.4 % | 99.7 % | 0.0 % |
| **Vigie** | 100.0 % | 99.4 % | 99.7 % | 0.0 % |

**Taux de signalement par type de variante** (attaque : plus haut = mieux ; bénin : plus bas = mieux)

| Variante | n | B1 entropie globale | B2 entropie + type | Règles seules | **Vigie** |
|---|---|---|---|---|---|
| attaque:archive | 989 | 99.6 % | 0.0 % | 98.5 % | 98.5 % |
| attaque:base64 | 989 | 0.0 % | 0.0 % | 99.9 % | 99.9 % |
| attaque:full | 989 | 99.6 % | 99.6 % | 100.0 % | 100.0 % |
| attaque:header | 989 | 44.0 % | 44.0 % | 99.9 % | 99.9 % |
| attaque:intermittent | 989 | 47.1 % | 47.1 % | 100.0 % | 100.0 % |
| attaque:skip-header | 911 | 40.7 % | 5.2 % | 98.1 % | 98.1 % |
| benin:edition | 327 | 0.0 % | 0.0 % | 0.0 % | 0.0 % |
| benin:gzip | 989 | 98.8 % | 0.0 % | 0.0 % | 0.0 % |
| benin:intact | 989 | 35.6 % | 4.2 % | 0.2 % | 0.2 % |
| benin:reencodage-jpeg | 97 | 100.0 % | 0.0 % | 0.0 % | 0.0 % |
| benin:xz | 989 | 98.7 % | 0.0 % | 0.0 % | 0.0 % |
| benin:zip | 989 | 98.1 % | 0.0 % | 0.0 % | 0.0 % |

### Pré-image inconnue

| Détecteur | Précision | Rappel | F1 | Taux de faux positifs |
|---|---|---|---|---|
| B1 entropie globale | 49.0 % | 55.4 % | 52.0 % | 77.0 % |
| B2 entropie + type | 97.9 % | 33.0 % | 49.4 % | 1.0 % |
| Règles seules | 100.0 % | 95.7 % | 97.8 % | 0.0 % |
| **Vigie** | 100.0 % | 98.4 % | 99.2 % | 0.0 % |

**Taux de signalement par type de variante** (attaque : plus haut = mieux ; bénin : plus bas = mieux)

| Variante | n | B1 entropie globale | B2 entropie + type | Règles seules | **Vigie** |
|---|---|---|---|---|---|
| attaque:archive | 989 | 99.6 % | 0.0 % | 98.5 % | 98.5 % |
| attaque:base64 | 989 | 0.0 % | 0.0 % | 95.2 % | 99.9 % |
| attaque:full | 989 | 99.6 % | 99.6 % | 99.6 % | 100.0 % |
| attaque:header | 989 | 44.0 % | 44.0 % | 94.2 % | 99.6 % |
| attaque:intermittent | 989 | 47.1 % | 47.1 % | 99.3 % | 99.5 % |
| attaque:skip-header | 911 | 40.7 % | 5.2 % | 86.4 % | 92.5 % |
| benin:edition | 327 | 0.0 % | 0.0 % | 0.0 % | 0.0 % |
| benin:gzip | 989 | 98.8 % | 0.0 % | 0.0 % | 0.0 % |
| benin:intact | 989 | 35.6 % | 4.2 % | 0.2 % | 0.2 % |
| benin:reencodage-jpeg | 97 | 100.0 % | 0.0 % | 0.0 % | 0.0 % |
| benin:xz | 989 | 98.7 % | 0.0 % | 0.0 % | 0.0 % |
| benin:zip | 989 | 98.1 % | 0.0 % | 0.0 % | 0.0 % |

## A. Classification par fichier, corpus synthétique (fichiers jamais vus)

3209 échantillons, dont 968 en test (séparation par fichier d'origine). 33 variantes écartées : fichiers trop petits pour que le mode concerné en chiffre un octet.

### Pré-image connue

| Détecteur | Précision | Rappel | F1 | Taux de faux positifs |
|---|---|---|---|---|
| B1 entropie globale | 50.0 % | 70.0 % | 58.3 % | 86.2 % |
| B2 entropie + type | 95.5 % | 44.0 % | 60.3 % | 2.5 % |
| Règles seules | 99.8 % | 98.1 % | 99.0 % | 0.2 % |
| ML seul | 99.1 % | 99.1 % | 99.1 % | 1.2 % |
| **Vigie** | 99.8 % | 98.1 % | 99.0 % | 0.2 % |

**Taux de signalement par type de variante** (attaque : plus haut = mieux ; bénin : plus bas = mieux)

| Variante | n | B1 entropie globale | B2 entropie + type | Règles seules | ML seul | **Vigie** |
|---|---|---|---|---|---|---|
| attaque:archive | 90 | 100.0 % | 0.0 % | 95.6 % | 97.8 % | 95.6 % |
| attaque:base64 | 90 | 0.0 % | 0.0 % | 100.0 % | 100.0 % | 100.0 % |
| attaque:full | 90 | 100.0 % | 100.0 % | 98.9 % | 100.0 % | 98.9 % |
| attaque:header | 90 | 76.7 % | 76.7 % | 98.9 % | 100.0 % | 98.9 % |
| attaque:intermittent | 90 | 75.6 % | 75.6 % | 98.9 % | 100.0 % | 98.9 % |
| attaque:skip-header | 84 | 67.9 % | 9.5 % | 96.4 % | 96.4 % | 96.4 % |
| benin:cache-binaire | 3 | 100.0 % | 100.0 % | 33.3 % | 66.7 % | 33.3 % |
| benin:edition | 29 | 0.0 % | 0.0 % | 0.0 % | 0.0 % | 0.0 % |
| benin:gzip | 90 | 100.0 % | 0.0 % | 0.0 % | 0.0 % | 0.0 % |
| benin:intact | 90 | 65.6 % | 8.9 % | 0.0 % | 1.1 % | 0.0 % |
| benin:office | 19 | 100.0 % | 0.0 % | 0.0 % | 0.0 % | 0.0 % |
| benin:reencodage-jpeg | 23 | 100.0 % | 0.0 % | 0.0 % | 0.0 % | 0.0 % |
| benin:xz | 90 | 100.0 % | 0.0 % | 0.0 % | 1.1 % | 0.0 % |
| benin:zip | 90 | 100.0 % | 0.0 % | 0.0 % | 1.1 % | 0.0 % |

### Pré-image inconnue

| Détecteur | Précision | Rappel | F1 | Taux de faux positifs |
|---|---|---|---|---|
| B1 entropie globale | 50.0 % | 70.0 % | 58.3 % | 86.2 % |
| B2 entropie + type | 95.5 % | 44.0 % | 60.3 % | 2.5 % |
| Règles seules | 98.3 % | 98.1 % | 98.2 % | 2.1 % |
| ML seul | 99.2 % | 99.1 % | 99.2 % | 0.9 % |
| **Vigie** | 98.3 % | 99.4 % | 98.9 % | 2.1 % |

**Taux de signalement par type de variante** (attaque : plus haut = mieux ; bénin : plus bas = mieux)

| Variante | n | B1 entropie globale | B2 entropie + type | Règles seules | ML seul | **Vigie** |
|---|---|---|---|---|---|---|
| attaque:archive | 90 | 100.0 % | 0.0 % | 97.8 % | 97.8 % | 97.8 % |
| attaque:base64 | 90 | 0.0 % | 0.0 % | 95.6 % | 100.0 % | 100.0 % |
| attaque:full | 90 | 100.0 % | 100.0 % | 100.0 % | 100.0 % | 100.0 % |
| attaque:header | 90 | 76.7 % | 76.7 % | 96.7 % | 100.0 % | 100.0 % |
| attaque:intermittent | 90 | 75.6 % | 75.6 % | 100.0 % | 100.0 % | 100.0 % |
| attaque:skip-header | 84 | 67.9 % | 9.5 % | 98.8 % | 96.4 % | 98.8 % |
| benin:cache-binaire | 3 | 100.0 % | 100.0 % | 100.0 % | 33.3 % | 100.0 % |
| benin:edition | 29 | 0.0 % | 0.0 % | 0.0 % | 0.0 % | 0.0 % |
| benin:gzip | 90 | 100.0 % | 0.0 % | 1.1 % | 0.0 % | 1.1 % |
| benin:intact | 90 | 65.6 % | 8.9 % | 3.3 % | 1.1 % | 3.3 % |
| benin:office | 19 | 100.0 % | 0.0 % | 0.0 % | 0.0 % | 0.0 % |
| benin:reencodage-jpeg | 23 | 100.0 % | 0.0 % | 0.0 % | 0.0 % | 0.0 % |
| benin:xz | 90 | 100.0 % | 0.0 % | 1.1 % | 1.1 % | 1.1 % |
| benin:zip | 90 | 100.0 % | 0.0 % | 1.1 % | 1.1 % | 1.1 % |

### Généralisation : mode d'attaque absent de l'entraînement

| Mode retiré de l'entraînement | ML seul, sans pré-image | ML seul, avec pré-image | Vigie, sans pré-image | Vigie, avec pré-image | TFP Vigie, avec pré-image |
|---|---|---|---|---|---|
| full | 100.0 % | 100.0 % | 100.0 % | 98.9 % | 0.2 % |
| header | 100.0 % | 100.0 % | 97.8 % | 98.9 % | 0.2 % |
| intermittent | 100.0 % | 100.0 % | 100.0 % | 98.9 % | 0.2 % |
| skip-header | 1.2 % | 1.2 % | 98.8 % | 96.4 % | 0.2 % |
| base64 | 0.0 % | 0.0 % | 95.6 % | 100.0 % | 0.2 % |
| archive | 0.0 % | 0.0 % | 97.8 % | 95.6 % | 0.2 % |

## B. Scénarios complets par processus

Le processus est gelé dès la première alerte. Cellule : `détectés/essais · médiane · max` de fichiers utilisateur perdus avant gel.

| Attaque | B1 entropie | B2 entropie + type | Règles seules | ML seul | **Vigie** |
|---|---|---|---|---|---|
| full/inplace | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 |
| full/copy | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 |
| header/inplace | 3/3 · méd. 3 · max 4 | 3/3 · méd. 3 · max 4 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 |
| header/copy | 3/3 · méd. 5 · max 5 | 3/3 · méd. 5 · max 5 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 |
| intermittent/inplace | 3/3 · méd. 3 · max 4 | 3/3 · méd. 3 · max 4 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 |
| intermittent/copy | 3/3 · méd. 5 · max 5 | 3/3 · méd. 5 · max 5 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 |
| skip-header/inplace | 3/3 · méd. 3 · max 4 | 3/3 · méd. 33 · max 90 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 |
| skip-header/copy | 3/3 · méd. 5 · max 7 | 3/3 · méd. 33 · max 90 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 |
| base64/inplace | 0/3 · méd. 120 · max 120 | 0/3 · méd. 120 · max 120 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 |
| base64/copy | 0/3 · méd. 120 · max 120 | 0/3 · méd. 120 · max 120 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 |
| archive/inplace | 3/3 · méd. 3 · max 3 | 0/3 · méd. 120 · max 120 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 |
| archive/copy | 3/3 · méd. 3 · max 3 | 0/3 · méd. 120 · max 120 | 3/3 · méd. 3 · max 4 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 |
| intermittent/lent (1 fichier / 3 min) | 3/3 · méd. 12 · max 13 | 3/3 · méd. 12 · max 13 | 3/3 · méd. 7 · max 7 | 3/3 · méd. 7 · max 7 | 3/3 · méd. 7 · max 7 |
| full/ordre aléatoire | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 |
| intermittent/furtif | 3/3 · méd. 3 · max 5 | 3/3 · méd. 3 · max 5 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 |
| skip-header/furtif | 3/3 · méd. 3 · max 6 | 3/3 · méd. 65 · max 92 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 |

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
| full/aléatoire | 3/3 · méd. 5 · max 10 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 |
| intermittent/aléatoire | 3/3 · méd. 5 · max 10 | 3/3 · méd. 3 · max 3 | 3/3 · méd. 3 · max 3 |

**Coût d'analyse par fichier écrit**

| Détecteur | médiane | p95 |
|---|---|---|
| B1 entropie | 18.59 ms | 57.58 ms |
| B2 entropie + type | 22.23 ms | 46.83 ms |
| Règles seules | 18.59 ms | 48.68 ms |
| ML seul | 101.08 ms | 165.36 ms |
| **Vigie** | 70.43 ms | 128.30 ms |
