# Guide de soutenance (15 minutes)

## Message à retenir

> Chercher des fichiers « aléatoires » ne suffit plus. Vigie vérifie si un fichier est encore valide,
> et stoppe l'attaque après 3 fichiers sur 120 en médiane, sans fausse alerte sur nos 30 essais.

## Déroulé

| Durée | Contenu |
|---|---|
| 2 min | Le problème : chiffrement partiel (LockBit 2.0, BlackCat, PLAY) et fausses alertes sur ZIP, DOCX, JPEG |
| 2 min | Les limites de l'existant (`ETAT_DE_L_ART.md`, L1 à L4) |
| 3 min | L'idée : blocs, validité du format, avant/après, destruction d'originaux |
| 3 min | **Démo** : `vigie demo --mode intermittent`, puis `--mode base64` |
| 3 min | Résultats : le tableau du README, puis la généralisation |
| 2 min | Limites et suite |

## Préparer la démo

- Lancer les deux commandes une fois avant la soutenance, et garder une capture d'écran en secours.
- Lire à voix haute les raisons affichées dans l'alerte : elles montrent que le verdict est expliqué.
- Finir sur la ligne de restauration : tous les fichiers sont vérifiés par SHA-256.
- Dire que la démo fournit le PID du simulateur, car le capteur sans privilège ne le connaît pas.

## Le moment fort : l'erreur trouvée dans nos propres mesures

La première version affichait **100 % de rappel et 0 faux positif**. C'était faux : tous les fichiers
attaqués portaient l'extension `.vigie`, aucun fichier légitime ne l'avait, et le modèle pouvait
reconnaître l'extension. Corrections : extensions neutralisées dans les deux classes, aucune marque du
simulateur dans les fichiers, fichiers légitimes plus difficiles, test de régression, puis validation
sur des graines neuves.

## Questions probables

**Avez-vous testé de vrais ransomwares ?**
Non, pour des raisons de sécurité. Le simulateur reproduit des motifs de chiffrement documentés.
L'étape suivante serait un laboratoire isolé.

**Pourquoi ne pas tout confier à l'IA ?**
Parce que la mesure dit le contraire : 0 % et 1 % sur deux modes absents de l'entraînement.

**3 fichiers perdus, c'est encore trop ?**
C'est le prix du seuil de 3, qui évite d'alerter quand un utilisateur chiffre un ou deux fichiers.
Les fichiers-pièges ramènent la médiane à 1. CryptoDrop annonçait une médiane de 10 en 2016, sur un
autre corpus : la comparaison est seulement indicative.

**Comment contourner Vigie ?**
En plaçant le chiffré dans un ZIP valide, ou en répartissant l'attaque sur de nombreux processus. Les
pistes sont dans le modèle de menace (`ARCHITECTURE.md`).

**0 fausse alerte sur 30, est-ce significatif ?**
Seulement en partie : ce sont 10 usages répétés 3 fois sur un corpus synthétique. Cela montre un écart
net avec les références, pas un taux garanti.

**Qu'est-ce qui est nouveau ?**
Les briques existent (entropie, χ², type de fichier, pièges). L'apport est leur combinaison avec la
validation des CRC, la comparaison à l'état antérieur et le critère de destruction, évaluée par un
banc reproductible qui publie aussi ses échecs.
