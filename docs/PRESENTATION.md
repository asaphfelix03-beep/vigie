# Présenter Vigie en 15 minutes

## Message à retenir

> Chercher des fichiers « aléatoires » ne suffit plus. Vigie vérifie si un fichier est encore valide :
> sur 989 vrais fichiers, il reconnaît 99,4 % des fichiers attaqués et n'accuse à tort que 2 cas sur 4 380 ;
> sur 1 156 fichiers chiffrés par 30 vrais rançongiciels (NapierOne), 97,9 % sans même l'original.
> Avec la protection renforcée, il gèle le programme qui chiffre, même quand celui-ci contourne le
> capteur (projection en mémoire, renommage). Et n'importe qui peut s'en servir.

## Déroulé

| Durée | Contenu |
|---|---|
| 2 min | Le problème : chiffrement partiel (LockBit 2.0, BlackCat, PLAY) et fausses alertes sur ZIP, DOCX, JPEG |
| 2 min | Les limites de l'existant (`ETAT_DE_L_ART.md`, L1 à L4) |
| 3 min | L'idée : blocs, validité du format, avant/après, destruction d'originaux |
| 3 min | **Démo** : l'application sur un bac à sable (alerte, puis « Récupérer mes fichiers ») |
| 3 min | Résultats : vrais fichiers, puis l'essai réel du service (tableau du README) |
| 2 min | Limites et suite |

## Préparer la démo

- Créer le bac à sable : `vigie corpus C:\demo\Documents`, puis ajouter ce dossier dans l'application.
- Attendre « Vos fichiers sont surveillés », puis lancer l'attaque simulée dans une console :
  `vigie simulate C:\demo\Documents --mode intermittent --delay 0.2`.
- **Ne pas cliquer sur « Arrêter l'ordinateur »** : le bouton est réel. Répondre « C'était moi » après la
  récupération.
- En secours, la démo en console : `vigie demo --mode intermittent`.
- Répéter la démo une fois avant la présentation, et garder une capture d'écran en secours.
- Dire que, sans droits administrateur, le système n'indique pas quel programme écrit : l'application
  seule alerte et récupère. Avec la protection renforcée (service installé avant la présentation), le
  simulateur est gelé et la fenêtre propose « Arrêter définitivement ce programme ». Désinstaller le
  service après la démo, ou garder le bac à sable comme seul dossier protégé.

## Le moment fort : deux erreurs trouvées dans nos propres mesures

**1. Le corpus synthétique était trop facile.** Sur de vrais fichiers, la version 1.0 accusait à tort
**13 % des fichiers intacts** (images dans les PowerPoint, JPEG, GIF) et ratait la plupart des PDF dont
l'en-tête était épargné. Le remède n'a pas été plus d'IA, mais des contrôles de structure propres à
chaque format. Les fichiers de validation finale n'ont servi à aucun réglage.

**2. Le modèle trichait.** La première version affichait **100 % de rappel et 0 faux positif**. C'était faux : tous les fichiers
attaqués portaient l'extension `.vigie`, aucun fichier légitime ne l'avait, et le modèle pouvait
reconnaître l'extension. Corrections : extensions neutralisées dans les deux classes, aucune marque du
simulateur dans les fichiers, fichiers légitimes plus difficiles, test de régression, puis validation
sur des graines neuves.

## Questions probables

**Avez-vous testé de vrais ransomwares ?**
Aucun n'a été exécuté, pour des raisons de sécurité. Le simulateur reproduit des motifs de chiffrement
documentés. En revanche, l'analyse de contenu a été évaluée sur des fichiers réellement chiffrés par
30 familles (corpus NapierOne). L'étape suivante serait un laboratoire isolé.

**Pourquoi ne pas tout confier à l'IA ?**
Parce que la mesure dit le contraire : 0 à 1 % sur trois modes absents de l'entraînement. Et au seuil
usuel de 0,5, le modèle accusait un tiers des fichiers de programmes intacts de notre poste.

**3 fichiers perdus, c'est encore trop ?**
C'est le prix du seuil de 3, qui évite d'alerter quand un utilisateur chiffre un ou deux fichiers.
Dans l'application, les copies de secours rendent ces fichiers. CryptoDrop annonçait une médiane de 10 en 2016, sur un
autre corpus : la comparaison est seulement indicative.

**Comment contourner Vigie ?**
En rangeant le chiffré dans un 7z ou un RAR, en recalculant les CRC d'un PNG, ou en détruisant d'abord
les copies de secours. Les pistes sont dans le modèle de menace (`ARCHITECTURE.md`).

**0 fausse alerte sur 30, est-ce significatif ?**
Seulement en partie : ce sont 10 usages répétés 3 fois sur un corpus synthétique. Cela montre un écart
net avec les références, pas un taux garanti.

**Ça existe déjà, non ?**
Oui pour le principe : Kaspersky Anti-Ransomware Tool, AppCheck ou RansomOff gèlent aussi l'attaquant.
Mais leur code et leurs taux d'erreur ne sont pas publiés. Vigie est ouvert, mesuré, et documente les
contournements trouvés sur un vrai Windows (`ETAT_DE_L_ART.md`, section 3).

**Qu'est-ce qui est nouveau ?**
Les briques existent (entropie, χ², type de fichier, pièges, copies). L'apport est leur combinaison avec la
validation de la structure interne, la comparaison à l'état antérieur et le critère de destruction, évaluée par un
banc reproductible qui publie aussi ses échecs.
