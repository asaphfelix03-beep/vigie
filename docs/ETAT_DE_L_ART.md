# État de l'art et limites comblées par Vigie

Ce document recense ce qui existe pour détecter un ransomware sur un poste, où ces
approches échouent, et la réponse précise que Vigie apporte à chaque limite.

## 1. Ce qui existe

| Famille | Exemples | Principe |
|---|---|---|
| Recherche académique « poste » | CryptoDrop (Scaife et al., ICDCS 2016), ShieldFS (Continella et al., ACSAC 2016), Redemption (Kharraz & Kirda, RAID 2017), RWGuard (Mehnaz et al., RAID 2018) | Indicateurs combinés : changement de type de fichier, similarité avant/après, entropie, fichiers leurres, profils d'accès par processus |
| Analyse dynamique en bac à sable | UNVEIL (Kharraz et al., USENIX Security 2016) | Exécuter l'échantillon dans un environnement instrumenté et observer ses accès fichiers |
| Outils anti-rançongiciel grand public | Kaspersky Anti-Ransomware Tool, AppCheck, RansomOff, RansomGuard | Service qui surveille les écritures, bloque ou gèle le programme, parfois restaure. Code fermé : méthode et taux d'erreur par mode de chiffrement non publiés |
| Prototypes récents | Rhea (arXiv:2601.18216), arXiv:2510.15133 | Détection au plus près du système de fichiers, évaluée sur corpus |
| Protections intégrées à l'OS | Microsoft Defender « Accès contrôlé aux dossiers » | Liste d'applications autorisées à écrire dans des dossiers protégés |
| EDR / XDR commerciaux | Modules anti-ransomware (fichiers canaris, heuristiques d'entropie et d'en-tête) | Boîte noire : taux de détection et de faux positifs rarement publiés par mode de chiffrement |
| Télémétrie SOC | Sysmon + SIEM (Sigma, EQL) | Règles sur les précurseurs (suppression des clichés VSS, notes de rançon) |
| Classification chiffré / compressé | HEDGE (Casino, Choo & Patsakis, IEEE TIFS 2019) | Tests statistiques (dont le χ²) pour séparer données chiffrées et compressées, appliqués au trafic réseau |

## 2. Les limites, et la réponse de Vigie

### L1 — Le chiffrement intermittent passe sous les seuils d'entropie
Depuis 2021–2022, plusieurs familles (LockFile, Qyick, Agenda, BlackCat/ALPHV, PLAY, Black Basta)
ne chiffrent qu'une partie de chaque fichier ; LockBit 2.0 se limite aux 4 premiers Kio. Le but est d'aller
plus vite, mais aussi de garder une **entropie globale** basse. SentinelLabs (A. Milenkoski et
J. Walter, 2022) a documenté cette tendance.

**Vigie** mesure l'entropie et le χ² **bloc par bloc** sur 32 blocs de 4 Kio répartis dans le
fichier. Un chiffrement partiel produit un profil bimodal : quelques blocs indiscernables de
l'aléatoire au milieu de blocs structurés. Vigie le détecte même si la moyenne reste basse.
*Mesuré sur 989 vrais fichiers :* l'entropie globale détecte 44 % du mode `header`, 47 % du mode
`intermittent` et 41 % de `skip-header`. Vigie atteint 99,9 %, 100 % et 98,1 % (pré-image connue).

### L2 — La compression légitime ressemble au chiffrement (faux positifs)
ZIP, DOCX, JPEG, PNG, PDF et gzip ont tous une entropie proche de 8 bits/octet. Un seuil
d'entropie signale donc chaque archive, chaque photo, chaque document bureautique ré-enregistré.
L'éditeur doit alors relever ses seuils, et il détecte plus tard.

**Vigie** combine deux leviers :
1. **Le χ² d'uniformité**, plutôt que l'entropie seule. Il sépare le chiffré (uniforme) d'une
   partie des données compressées (JPEG, deflate des ZIP et PDF). C'est l'idée de HEDGE, transposée
   aux fichiers.
2. **L'intégrité structurelle**, qui est le levier décisif. Un fichier compressé légitime est
   cohérent : en-tête conforme à l'extension, fin de fichier attendue (EOCD du ZIP, IEND du PNG,
   `%%EOF` du PDF), **sommes de contrôle internes valides** (CRC des entrées ZIP, des chunks PNG,
   du flux gzip/xz/bzip2). Chiffrer des octets au milieu du fichier casse ces sommes de contrôle.

*Chiffré caché dans une archive valide :* Vigie décompresse le début des fichiers contenus dans un
ZIP, gzip, bzip2 ou xz, et signale ceux qui sont aléatoires et sans format connu. Il signale aussi un document
remplacé par une archive à mot de passe. *Contournement restant :* un CRC n'est pas une signature,
un attaquant averti peut le recalculer dans un PNG ; 7z et RAR ne sont pas inspectés.

*Observation honnête :* lors d'un essai sur 60 fichiers, les PNG avaient **75 % de blocs statistiquement uniformes**.
Le χ² seul ne suffit donc pas pour ce format, et c'est la validation des CRC qui tranche.

### L3 — L'attaquant épargne l'en-tête pour tromper la vérification de type
CryptoDrop et les filtres « par type de fichier » regardent l'octet magique. Un attaquant qui
chiffre en sautant les 4 premiers Kio conserve cet en-tête, et le fichier garde son type apparent.
Notre détecteur de référence B2 (entropie + type) détecte **5,2 %** de ce mode sur de vrais fichiers.

**Vigie** vérifie en plus :
- la **cohérence interne** (CRC, trailer) ;
- la **connaissance du format** : un texte, un BMP ou une base SQLite ne contiennent
  jamais de bloc statistiquement uniforme. Un seul suffit à trahir un chiffrement partiel ;
- les **renvois internes** : table des objets et flux d'un PDF, table d'allocation d'un document
  Office 97-2003, chaîne de blocs d'un GIF, règle d'encodage des données d'un JPEG (l'octet FF n'y
  est suivi que de certaines valeurs). Ces contrôles ne dépendent d'aucune statistique.

### L4 — L'encodage Base64 du chiffré abaisse l'entropie à ~6 bits/octet
Encoder le chiffré en Base64 ramène l'entropie à log2(64) = 6, sous tous les seuils classiques.
B1 et B2 détectent **0 %** de ce mode.

**Vigie** compare le fichier à sa **pré-image**, c'est-à-dire son empreinte avant modification
(index initial, lecture précédente, ou fichier d'origine dans le cas d'une copie `x.docx` →
`x.docx.lock`). Un JPEG devenu du texte Base64 constitue un **changement de format réel**, très rare
en usage légitime « sur place ». Sans pré-image, la saturation de l'alphabet Base64
(entropie maximale pour cet alphabet) reste un signal.

### L5 — Sysmon ne voit pas le chiffrement « sur place »
Sysmon journalise la création ou l'écrasement d'un fichier (EID 11). En revanche, il ne journalise
pas l'écriture dans un fichier existant ouvert sans troncature : ouvrir, chiffrer des blocs,
fermer. Une architecture « Sysmon + EQL » seule ne voit donc pas l'acte central du ransomware
intermittent.

**Vigie** fournit un capteur **ETW Microsoft-Windows-Kernel-File**. Il expose les écritures avec
le PID exact, et il émet un événement à la fermeture du handle, quand le contenu est stable.
Sysmon reste utilisé pour ce qu'il fait bien : les précurseurs (VSS, bcdedit, notes de rançon),
traités par les règles fournies dans `detection/`.

### L6 — Les attaques lentes contournent les fenêtres de débit
Les détecteurs à fenêtre glissante (« N fichiers en T secondes ») sont contournés par un
chiffrement lent, par exemple un fichier toutes les 3 minutes.

**Vigie** ajoute un **score cumulatif à décroissance exponentielle** par processus (demi-vie de
6 h). Le chiffrement lent finit par l'emporter, et les modifications légitimes isolées s'effacent.

### L7 — Les fichiers canaris sont contournables
Les leurres déposés en tête d'ordre alphabétique sont efficaces contre un parcours trié. Un
attaquant qui les reconnaît ou qui parcourt les fichiers au hasard réduit leur apport.

**Vigie** traite les fichiers-pièges comme un **signal additionnel**, pas comme le cœur de la
détection. Le banc d'essai mesure séparément « pièges seuls », « contenu seul » et « les deux »
face à un attaquant en ordre aléatoire.

### L8 — Les outils s'adressent aux experts
Une alerte de SIEM ou un terme comme « chiffrement de masse » n'aide pas un particulier. L'accès
contrôlé aux dossiers de Windows bloque des programmes légitimes sans expliquer quoi faire ensuite.

**Vigie** propose une fenêtre en langage courant : un état en une phrase, des consignes ordonnées
en cas d'attaque (reprises de l'ANSSI et de Cybermalveillance.gouv.fr), un bouton d'arrêt, et la
récupération des fichiers. ShieldFS avait montré l'intérêt des copies automatiques, mais avec un
pilote noyau ; Vigie le fait sans droits administrateur, au prix d'une protection plus faible des copies.

### L9 — Pas d'évaluation reproductible et comparable
Les publications et les éditeurs donnent rarement les fichiers perdus par mode de chiffrement,
le taux de faux positifs sur des charges de travail difficiles, ni la capacité de généralisation
à un mode inconnu.

**Vigie** fournit un **banc d'essai ouvert et reproductible** (`vigie bench`) :
- des références B1/B2 sur les mêmes données ;
- deux réglages (pré-image connue ou inconnue) ;
- un test **leave-one-attack-out** (un mode d'attaque absent de l'entraînement) ;
- une validation sur **989 vrais fichiers publics** (Govdocs1), jamais utilisés pour le réglage ;
- 10 charges légitimes « qui ressemblent à un ransomware » (rotation gzip, archivage xz, export
  photo, ré-enregistrement bureautique…) ;
- des extensions neutralisées entre fichiers bénins et attaqués, pour que le modèle ne puisse pas
  apprendre l'extension au lieu du chiffrement ;
- des corpus d'évaluation générés avec des graines distinctes de l'entraînement, donc sans fuite
  de données.

## 3. Ce qui n'est pas nouveau

Geler le programme qui chiffre et garder des copies existe déjà, dans les outils grand public cités
plus haut. L'apport de Vigie n'est pas là. Il tient en trois points :

- une détection **ouverte et mesurée** : chaque règle est lisible, et les taux d'erreur sont publiés
  par façon de chiffrer, sur de vrais fichiers (Govdocs1, NapierOne) ;
- des **contournements mesurés sur un vrai Windows** et corrigés : projection en mémoire, renommage
  avant lecture, noms courts 8.3, fichiers jamais refermés, attaque répartie (voir
  [ARCHITECTURE](ARCHITECTURE.md#service-windows--protection-renforcée-version-2)) ;
- un outil **gratuit, local et en français courant**, utilisable sans connaissance technique.

## 4. Ce que Vigie ne prétend pas résoudre

Voir la section « Limites » du [README](../README.md) et le [modèle de menace](ARCHITECTURE.md#modèle-de-menace).

## Références

- N. Scaife, H. Carter, P. Traynor, K. Butler — [*CryptoLock (and Drop It): Stopping Ransomware Attacks on User Data*](https://ieeexplore.ieee.org/document/7536529), IEEE ICDCS 2016.
- A. Continella et al. — [*ShieldFS: A Self-healing, Ransomware-aware Filesystem*](https://doi.org/10.1145/2991079.2991110), ACSAC 2016.
- A. Kharraz et al. — *UNVEIL: A Large-Scale, Automated Approach to Detecting Ransomware*, USENIX Security 2016, p. 757-772.
- A. Kharraz, E. Kirda — [*Redemption: Real-Time Protection Against Ransomware at End-Hosts*](https://doi.org/10.1007/978-3-319-66332-6_5), RAID 2017.
- S. Mehnaz, A. Mudgerikar, E. Bertino — [*RWGuard: A Real-Time Detection System Against Cryptographic Ransomware*](https://doi.org/10.1007/978-3-030-00470-5_6), RAID 2018.
- F. Casino, K.-K. R. Choo, C. Patsakis — [*HEDGE: Efficient Traffic Classification of Encrypted and Compressed Packets*](https://arxiv.org/abs/1905.11873), IEEE Transactions on Information Forensics and Security, 2019.
- A. Milenkoski, J. Walter — [*Crimeware Trends: Ransomware Developers Turn to Intermittent Encryption to Evade Detection*](https://www.sentinelone.com/labs/crimeware-trends-ransomware-developers-turn-to-intermittent-encryption-to-evade-detection/), SentinelLabs, 2022.
- Splunk — [*Truth in Malvertising?*](https://www.splunk.com/en_us/blog/security/truth-in-malvertising.html) (mesures de vitesse, LockBit 2.0 et ses 4 premiers Kio).
- S. R. Davies, R. Macfarlane, W. J. Buchanan — [*NapierOne: A modern mixed file data set alternative to Govdocs1*](https://doi.org/10.1016/j.fsidi.2021.301330), Forensic Science International: Digital Investigation 40, 301330, 2022 (fichiers récents et fichiers chiffrés par de vrais rançongiciels).
- Rhea — [arXiv:2601.18216](https://arxiv.org/abs/2601.18216) ; détection de rançongiciel — [arXiv:2510.15133](https://arxiv.org/abs/2510.15133).
- S. Garfinkel et al. — corpus public [Govdocs1](https://digitalcorpora.org/corpora/file-corpora/files/), Digital Corpora (vrais fichiers utilisés pour la validation).
- ANSSI — [infographie rançongiciel](https://cyber.gouv.fr/sites/default/files/document/rancongiciel_infographie_anssi.pdf) : ne pas éteindre, mettre en veille prolongée si possible.
- Cybermalveillance.gouv.fr — [mémo rançongiciels](https://www.cybermalveillance.gouv.fr/medias/2025/06/210630_Memo_Rancongiciels_SCREEN.pdf) : se déconnecter, ne pas payer, se faire aider.
- MITRE ATT&CK — T1486 *Data Encrypted for Impact*, T1490 *Inhibit System Recovery*.
- Microsoft — [documentation Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) (événements 11, 23, 26) et du fournisseur ETW Microsoft-Windows-Kernel-File.
