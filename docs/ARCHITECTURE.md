# Architecture de Vigie

## Vue d'ensemble

```mermaid
flowchart LR
    subgraph Capteurs
        ETW["ETW Kernel-File<br/>(admin, PID exact)"]
        WD["watchdog<br/>(sans privilège)"]
        RP["Rejeu JSONL<br/>(tests)"]
    end
    subgraph Moteur["Moteur de détection"]
        IDX["Index des pré-images"]
        FEAT["Analyse de contenu<br/>entropie & χ² par bloc<br/>intégrité du format · CRC"]
        CLF["Verdict fichier<br/>règles explicables<br/>(+ forêt aléatoire sans pré-image)"]
        CORR["Corrélation par processus<br/>fenêtre 60 s · score cumulatif<br/>fichiers-pièges · notes · extensions"]
    end
    subgraph Reponse["Réponse"]
        RESP["Gel du processus<br/>(suspend) ou arrêt"]
        LOG["Alerte JSON ECS"]
    end
    subgraph Particulier["Application grand public"]
        APP["Fenêtre en langage courant<br/>arrêt d'urgence"]
        COFFRE["Copies de secours<br/>gelées à l'alerte"]
    end
    SIEM["SIEM Elastic / Splunk<br/>+ Sysmon, Sigma, EQL, osquery"]

    ETW & WD & RP -->|FileEvent| CORR
    CORR -->|fichier écrit| FEAT
    IDX --> CLF
    FEAT --> CLF --> CORR
    CORR -->|alerte| RESP & LOG & APP
    CLF -->|version saine| COFFRE
    COFFRE -->|récupération| APP
    LOG --> SIEM
```

## Composants

| Module | Rôle | Décision clé |
|---|---|---|
| `events.py` | `FileEvent` commun à tous les capteurs | Le moteur ignore d'où vient l'événement : on peut changer de capteur sans toucher à la détection |
| `sensors/etw_sensor.py` | Microsoft-Windows-Kernel-File | Émet un `write` à la **fermeture** du handle (Cleanup) : contenu stable, une seule analyse par fichier |
| `sensors/watchdog_sensor.py` | ReadDirectoryChangesW | Attend 250 ms sans modification avant d'analyser ; pas de PID, donc alerte seule (jamais de gel) |
| `features.py` | Empreinte de contenu, 28 caractéristiques | Échantillonnage borné (32 blocs de 4 Kio, un tiré dans chaque tranche, plus la fin de fichier) ; validation profonde limitée à 16 Mio |
| `formats.py` | Structure interne des PDF, Office 97-2003, GIF, JPEG ; contenu des archives | Contrôles déterministes, lectures bornées : les fichiers analysés ne sont pas fiables |
| `model.py` | Verdict par fichier | Règles lisibles **d'abord**. La forêt aléatoire (150 arbres) n'est consultée que si la pré-image est inconnue, au seuil de 0,9 : sur de vrais fichiers, elle n'apporte rien sinon. Chaque alerte cite ses raisons |
| `engine.py` | Corrélation par processus | Alerte sur des **fichiers distincts** (réécrire 10 fois le même fichier ne compte qu'une fois) ; pré-image suivie à travers les renommages |
| `response.py` | Gel, journalisation, fichiers-pièges | N'agit que sur un PID fourni par le capteur. **Suspendre** plutôt que tuer, par défaut en démo : réversible, préserve la mémoire du processus (clés de chiffrement récupérables par l'analyse forensique) ; processus système protégés |
| `vault.py` | Copies de secours | N'accepte que des versions jugées saines, se gèle à l'alerte, ne restaure jamais par-dessus un fichier existant, vérifie chaque copie (SHA-256) |
| `guard.py` | Surveillance + coffre, sans interface | Ignore les fichiers « en ligne seulement » : les lire les téléchargerait |
| `app.py` | Fenêtre grand public | Aucun droit spécial, aucun terme technique ; rien d'irréversible sans clic de l'utilisateur |
| `simulator.py` | Ransomware simulé, réversible | 6 modes × 2 stratégies, confiné au bac à sable |
| `workloads.py` | 10 charges légitimes difficiles | Les faux positifs se mesurent, ils ne se supposent pas |
| `bench.py` | Banc d'essai reproductible | Séparation par fichier d'origine ; corpus des scénarios distincts de celui de l'entraînement ; validation sur de vrais fichiers publics |

## Moteur Rust (version 2)

`moteur/` réécrit l'analyse de contenu, les règles et la corrélation, en vue d'un service
permanent. La forêt aléatoire n'est pas reprise. Le service (ci-dessous) l'utilise ; l'application
sans droits garde le moteur Python.

Il ne détecte pas mieux : il rend **les mêmes verdicts**. Il lit les mêmes blocs que la version Python
(le générateur aléatoire de NumPy est reproduit), et `tests/test_moteur.py` compare les deux sur chaque
fichier et chaque événement. Le 20 décembre 2026 :

| Comparaison | Cas | Écarts |
|---|---|---|
| Vrais fichiers installés sur un PC, intacts | 2 274 | 0 |
| Variantes normales et attaquées de 350 d'entre eux, avec et sans pré-image | 7 152 | 0 |
| Alertes sur 16 attaques et 10 usages normaux, événement par événement | 26 scénarios | 0 |

| Coût, même PC | Python | Rust |
|---|---|---|
| Mémoire, 3 770 fichiers indexés | 278 Mo | 3 Mo |
| Démarrage et index de ces fichiers | 7,7 s | 1,6 s |
| Analyse d'un fichier, médiane | 1,45 ms | 0,60 ms |

Sûreté : `unsafe` interdit dans ce code, débordements contrôlés, lectures et décompressions bornées ;
une panique d'un décodeur tiers vaut « non vérifiable » et n'arrête pas la surveillance.

## Service : protection renforcée (version 2)

`service/` est un service en Rust, lancé avec les droits administrateur au démarrage. Il s'installe
depuis l'application (« Activer la protection renforcée… », une demande d'administrateur) et fait ce
que l'application sans droits ne peut pas faire : **savoir quel programme écrit, et le geler**.

```mermaid
flowchart LR
    ETW["ETW, fanotify ou eslogger<br/>écritures, renommages,<br/>suppressions, fermetures"] --> TR["watch.rs<br/>qui a écrit quoi"]
    TR --> G["guard.rs<br/>moteur Rust, un acteur global"]
    G -->|auteurs sûrs| GEL["Gel du programme"]
    G -->|version saine| C["vault.rs<br/>copies réservées au service"]
    G --> E["etat.json"]
    E --> APP["Application<br/>(lecture seule)"]
    APP -->|ordres,<br/>administrateur| G
```

Le gardien et les copies sont les mêmes partout. Trois modules changent selon le système, avec la même
interface :

| | Windows | Linux | macOS |
|---|---|---|---|
| Qui écrit quoi (`watch*.rs`) | ETW Kernel-File | fanotify, disque entier, dossier et nom compris (Linux 5.17) | `eslogger`, fourni par Apple (macOS 13) |
| Gel, relance, arrêt (`win.rs`, `unix.rs`) | NtSuspendProcess | SIGSTOP, SIGCONT, SIGKILL | idem |
| Service (`setup*.rs`) | gestionnaire de services | systemd, disque en lecture seule sauf les copies, sans réseau | launchd |
| Copies | `C:\Program Files\Vigie\donnees` | `/var/lib/vigie` | `/Library/Application Support/Vigie/donnees` |
| Ordres | codes 128 à 130 du gestionnaire | fichier `ordre` dans le dossier des copies | idem |

Sous macOS, Apple réserve Endpoint Security aux éditeurs agréés : passer par son outil `eslogger` évite
cet agrément, au prix d'une autorisation « Accès complet au disque » donnée à la main.

Détail des modules, tels qu'ils sont sous Windows :

| Module | Rôle | Décision clé |
|---|---|---|
| `win.rs` | Seul code `unsafe` : session ETW, processus, chemins | Vidage des tampons ETW toutes les 20 ms : délai médian mesuré de 35 ms entre l'écriture et le verdict |
| `watch.rs` | Relie chaque écriture à son processus et à son fichier | Juge à la **fermeture** du fichier ; un fichier jamais fermé est jugé 2 s après sa première écriture ; noms courts 8.3 résolus |
| `guard.rs` | Corrélation, gel, ordres, état | Un **seul acteur global** : quatre processus qui se partagent l'attaque comptent ensemble. Ne gèle que l'auteur **sûr** d'une écriture jugée suspecte, ou un auteur déduit sur au moins 3 fichiers |
| `vault.rs` | Copies de secours | Dans `C:\Program Files\Vigie\donnees`, que l'utilisateur ne peut que lire : un rançongiciel sans droits administrateur ne peut ni les chiffrer ni les effacer |
| `setup.rs` | Installation, désinstallation, ordres | Dossiers refusés : racine d'un disque, Windows, Program Files, réseau. Seul un administrateur peut arrêter le service ou lui donner un ordre |

Ce que les essais réels ont appris, et que le capteur de la version 1 aurait manqué :

- un rançongiciel qui **projette le fichier en mémoire** (`mmap`) n'émet aucun événement d'écriture
  et ne change même pas la date de modification. Le service relit alors le fichier quand il est fermé
  et compare son contenu à l'index ;
- un fichier peut être **renommé avant** que le service ait pu le lire. L'écriture est alors rejouée
  sur le nouveau nom ;
- un second programme qui **lit** un fichier chiffré (antivirus, indexeur) n'en est pas l'auteur :
  il n'est jamais gelé sur ce seul indice.

Le gel est **réversible** : « C'était moi » relance le programme, « Arrêter définitivement » le
termine. Ne sont jamais gelés : le noyau (PID 0 et 4), le service lui-même, les processus critiques,
les programmes système de `System32` de la liste protégée et `explorer.exe`. Sous Linux : le premier
programme, le noyau, systemd, le bureau et l'ouverture de session, reconnus au fichier lui-même et pas
seulement à son chemin (un espace isolé peut imiter n'importe quel chemin). Sous macOS : les dossiers
système qu'aucun administrateur ne peut modifier. Bash, Python et les autres interpréteurs restent
gelables partout.

## Caractéristiques de contenu

| Caractéristique | Ce qu'elle capte |
|---|---|
| `sampled_entropy`, `head_entropy`, `tail_entropy` | Niveau d'entropie global, en tête et en fin |
| `block_entropy_mean/std/min` | Profil bimodal du chiffrement partiel |
| `frac_high_blocks`, `frac_uniform_blocks` | Part de blocs « aléatoires » (entropie ≥ 7,8 **et** χ² ≤ 330) |
| `log_chi2` | Médiane des χ² par bloc rapportée aux 255 degrés de liberté (~0 pour l'aléatoire) |
| `printable_ratio`, `base64_ratio` | Texte, et texte saturé dans l'alphabet Base64 |
| `magic_known`, `magic_matches_ext`, `legit_high_entropy_format` | Type réel contre type annoncé |
| `structure_ok`, `deep_valid` | Fin de fichier et renvois internes cohérents ; CRC (ZIP, PNG, gzip, xz, bzip2) et flux PDF valides |
| `inner_random`, `inner_locked` | Archive valide au contenu aléatoire ; archive à mot de passe |
| `uniform_anomaly` | Blocs uniformes dans un format qui ne l'est jamais (texte, BMP, SQLite, RTF, et JPEG hors flux d'image) |
| `has_baseline`, `delta_entropy`, `delta_uniform`, `delta_base64` | Évolution par rapport à la pré-image |
| `magic_lost`, `format_shift`, `structure_lost`, `ext_changed` | Transformations qu'aucune édition légitime sur place ne produit |

## Logique de décision (par processus)

Un fichier suspect ne compte que s'il y a **destruction d'un original** : le fichier existait déjà
(écrasement), ou bien le processus a aussi supprimé un fichier existant. Copier ou exporter des
données d'apparence aléatoire ne déclenche donc rien.

| Condition | Alerte |
|---|---|
| Écriture, renommage ou suppression d'un fichier-piège | **CRITIQUE**, immédiate |
| ≥ 3 originaux distincts détruits et jugés chiffrés en 60 s | HAUTE — « chiffrement de masse » |
| ≥ 2 fichiers chiffrés en 60 s **et** un indice de contexte (même extension inconnue ajoutée à ≥ 3 fichiers, ou même note déposée dans ≥ 3 dossiers) | HAUTE |
| Score cumulé ≥ 6 (demi-vie 6 h) | HAUTE — « chiffrement lent » |

Le seuil de 3 fichiers est un **choix explicite** : avec 1 ou 2, un utilisateur qui chiffre
volontairement deux fichiers déclencherait une alerte. Le coût mesuré de ce choix est de 3
fichiers perdus au minimum, contre une médiane de 10 publiée pour CryptoDrop en 2016 (sur un
corpus différent, donc une comparaison seulement indicative).

## Modèle de menace

**Hypothèses :** l'attaquant exécute du code avec les droits de l'utilisateur. Il connaît le
principe de Vigie, mais pas son modèle entraîné. Vigie, lancé en administrateur (capteur ETW), est
mieux protégé que le processus de l'utilisateur.

| Technique d'évasion | Couverte | Comment |
|---|---|---|
| Chiffré placé dans une archive valide (ZIP, gzip, bzip2, xz) | Oui | Le contenu des entrées est décompressé et analysé |
| Document remplacé par une archive à mot de passe | Oui | Comparaison à la pré-image |
| CRC recalculés (PNG), chiffré rangé dans un 7z ou un RAR | Non | Un CRC n'est pas une signature ; 7z et RAR ne sont pas lus par la bibliothèque standard de Python |
| Attaque des copies de secours | Oui avec le service, partiellement sans | Les copies du service ne sont modifiables que par un administrateur. Celles de l'application vivent sous le compte de l'utilisateur : une copie modifiée est refusée à la restauration, mais perdue. Contre un attaquant administrateur, seule une sauvegarde débranchée protège |
| Chiffrement intermittent / en-tête seul | Oui | Entropie et χ² par bloc, changement de format |
| Conservation de l'en-tête (skip-header) | Oui, partiellement | Renvois internes, CRC, blocs devenus aléatoires depuis la pré-image. Reste aveugle si le format n'a ni CRC ni structure contrôlable **et** est déjà uniforme (voir Limites) |
| Encodage Base64 du chiffré | Oui | Changement de format par rapport à la pré-image ; saturation de l'alphabet |
| Chiffrement lent | Oui | Score cumulatif à décroissance |
| Écriture d'une copie puis suppression | Oui | La pré-image du fichier d'origine est rattachée à la copie |
| Ordre de parcours aléatoire (évite les pièges) | Oui | La détection par le contenu ne dépend pas des pièges |
| Répartition sur plusieurs processus (un fichier par processus) | Oui avec le service | Le service corrèle toutes les écritures ensemble, puis gèle chaque auteur. En essai, 4 processus sur 4 gelés ; mais à 1 fichier par milliseconde chacun, les 150 fichiers étaient déjà touchés |
| Chiffrement par un processus de confiance injecté (explorer.exe…) | Partiellement | Détecté par le contenu, mais l'attribution vise le processus hôte, qui fait partie de la liste protégée contre l'arrêt |
| Projection du fichier en mémoire (`mmap`), sans événement d'écriture | Oui avec le service | Relecture à la fermeture, comparée à l'index |
| Chiffrement par un pilote noyau / BYOVD, ou arrêt de Vigie par un administrateur | Non | Hors périmètre d'un outil en espace utilisateur ; relève de l'EDR, de HVCI et de la protection anti-altération |
| Chiffrement à distance via un partage SMB (l'hôte attaquant n'est pas surveillé) | Partiellement | Vigie sur le serveur de fichiers voit les écritures, mais attribuées au processus `System` (service SMB) : l'alerte est possible, le gel non |
| Attaque adversariale ciblée contre le modèle ML | Oui, en grande partie | Le modèle ne peut qu'ajouter une suspicion, jamais innocenter un fichier que les règles accusent |

## Correspondance MITRE ATT&CK

| Technique | Couverture |
|---|---|
| T1486 Data Encrypted for Impact | Cœur de Vigie (contenu + comportement) |
| T1490 Inhibit System Recovery | Sysmon (EID 1), Sigma `shadow_copy_deletion`, EQL n°2, osquery (lignes de commande) |
| T1027 Obfuscated Files or Information (Base64) | Changement de format, saturation de l'alphabet Base64 |
| T1083 File and Directory Discovery | Contexte : rythme de parcours par processus |
| T1070.004 File Deletion | Suppression après écriture d'une copie chiffrée |
| T1485 Data Destruction (`cipher /w`) | Sysmon |
