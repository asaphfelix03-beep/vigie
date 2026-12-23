# Vigie

[![tests](https://github.com/asaphfelix03-beep/vigie/actions/workflows/tests.yml/badge.svg)](https://github.com/asaphfelix03-beep/vigie/actions/workflows/tests.yml)
[![version](https://img.shields.io/github/v/release/asaphfelix03-beep/vigie?include_prereleases&label=version)](https://github.com/asaphfelix03-beep/vigie/releases)
![Windows · Linux · macOS](https://img.shields.io/badge/Windows%20%C2%B7%20Linux%20%C2%B7%20macOS-0b6bcb)
[![licence MIT](https://img.shields.io/badge/licence-MIT-green)](LICENSE)

**Français** · [English](README.en.md) · [Site et téléchargement](https://asaphfelix03-beep.github.io/vigie/)

**Vigie prévient quand un programme est en train de bloquer vos fichiers, l'arrête, et vous aide à
les récupérer.** Gratuit, open source, rien sur vous ni sur vos fichiers ne quitte l'ordinateur.

Un rançongiciel (ransomware) chiffre vos documents et vos photos, puis réclame de l'argent. Vigie
surveille vos dossiers, garde des copies de secours et affiche une alerte claire dès les premiers
fichiers touchés.

<p align="center">
  <img src="docs/images/fenetre.png" width="47%" alt="Fenêtre principale : vos fichiers sont surveillés">
  &nbsp;
  <img src="docs/images/alerte.png" width="40%" alt="Alerte : Vigie a arrêté un programme qui bloquait vos fichiers">
</p>

**[Télécharger Vigie](https://asaphfelix03-beep.github.io/vigie/)** · Si Vigie vous est utile, une ⭐ en haut de cette page aide d'autres personnes à le trouver.

## Installer

Téléchargez la dernière version dans la page
[Releases](https://github.com/asaphfelix03-beep/vigie/releases). Python n'est pas nécessaire.

| Système | Fichier | Lancer | Protection renforcée (gel du programme) |
|---|---|---|---|
| Windows 10 et 11 | `Vigie-windows.zip` | décompresser, double-cliquer sur `Vigie.exe` | oui |
| Linux (x86-64) | `Vigie-linux.tar.gz` | `tar xzf Vigie-linux.tar.gz && ./Vigie/Vigie` | oui, avec systemd et Linux 5.17 ou plus récent |
| macOS, puce Apple | `Vigie-macos.zip` | décompresser, puis clic droit sur `Vigie`, « Ouvrir » | oui, macOS 13 ou plus récent, une autorisation à donner |
| macOS, Intel | `Vigie-macos-intel.zip` | idem | idem |

Les programmes ne sont pas signés : Windows affiche « Éditeur inconnu », macOS demande une
confirmation au premier lancement. Certains antivirus mettent de côté un programme nouveau et non
signé le temps de l'analyser : Avast (CyberCapture) a retenu `Vigie.exe` puis l'a jugé sain lors de
nos essais. Comparez l'empreinte du fichier avec `SHA256SUMS.txt`, publié avec chaque version, et
signalez le faux positif à l'éditeur de l'antivirus si le blocage persiste. Depuis l'alpha.5, chaque paquet porte
aussi une attestation de GitHub : `gh attestation verify Vigie-windows.zip --repo asaphfelix03-beep/vigie`
prouve qu'il a été construit par GitHub Actions à partir de ce dépôt ([politique de signature du code, *Code signing policy*](docs/SIGNATURE.md)).
Depuis les sources, partout : `pip install .` puis `vigie-app`.

**Mettre à jour** : le bouton « Vérifier les mises à jour », en bas de la fenêtre, indique s'il existe une
version plus récente (depuis l'alpha.6). Téléchargez-la et remplacez l'ancien dossier : les réglages et les
copies de secours sont gardés.

## Utiliser

1. Cliquez sur « Protéger Documents, Images et Bureau », ou choisissez un dossier.
2. Cochez « Lancer Vigie à l'ouverture de session ».
3. Conseillé si vous pouvez obtenir les droits administrateur une fois : cliquez sur
   « Activer la protection renforcée… ». Vigie **gèle alors le programme qui chiffre**, et ses
   copies de secours ne peuvent plus être modifiées sans droits administrateur. Sous macOS, il reste
   à ajouter `vigie-service` dans Réglages Système, Confidentialité et sécurité, Accès complet au
   disque : Vigie ouvre la page et montre le fichier.

| Si… | Vigie… |
|---|---|
| plusieurs fichiers deviennent illisibles | affiche quoi faire, dans l'ordre, et un bouton pour arrêter l'ordinateur tout de suite |
| des fichiers sont abîmés ou ont disparu | en remet une bonne version dans un nouveau dossier, sans toucher aux autres |
| vous doutez d'un fichier | dit s'il semble normal, abîmé ou chiffré |
| c'était vous | reprend la surveillance après un clic sur « C'était moi » |
| (protection renforcée) un programme chiffre vos fichiers | le gèle, puis vous propose de l'arrêter définitivement |

**À savoir avant de compter dessus**

- Vigie **ne remplace pas un antivirus** et ne peut pas garantir d'arrêter une attaque.
- Les copies de secours sont sur le même disque : un pirate qui les vise peut les détruire (sans la
  protection renforcée, ou s'il a obtenu les droits administrateur). Gardez aussi une copie sur un
  disque **débranché**.
- Ne sont pas copiés : les fichiers de plus de 200 Mo et ceux qui sont « en ligne seulement »
  (OneDrive). Les copies occupent 20 Go au plus et laissent toujours 5 Go libres.
- Ce n'est pas un produit certifié : le code et les mesures sont publics pour être vérifiés.

## Ce qui le distingue

Beaucoup de détecteurs cherchent des fichiers devenus « aléatoires » (entropie élevée). Or les
archives et les photos ont déjà l'air aléatoires, et les rançongiciels récents ne chiffrent qu'une
partie des fichiers pour rester discrets. Vigie vérifie plutôt si le fichier est **encore valide**,
**bloc par bloc**, et le compare à son état d'**avant**.

### Sur de vrais fichiers

989 documents publics (corpus Govdocs1) jamais utilisés pendant la mise au point, attaqués de 6 façons
par notre simulateur, et modifiés de façons légitimes. État antérieur du fichier connu.

| | Entropie seule (B1) | Entropie + type (B2) | **Vigie** |
|---|---|---|---|
| Fichiers attaqués reconnus | 55,4 % | 33,0 % | **99,4 %** |
| Fichiers sains accusés à tort | 77,0 % | 1,0 % | **0,05 %** (2 sur 4 380) |

### Sur des fichiers récents, chiffrés par de vrais rançongiciels

Corpus public NapierOne (2022) : formats récents (DOCX, XLSX, vidéos, archives, WebP...) et les mêmes
fichiers chiffrés par 30 familles réelles (LockBit, Conti, BlackCat, Ryuk, WannaCry...). Analyse d'un
fichier seul, sans voir le programme agir.

| | Résultat |
|---|---|
| Fichiers chiffrés reconnus, sans l'original | **1 132 sur 1 156** (97,9 %) |
| Fichiers chiffrés reconnus, original connu | **770 sur 771** |
| Fichiers sains accusés à tort (61 types) | 7 sur 1 933, tous des PNG coupés à 1 Mio dans le corpus, donc réellement abîmés |
| Validation : fichiers sains jamais vus (62 types) | **3 sur 977** (0,3 %) : CSS et SVG remplis de Base64 |
| Écarts entre les moteurs Python et Rust | 0 |

La première mesure accusait 47 fichiers sains : archives TAR, flux zlib et correctifs Windows (`PA30`)
n'étaient pas reconnus. Ces formats sont maintenant vérifiés (somme de contrôle de chaque en-tête TAR,
flux zlib décompressé), puis validés sur les 977 fichiers neufs. Les manqués sans original viennent
surtout de BlackBasta, qui ne chiffre que des tranches de 64 octets : l'original les révèle.
L'unique manqué avec original (NotPetya) est un document OLE resté parfaitement valide.

### Attaques complètes

Corpus synthétique, 16 scénarios d'attaque et 10 usages légitimes, 3 essais chacun, 120 fichiers par
essai. Le programme attaquant est gelé à la première alerte.

| | Entropie seule (B1) | Entropie + type (B2) | **Vigie** |
|---|---|---|---|
| Attaques stoppées | 42/48 | 36/48 | **48/48** |
| Fichiers perdus, en-tête épargné (médiane) | 3 | 33 | **3** |
| Fichiers perdus, chiffré encodé en Base64 | 120 (tous) | 120 (tous) | **3** |
| Fichiers perdus, chiffré caché dans un ZIP valide | 3 | 120 (tous) | **3** |
| Fichiers perdus, attaque lente (médiane) | 12 | 12 | **7** |
| Fausses alertes sur usages légitimes | 12/30 | 3/30 | **0/30** |

B1 et B2 utilisent le même moteur comportemental que Vigie : l'écart mesure la seule analyse de
contenu. Tableaux complets : [results/BENCHMARK.md](results/BENCHMARK.md).

**L'IA seule ne suffit pas.** Face à une attaque absente de l'entraînement, elle tombe à 0 ou 1 % pour
trois modes sur six ; Vigie reste au-dessus de 95 %. Les règles explicables décident donc, et l'IA
n'intervient que si l'état antérieur du fichier est inconnu.

### Protection renforcée : le service

Essai réel sur un PC sous Windows 11, service lancé en administrateur, 150 fichiers par scénario. Notre
rançongiciel simulé chiffre environ un fichier par milliseconde, bien plus vite que la plupart des
vrais. Délai médian entre l'écriture et le verdict : 35 ms ; aucun événement perdu.

| Façon de chiffrer | Programme gelé | Fichiers touchés avant le gel |
|---|---|---|
| Sur place | oui | 18 |
| Copie chiffrée, puis original supprimé | oui | 17 |
| Fichier temporaire qui remplace l'original | oui | 11 |
| Projection en mémoire (aucun événement d'écriture) | oui | 69 |
| Chemins en noms courts 8.3 | oui | 42 |
| Fichiers jamais refermés | oui | 110 |
| Attaque partagée entre 4 programmes | 4 sur 4 | 150 (trop rapide) |
| Usage normal (contrôle) | **aucun gel, aucune alerte** | 0 |

Installé pour de vrai : programme gelé après 11 fichiers, les 12 fichiers touchés récupérés, aucun
échec. Un compte sans droits administrateur n'a pu ni arrêter le service, ni lui donner d'ordre, ni
modifier ses copies.

Mêmes attaques sur des machines neuves, à chaque modification du code (GitHub Actions, tâche `gel`).
Le programme attaquant y est lancé par un compte ordinaire, le service par l'administrateur. Fichiers
touchés sur 150 avant le gel :

| Façon de chiffrer | Linux | macOS | Windows |
|---|---|---|---|
| Sur place | 3 | 11 | 47 |
| Copie chiffrée, puis original supprimé | 12 | 22 | 49 |
| Fichier temporaire qui remplace l'original | 3 | 30 | 38 |
| Projection en mémoire | 36 | 14 | 150 |
| Fichiers jamais refermés | 150 | 150 | 150 |
| Attaque partagée entre 4 programmes | 60 | 150 | 150 |
| Usage normal (contrôle) | aucun gel | aucun gel | aucun gel |

Tous les programmes attaquants ont été gelés, aucun autre. Un seul passage par case : ces nombres
varient d'un essai à l'autre, car l'attaque traite 150 fichiers en une fraction de seconde. Après une
installation réelle, tous les fichiers touchés ont été récupérés sous Linux et macOS. Les Mac de GitHub
n'exigent pas l'autorisation « Accès complet au disque » : cette étape n'a pas encore été essayée sur le
Mac d'un particulier.

## Pour les développeurs

```powershell
python -m venv .venv
.venv\Scripts\pip install -e ".[dev]"

.venv\Scripts\vigie-app                        # l'application
.venv\Scripts\vigie demo --mode intermittent   # attaque simulée, gelée, puis restaurée
.venv\Scripts\vigie analyze mon_fichier.docx   # verdict expliqué
.venv\Scripts\vigie bench                      # refait les mesures (15 à 40 min)
.venv\Scripts\pytest
.\construire-exe.ps1                           # fabrique dist\Vigie.zip
```

Surveillance pour un poste administré, avec alertes JSON pour un SIEM :

```powershell
vigie watch C:\Donnees --honeyfiles                                  # alerte seulement
pip install -e ".[etw]"
vigie watch C:\Donnees --honeyfiles --sensor etw --response suspend  # administrateur, expérimental
```

`--honeyfiles` crée des fichiers-pièges dans le dossier surveillé.

Le moteur de la version 2, en Rust, est dans `moteur/` ; le service qui l'utilise, dans
`service/` (`cargo test` ; essai réel en administrateur : `tests/essai_service.py`) :

```powershell
cd moteur
cargo build --release
```

Avec la chaîne `x86_64-pc-windows-gnu`, l'édition de liens échoue si le chemin du projet contient un
accent : donner alors un dossier sans accent dans la variable `CARGO_TARGET_DIR`.

### Comment ça marche

1. **Contenu** : entropie et test du χ² sur 32 blocs ; structure interne des PDF, Office, images et
   archives ; contenu des ZIP.
2. **Avant / après** : un JPEG devenu du texte, des blocs devenus aléatoires.
3. **Comportement** : 3 originaux détruits en 60 s, ou un score cumulé pour les attaques lentes. Une
   copie qui ne détruit rien ne déclenche rien.
4. **Réponse** : alerte et copies de secours pour un particulier ; gel du processus et alerte au
   format ECS pour un poste administré.

## Limites

- **Rançongiciel simulé.** Aucun échantillon réel n'a été exécuté. Les chiffres comparent des
  méthodes ; ils ne prédisent pas un taux de détection sur le terrain.
- **Sans l'original**, un chiffrement intermittent très fin passe parfois : BlackBasta (tranches de
  64 octets) dans 13 cas sur 38. Vidéos et sons sont reconnus par leur en-tête, sans contrôle de
  structure.
- **Feuilles de style et SVG remplis de Base64** : 3 sur 977 accusés à tort sans l'original.
- **Sans la protection renforcée, l'application alerte mais n'arrête pas le programme** : sans droits
  administrateur, le système ne dit pas lequel écrit. En essai, 13 à 25 fichiers sur 60 étaient déjà
  touchés quand la fenêtre s'est affichée. Tous sont récupérables tant que les copies sont intactes.
- **Le service gèle après coup, il ne bloque pas l'écriture** : il faudrait un pilote noyau signé.
  Une attaque très rapide, répartie sur de nombreux programmes, ou qui ne referme pas ses fichiers
  en touche des dizaines avant le gel ; les copies de secours servent alors.
- **Un attaquant administrateur** peut arrêter le service et effacer ses copies. Un seul
  utilisateur par PC est prévu. Sur un partage réseau, l'écriture vient du service SMB : alerte
  possible, gel impossible.
- **Un script qui lance un programme par fichier** (par exemple `openssl` en boucle) échappe au gel :
  chaque programme a fini avant d'être jugé. L'alerte et les copies de secours fonctionnent.
- **Linux** : pas de protection renforcée sans systemd, ni sur certains disques (NFS, eCryptfs, et
  Btrfs avant Linux 6.8). L'installation le dit et ne change rien.
- **Contournements connus** : recalculer les CRC d'un PNG, ranger le chiffré dans un 7z ou un RAR,
  répartir l'attaque sur de nombreux processus (pour la surveillance par processus).
- **Données sans format connu, déjà aléatoires** : leur chiffrement est indiscernable d'une
  réécriture normale. « Vérifier un fichier » répond alors « Impossible à dire ».
- Règles Sysmon, Sigma, EQL et osquery : jamais exécutées dans un SIEM. Le capteur ETW Python de la
  version 1 n'a pas été essayé ; celui du service Rust, si.

## Documentation

- [Contribuer](CONTRIBUTING.md) · [Signaler une faille](SECURITY.md) · Licence [MIT](LICENSE)
- [Politique de signature et vie privée](docs/SIGNATURE.md) (Code signing policy)
- [État de l'art et limites comblées](docs/ETAT_DE_L_ART.md)
- [Architecture et modèle de menace](docs/ARCHITECTURE.md)
- [Sécurité du simulateur et éthique](docs/SECURITE_ET_ETHIQUE.md)
- [Présenter Vigie en 15 minutes](docs/PRESENTATION.md)
