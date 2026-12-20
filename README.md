# Vigie

**Vigie prévient quand un programme est en train de bloquer vos fichiers, et vous aide à les récupérer.**

Un rançongiciel (ransomware) chiffre vos documents et vos photos, puis réclame de l'argent. Vigie
surveille vos dossiers, garde des copies de secours et affiche une alerte claire dès les premiers
fichiers touchés.

## Pour tout le monde

1. Décompressez `Vigie.zip`, puis double-cliquez sur `Vigie.exe`. Rien d'autre à installer, aucun
   droit administrateur.
2. Cliquez sur « Protéger Documents, Images et Bureau », ou choisissez un dossier.
3. Cochez « Lancer Vigie au démarrage de Windows ».

| Si… | Vigie… |
|---|---|
| plusieurs fichiers deviennent illisibles | affiche quoi faire, dans l'ordre, et un bouton pour arrêter l'ordinateur tout de suite |
| des fichiers sont abîmés ou ont disparu | en remet une bonne version dans un nouveau dossier, sans toucher aux autres |
| vous doutez d'un fichier | dit s'il semble normal, abîmé ou chiffré |
| c'était vous | reprend la surveillance après un clic sur « C'était moi » |

Tout reste sur votre ordinateur : Vigie n'envoie rien sur Internet.

**À savoir avant de compter dessus**

- Vigie **ne remplace pas un antivirus** et ne peut pas garantir d'arrêter une attaque.
- Les copies de secours sont sur le même disque : un pirate qui les vise peut les détruire. Gardez
  aussi une copie sur un disque **débranché**.
- Ne sont pas copiés : les fichiers de plus de 200 Mo et ceux qui sont « en ligne seulement »
  (OneDrive). Les copies occupent 20 Go au plus et laissent toujours 5 Go libres.
- Windows peut afficher « Éditeur inconnu » : le programme n'est pas signé.
- C'est un projet d'études, pas un produit certifié.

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

Le moteur de la version 2, en Rust, est dans `moteur/` (pas encore utilisé par l'application) :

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
- **Vrais fichiers anciens.** Govdocs1 contient surtout des PDF, pages web, images et documents Office
  97-2003. Les DOCX et XLSX n'ont été testés que sur des fichiers synthétiques, et les vidéos n'ont pas
  de contrôle de structure.
- **L'application alerte, elle n'arrête pas le programme** : sans droits administrateur, Windows ne dit
  pas lequel écrit. En essai, 13 à 25 fichiers sur 60 étaient déjà touchés quand la fenêtre s'est
  affichée. Tous sont récupérables tant que les copies de secours sont intactes.
- **Contournements connus** : recalculer les CRC d'un PNG, ranger le chiffré dans un 7z ou un RAR,
  répartir l'attaque sur de nombreux processus (pour la surveillance par processus).
- **Données sans format connu, déjà aléatoires** : leur chiffrement est indiscernable d'une
  réécriture normale. « Vérifier un fichier » répond alors « Impossible à dire ».
- **Capteur ETW non testé** (droits administrateur requis). Règles Sysmon, Sigma, EQL et osquery :
  jamais exécutées dans un SIEM.

## Documentation

- [État de l'art et limites comblées](docs/ETAT_DE_L_ART.md)
- [Architecture et modèle de menace](docs/ARCHITECTURE.md)
- [Sécurité du simulateur et éthique](docs/SECURITE_ET_ETHIQUE.md)
- [Guide de soutenance](docs/SOUTENANCE.md)
