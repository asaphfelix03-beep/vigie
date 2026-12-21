# Sécurité du simulateur et cadre éthique

Vigie contient un **simulateur de ransomware**, indispensable pour mesurer la détection. Il est
conçu pour être inutilisable comme arme et sûr même en cas de mauvaise manipulation.

## Garde-fous techniques

| Garde-fou | Implémentation |
|---|---|
| Confinement | Le simulateur refuse tout dossier sans marqueur `.vigie-sandbox` (`sandbox.require_sandbox`) |
| Marqueur non transférable | Le marqueur contient le chemin absolu du bac à sable. S'il est copié ailleurs, il est refusé |
| Dossiers interdits | Racines de disque, dossier utilisateur, `%SystemRoot%`, `Program Files` et `ProgramData` sont refusés, même avec un marqueur |
| Pas de fuite par lien | Les liens symboliques et jonctions qui sortent du bac à sable sont ignorés |
| Plafond | Plus de 20 000 fichiers : arrêt par sécurité |
| Réversibilité totale | AES-256-CTR avec une clé conservée dans le bac à sable. `vigie restore` restaure chaque fichier, et le contrôle SHA-256 face au manifeste initial est testé automatiquement pour les 12 combinaisons mode × stratégie |
| Arrêt brutal sans perte | Les métadonnées de restauration sont journalisées **avant** chaque écriture. Un processus tué entre les deux reste restaurable (testé) |
| Pas de réponse à l'aveugle | Vigie ne gèle ou ne tue que le PID fourni par le capteur, jamais un PID deviné. Avec le capteur `watchdog`, `suspend` et `kill` sont refusés |
| Aucune capacité offensive | Pas de réseau, pas de propagation, pas de persistance, pas d'élévation de privilèges, pas de suppression des clichés VSS, pas d'arrêt de services |
| Note explicite | La « note de rançon » indique qu'il s'agit d'un exercice et donne la commande de restauration |

## Cadre d'utilisation

- Utiliser Vigie uniquement sur des machines dont vous êtes responsable, ou avec une autorisation
  écrite.
- Ne jamais exécuter de véritable échantillon de ransomware hors d'un laboratoire isolé
  (machine virtuelle sans réseau, avec instantané).
- Le mode `kill` termine un processus sans confirmation. En production, préférer `suspend`, qui
  est réversible et préserve les preuves.
- Les alertes contiennent des chemins de fichiers utilisateur, qui peuvent être des données
  personnelles (RGPD). Les traiter et les conserver selon la politique de l'organisation.

## Application grand public

- **Aucun envoi** : l'application ne se connecte pas à Internet.
- **Copies de secours non chiffrées**, dans `%LOCALAPPDATA%\Vigie`. Elles contiennent les mêmes données
  personnelles que les originaux, y compris au moins 7 jours après leur suppression. Pour tout effacer,
  fermer Vigie puis supprimer ce dossier.
- **Rien d'irréversible sans clic** : l'arrêt de l'ordinateur est toujours une décision de l'utilisateur.
  La veille prolongée, conseillée par l'ANSSI, est préférée ; à défaut, l'extinction est annoncée comme
  telle, avec la perte du travail non enregistré.
- **Pas de fausse sécurité** : la fenêtre rappelle que Vigie ne remplace ni un antivirus, ni une
  sauvegarde débranchée.

## Protection renforcée (le service)

- **Droits élevés, surface réduite** : le service tourne avec les droits du système (LocalSystem,
  root), car geler un programme et voir qui écrit l'exigent. Tout le code `unsafe` tient dans
  `service/src/win.rs` et `unix.rs` ; le reste du code Rust l'interdit. Sous Linux, systemd lui retire
  le réseau, les droits inutiles et toute écriture hors de ses copies.
- **Personne d'autre ne commande le service** : seul un administrateur peut l'arrêter ou lui envoyer
  un ordre (« C'était moi », « Arrêter », « J'ai terminé »). L'application lit son état, sans plus.
- **Copies réservées** : leur dossier est lisible par l'utilisateur, modifiable seulement par le
  système et les administrateurs. Les copies ne sont pas chiffrées. Sous Linux et macOS, un fichier que
  l'utilisateur ne pourrait pas lire lui-même (lien vers `/etc/shadow`, par exemple) n'est jamais copié,
  et un dossier appartenant à quelqu'un d'autre est refusé.
- **Jamais de PID deviné** : le service ne gèle que l'auteur sûr d'une écriture, ou un auteur vu sur
  au moins 3 fichiers suspects. Le noyau, les processus critiques, les programmes système protégés
  et `explorer.exe` ne sont jamais gelés. Un gel se défait en un clic.
- **Désinstallation** : « désactiver » retire le service et garde les copies déjà faites. Pour les
  effacer aussi : `vigie-service desinstaller --copies`, en administrateur.
- `tests/essai_service.py` lance un **lanceur administrateur d'essai** qui exécute le service à la
  demande pendant 2 heures au plus. Il sert aux mesures ; il ne fait pas partie du produit.

## Divulgation

Vigie n'exploite aucune vulnérabilité. Si vous découvrez un contournement du moteur, documentez
le mode d'attaque dans le simulateur et ajoutez-le au banc d'essai : c'est ainsi que le projet
progresse.
