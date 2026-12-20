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
| Réversibilité totale | AES-256-CTR avec une clé conservée dans le bac à sable. `vigie restore` restaure chaque fichier, et le contrôle SHA-256 face au manifeste initial est testé automatiquement pour les 10 combinaisons mode × stratégie |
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

## Divulgation

Vigie n'exploite aucune vulnérabilité. Si vous découvrez un contournement du moteur, documentez
le mode d'attaque dans le simulateur et ajoutez-le au banc d'essai : c'est ainsi que le projet
progresse.
