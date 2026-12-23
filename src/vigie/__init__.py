"""Vigie — détection précoce de ransomware.

Vigie analyse le contenu des fichiers modifiés (entropie par blocs, test du chi²,
intégrité structurelle des formats) et le comportement des processus (rythme
d'écriture, renommages, fichiers-pièges) pour stopper un chiffrement de masse,
y compris lorsqu'il est intermittent ou encodé pour masquer son entropie.
"""

__version__ = "2.0.0a6"
