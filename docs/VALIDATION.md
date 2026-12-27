# Validation et preuves

| Contrôle | État | Portée de la preuve |
|---|---|---|
| SHA-256 | Tests présents | Vecteur connu; ne valide pas l'intégrité de la machine |
| Scanner fichier | Tests présents | Marqueur de test uniquement; lecture seule |
| Scanner récursif | Tests présents | Parcours borné, non-modification, limite de fichiers; lien symbolique testé sur Unix |
| IDS | Tests présents | Événements synthétiques fournis au moteur |
| Politique IPS | Tests présents | Décision abstraite; aucun paquet bloqué |
| Remédiation | Tests présents | Planification seulement; aucune suppression exécutée |
| Scope TCP | Tests présents | Allowlist exacte et limites |
| CI GitHub | En attente de résultat du HEAD | Runner Windows; vérifier chaque exécution |
| ETW / WFP | NOT_IMPLEMENTED | Aucun collecteur ni filtre Windows |
| Antivirus temps réel | NOT_IMPLEMENTED | Aucun minifilter, service ou protection comportementale |
| Validation sur matériel physique | NOT_VALIDATED | Aucun essai physique documenté |

Les tests locaux et CI ne prouvent pas une protection opérationnelle. Une simulation ou QEMU ne constitue pas une preuve sur matériel réel. Le scanner repose actuellement sur une signature de démonstration et ne doit pas être utilisé comme antivirus de production.
