# Architecture cible
| Domaine | Composants prévus | État initial |
|---|---|---|
| Antivirus | SHA-256, signatures, analyse statique, heuristique | Empreinte SHA-256 uniquement |
| EDR/HIDS | Processus, services, registre, ETW | À implémenter |
| IDS/NIDS | Événements hôte et réseau, corrélation | À implémenter |
| IPS | Politique audit/enforcement, allowlist, expiration | Moteur de décision abstrait |
| Pare-feu | Windows Filtering Platform | À implémenter |
| Réponse | isolation, arrêt contrôlé, suppression vérifiée | Planificateur de décision uniquement |
| Tests autorisés | inventaire de surface et validation locale | Contrôle d'autorisation IP uniquement |
| Accessibilité | CLI, annonces structurées, clavier, NVDA/JAWS | À implémenter |
## Principes
1. Rust avec interdiction de code unsafe dans le noyau logique portable.
2. Séparation entre détection, décision, action et audit.
3. Mode audit par défaut; l'enforcement nécessite une configuration explicite.
4. Aucun effacement incertain ou non approuvé.
5. Les composants Windows privilégiés (ETW/WFP/services/pilotes) sont isolés derrière des interfaces testables.
6. Les simulations sont étiquetées comme telles; elles ne prouvent pas le fonctionnement sur machine physique.
