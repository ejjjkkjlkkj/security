# Roadmap d'implémentation

## Livré dans la fondation
- Empreinte SHA-256 en lecture seule.
- Scan fichier limité à 64 Mio et signatures de test intégrées.
- Corrélation IDS sur événements fournis par un collecteur.
- Politique IPS abstraite audit/enforcement.
- Plan de remédiation avec approbation explicite.
- Journal d'audit JSONL.
- Tests unitaires et pipelines GitHub Actions.

## Prochaines intégrations Windows
1. Collecteur ETW signé et minimisé pour événements processus, réseau et sécurité.
2. Collecteur réseau NDIS/WFP en mode observation, sans interception cachée.
3. Fournisseur WFP callout documenté, règles transactionnelles et mécanisme de désactivation d'urgence.
4. Service Windows avec ACL restrictives, mise à jour signée et démarrage sûr.
5. Scanner récursif avec exclusions explicites, limites de ressources et gestion des liens.
6. Base de signatures authentifiée, versionnée, anti-rollback et mise à jour atomique.
7. Réponse endpoint : suspendre/isoler avec garde-fous, suppression uniquement après confirmation et validation du chemin.
8. Tests sur VM isolée puis poste Windows physique; rapports séparant simulation et preuve réelle.

Les modules présents ne prétendent pas fournir une interception réseau ou une protection temps réel tant que ces intégrations ne sont pas développées et validées.
