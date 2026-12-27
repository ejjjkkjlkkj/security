# Validation et preuves
| Contrôle | Preuve attendue | État |
|---|---|---|
| Rust format/tests/clippy | Exécution GitHub Actions | En attente du premier run |
| Hash SHA-256 | Test du vecteur connu | Test automatisé ajouté |
| Politique IPS | Tests audit/enforcement | Tests automatisés ajoutés |
| Remédiation | Tests confiance/protection/approbation | Tests automatisés ajoutés |
| Portée des tests autorisés | Test allowlist exacte | Test automatisé ajouté |
| ETW/WFP | Tests Windows intégrés et validation sur hôte | Non implémenté |
| Antivirus temps réel | Validation sur Windows physique | Non implémenté |
| IDS/IPS réseau réel | Captures et scénarios contrôlés | Non implémenté |
Une CI verte ne signifie pas que les fonctions non implémentées sont opérationnelles. Aucun résultat QEMU ne sera présenté comme preuve matérielle.
