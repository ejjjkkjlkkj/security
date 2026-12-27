# ADM Security

Plateforme de sécurité Windows native, orientée défense active et validation offensive autorisée.

## Périmètre

- Antivirus : inventaire, empreintes SHA-256, règles de détection explicites et analyse non destructive.
- EDR/HIDS : collecte d'événements et détection comportementale (intégrations Windows à implémenter et valider).
- NIDS/IDS : analyse de télémétrie réseau et alertes.
- IPS : politiques de blocage en mode audit par défaut, avec liste d'autorisation, expiration et journalisation.
- Pare-feu : intégration Windows Filtering Platform (WFP), uniquement après validation dédiée.
- Tests offensifs autorisés : vérifications de configuration, découverte de services sur cibles explicitement autorisées et scénarios locaux de simulation. Aucun exploit, déni de service, vol d'identifiants, persistance offensive ou ciblage tiers.
- Remédiation : neutralisation et suppression uniquement lorsque la détection est suffisamment fiable; quarantaine facultative; vérification post-action et journal d'audit.

## État honnête

Ce dépôt démarre comme une base d'ingénierie. Il ne constitue pas encore un antivirus opérationnel et ne protège pas encore une machine. Les pilotes, hooks noyau, flux ETW, intégration WFP, signatures, mises à jour sécurisées et validations sur matériel réel restent à développer.

Les résultats de CI prouvent uniquement les tests exécutés par GitHub Actions. QEMU ou une simulation ne constituent pas une preuve sur matériel physique.

## Sécurité par défaut

- Mode observation/audit; aucun blocage réseau automatique au premier démarrage.
- Aucun effacement de fichiers en cas de détection incertaine.
- Aucun scan hors des cibles explicitement autorisées.
- Actions privilégiées désactivées tant qu'elles ne sont pas explicitement activées.
- Toutes les décisions doivent être traçables.

## Développement

Prérequis : Rust stable.

```powershell
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Voir [SECURITY.md](SECURITY.md), [ARCHITECTURE.md](docs/ARCHITECTURE.md) et [VALIDATION.md](docs/VALIDATION.md).
