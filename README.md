# ADM Security

Plateforme de sécurité endpoint et réseau, avec priorité à la défense, à l'auditabilité et aux tests autorisés.

## Fonctionnalités présentes dans cette branche

- Empreinte SHA-256 de fichiers.
- Analyse fichier en lecture seule avec base de signatures de démonstration.
- Analyse récursive de répertoires, bornée à 10 000 fichiers, 1 Gio cumulés et 64 Mio par fichier; les liens symboliques ne sont pas suivis.
- IDS sur événements JSON importés : balayage de ports, échecs d'authentification et indicateurs DNS de test.
- Moteur de politique IPS abstrait, audit par défaut.
- Planificateur de remédiation avec seuil de confiance, protection des chemins système et approbation explicite.
- Journal d'audit JSONL.
- Inventaire TCP borné pour une IP explicitement autorisée, sans payload ni exploitation.

## Limites importantes

Le moteur de signatures intégré ne contient qu'un marqueur EICAR de test inoffensif. Il ne s'agit pas d'une base antivirus commerciale ou communautaire. Le scanner ne fournit aucune protection temps réel.

L'IDS ne capture pas le réseau et ne lit pas encore ETW. Le moteur IPS n'appelle pas WFP et ne bloque aucun paquet. Le planificateur de remédiation ne supprime ni ne met en quarantaine réellement les fichiers. Aucun pilote noyau ou service Windows de protection n'est livré.

Aucune fonctionnalité DDoS offensive n'est prévue. Les futurs contrôles DDoS seront strictement défensifs.

## Validation

Les tests GitHub Actions valident uniquement le code exécuté dans le runner. Ils ne prouvent pas le fonctionnement sur un poste Windows physique. QEMU != validation matérielle.

## Compilation

Prérequis : Rust stable.

```powershell
cargo fmt --all
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --workspace
```

Voir [docs/USAGE.md](docs/USAGE.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/VALIDATION.md](docs/VALIDATION.md) et [SECURITY.md](SECURITY.md).
