# ADM Security

Plateforme de sécurité endpoint et réseau, orientée défense, auditabilité et exploitation locale.

## Persistance et base de données

ADM Security embarque SQLite (rusqlite + SQLite bundled). La base est créée automatiquement, versionnée et conserve les exécutions d'analyse ainsi que les détections, empreintes SHA-256 et identifiants de signatures. Les écritures sont transactionnelles; WAL, clés étrangères et synchronisation FULL sont activés.

- Windows : `%LOCALAPPDATA%\ADM Security\data\security.db`
- Linux/macOS : `$XDG_DATA_HOME/ADM Security/data/security.db` ou `~/.local/share/ADM Security/data/security.db`
- Chemin personnalisé : variable d'environnement `ADM_SECURITY_DB`

Commandes : `adm-security db status`, `adm-security db integrity`. Chaque commande `scan` et `scan-dir` persiste ses résultats avant de retourner.

## Fonctions actuellement livrées

- SHA-256.
- Analyse fichier et répertoire en lecture seule.
- Persistance SQLite des exécutions et détections.
- IDS sur événements JSON importés.
- Moteur de politique IPS abstrait (aucun filtrage réseau natif).
- Planificateur de remédiation avec garde-fous (aucune suppression/quarantaine réelle).
- Journal d'audit JSONL.
- Inventaire TCP limité à une IP explicitement autorisée.

## État produit : PARTIAL — pas encore un antivirus/EDR complet

La base de signatures intégrée contient uniquement un marqueur de test inoffensif. Aucun moteur multi-format, aucune base de signatures de production, aucune protection temps réel, aucune collecte ETW, aucune intégration Windows Defender, aucun blocage WFP, aucun service Windows et aucune remédiation effective ne sont encore livrés.

Le stockage SQLite est opérationnel au niveau du code et doit être confirmé par la CI Windows. Il ne faut pas interpréter un scan sans correspondance comme une preuve d'innocuité.

Aucune fonctionnalité DDoS offensive. Les fonctions de détection et d'atténuation prévues sont strictement défensives.

## Validation

Les tests du runner GitHub Actions valident le code sur le runner Windows. Ils ne prouvent pas le fonctionnement sur le poste physique. QEMU != validation matérielle.

```powershell
cargo fmt --all
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --workspace
```

Voir `docs/DATABASE.md`, `docs/USAGE.md`, `docs/ARCHITECTURE.md`, `docs/VALIDATION.md` et `SECURITY.md`.
