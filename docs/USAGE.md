# Utilisation

## Compilation

```powershell
cargo build --release
```

## Base de données SQLite

La base persistante est initialisée automatiquement à la première commande `scan` ou `scan-dir`.

```powershell
adm-security db status
adm-security db integrity
```

Windows : `%LOCALAPPDATA%\ADM Security\data\security.db`. La variable `ADM_SECURITY_DB` permet de choisir un autre chemin.

## Empreinte SHA-256

```powershell
cargo run -- hash .\fichier.bin
```

## Analyse d'un fichier

```powershell
cargo run -- scan .\fichier.bin
```

Le résultat est enregistré dans SQLite avant le retour de la commande.

## Analyse récursive d'un répertoire

```powershell
cargo run -- scan-dir C:\Users\Public\Downloads
```

Le scan est en lecture seule. Il ne suit pas les liens symboliques, ignore les fichiers non réguliers et applique les limites suivantes : 10 000 fichiers, 1 Gio cumulé, 64 Mio par fichier. Les exécutions et détections sont enregistrées dans SQLite.

Codes retour : 0 sans correspondance, 10 si une signature est trouvée, 2 en cas d'erreur, 3 si l'intégrité de la base échoue. La base embarquée ne contient qu'un marqueur de test inoffensif; un résultat NO_MATCH ne signifie pas que le fichier est sain.

## Analyse IDS d'événements importés

```powershell
cargo run -- ids .\examples\network-events.json
```

Le moteur traite un tableau JSON de NetworkEvent fourni par l'opérateur. Il ne capture aucun paquet, ne lit pas ETW et ne bloque aucune adresse.

## Inventaire TCP autorisé

```powershell
cargo run -- probe 127.0.0.1 22,80,443 --authorize 127.0.0.1
```

L'adresse autorisée doit correspondre exactement à la cible. Maximum 32 ports TCP, connexions séquentielles, délai court, aucun payload applicatif.

## Ce que ces commandes ne font pas

Pas de protection temps réel, pas de capture réseau, pas de blocage WFP, pas de suppression/quarantaine réelle, pas d'exploitation, pas de DDoS.
