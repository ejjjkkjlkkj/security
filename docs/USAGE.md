# Utilisation

## Compilation

```powershell
cargo build --release
```

## Empreinte SHA-256

```powershell
cargo run -- hash .\fichier.bin
```

## Analyse d'un fichier

```powershell
cargo run -- scan .\fichier.bin
```

## Analyse récursive d'un répertoire

```powershell
cargo run -- scan-dir C:\\Users\\Public\\Downloads
```

Le scan est en lecture seule. Il ne suit pas les liens symboliques, ignore les fichiers non réguliers et applique les limites suivantes : 10 000 fichiers, 1 Gio cumulé, 64 Mio par fichier. Le rapport JSON contient le nombre de fichiers analysés, le volume, les fichiers ignorés, les erreurs, les correspondances et l'indicateur de limite atteinte.

Codes retour : 0 sans correspondance, 10 si une signature est trouvée, 2 en cas d'erreur. La base embarquée ne contient qu'un marqueur de test inoffensif; un résultat NO_MATCH ne signifie pas que le fichier est sain.

## Analyse IDS d'événements importés

```powershell
cargo run -- ids .\examples\network-events.json
```

Le moteur traite un tableau JSON de NetworkEvent fourni par l'opérateur. Il ne capture aucun paquet, ne lit pas ETW et ne bloque aucune adresse.

## Inventaire TCP autorisé

```powershell
cargo run -- probe 127.0.0.1 22,80,443 --authorize 127.0.0.1
```

L'adresse autorisée doit correspondre exactement à la cible. Maximum 32 ports TCP, connexions séquentielles, délai court, aucun payload applicatif. Utiliser uniquement sur un système administré ou avec autorisation explicite.

## Ce que ces commandes ne font pas

Pas de protection temps réel, pas de capture réseau, pas de blocage WFP, pas de suppression/quarantaine réelle, pas d'exploitation, pas de DDoS.
