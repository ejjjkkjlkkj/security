# Utilisation de la fondation

Compiler :
```powershell
cargo build --release
```

Calculer l'empreinte d'un fichier :
```powershell
cargo run -- hash .\fichier.bin
```

Scanner un fichier en lecture seule :
```powershell
cargo run -- scan .\fichier.bin
```

Le scanner embarque uniquement un marqueur de test antivirus inoffensif. Code retour : 0 sans correspondance, 10 si marqueur trouvé, 2 en cas d'erreur.

Analyser des événements réseau exportés :
```powershell
cargo run -- ids .\examples\network-events.json
```

L'entrée IDS est un tableau JSON de NetworkEvent. Exemple fourni dans `examples/network-events.json`. Le moteur corrèle uniquement les événements donnés; aucun paquet n'est capturé, aucune adresse n'est bloquée.

## Exemple d'intégration
Les modules Rust peuvent être appelés depuis un futur service Windows. Le service devra valider la source des événements, leur horodatage, leur intégrité et leur provenance avant toute décision d'enforcement.

Inventaire TCP borné d'un hôte explicitement autorisé :
```powershell
cargo run -- probe 127.0.0.1 22,80,443 --authorize 127.0.0.1
```

L'adresse passée à `--authorize` doit correspondre exactement à la cible. Le moteur refuse toute cible hors allowlist, limite la requête à 32 ports TCP, effectue des connexions séquentielles avec délai court et n'envoie aucun payload applicatif. N'utiliser que sur une machine administrée ou avec autorisation explicite.
