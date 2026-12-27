# Base de données locale ADM Security

## Implémentation

ADM Security utilise SQLite via `rusqlite` avec la bibliothèque SQLite compilée statiquement (`bundled`). La base est persistante, versionnée par `PRAGMA user_version`, créée automatiquement au premier lancement et protégée contre l'ouverture par une version de schéma plus récente.

Sous Windows, le chemin par défaut est :
`%LOCALAPPDATA%\ADM Security\data\security.db`

Sous Linux/macOS, le chemin par défaut est `$XDG_DATA_HOME/ADM Security/data/security.db`, ou `~/.local/share/ADM Security/data/security.db`.

La variable `ADM_SECURITY_DB` permet de définir un chemin explicite. Le dossier parent est créé automatiquement.

## Schéma version 1

- `scan_runs` : horodatage UTC, type, cible, compteurs, erreurs et limites.
- `scan_files` : chemin, SHA-256, verdict et identifiants de signatures, liés à une exécution.
- `audit_events` : table réservée aux événements d'audit structurés des prochaines intégrations.

Index sur SHA-256 et verdict. Clés étrangères activées. Transactions atomiques pour l'enregistrement d'une exécution. Mode WAL, synchronisation FULL et délai d'attente de verrou de cinq secondes.

## Commandes

```powershell
adm-security db status
adm-security db integrity
adm-security scan .\fichier.exe
adm-security scan-dir C:\Users\Public\Downloads
```

Les résultats de scan sont enregistrés automatiquement. Le JSON de sortie indique l'identifiant de l'exécution et confirme la persistance. Le code retour 10 en cas de détection est conservé.

## Limites de sécurité

La base locale n'est pas chiffrée. Les permissions du dossier utilisateur protègent son accès selon les ACL du système. La base n'est pas encore un service central multi-utilisateur ni une base de réputation cloud. La table `audit_events` n'est pas encore alimentée par tous les modules. Les signatures embarquées restent des marqueurs de test : SQLite ne transforme pas le moteur actuel en antivirus de production.
