# Fdrop

Transfert de fichiers chiffré de bout en bout via un relay TCP aveugle.

Trois composants Go (standard library) :

- **Sender** — lit le fichier et l'envoie.
- **Relay** — associe Sender et Receiver, relaie les octets chiffrés sans rien stocker.
- **Receiver** — écrit le fichier sur disque et vérifie son intégrité (SHA-256).

Le chiffrement repose sur TLS 1.3 (`crypto/tls`). Aucune base de données, aucun stockage
permanent sur le VPS.

## Démarrage

Projet en cours d'initialisation — le code arrive.

## Licence

À définir.
