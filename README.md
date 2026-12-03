# Fdrop

Fdrop vise un transfert de fichiers chiffré de bout en bout via un relay TCP aveugle.

Trois composants Go prévus (standard library) :

- **Sender** — se connecte au relay et attend un Receiver (connexion seulement).
- **Relay** — associe Sender et Receiver, relaie les octets sans rien stocker (implémenté).
- **Receiver** — se connecte au relay et attend le Sender (connexion seulement).

Le chiffrement reposera sur TLS 1.3 (`crypto/tls`). Aucune base de données, aucun stockage
permanent sur le VPS.

## État

Le Relay TCP et les commandes de connexion `send` et `receive` sont implémentés et testés.
Le code de partage est encore fourni à la main. Le transfert de fichier et TLS 1.3 arrivent
dans les prochaines fonctionnalités.

## Démarrage

Prérequis — Go 1.27 ou plus récent.

Lancer le relay.

```sh
go run ./cmd/fdrop relay -addr :7000
```

Dans deux autres terminaux, lancer l'envoi puis la réception avec le même code.

```sh
go run ./cmd/fdrop send -code ABC123
go run ./cmd/fdrop receive -code ABC123
```

Les deux commandes s'appairent via le relay mais ne transfèrent pas encore de fichier.

Options du relay — `-max-conns` (256 par défaut), `-session-ttl` (10 min par défaut).
Options des clients — `-relay` (127.0.0.1:7000 par défaut), `-code` (obligatoire).

## Licence

À définir.
