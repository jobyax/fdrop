# Fdrop

Fdrop vise un transfert de fichiers chiffré de bout en bout via un relay TCP aveugle.

Trois composants Go prévus (standard library) :

- **Sender** — se connecte au relay et attend un Receiver (connexion seulement).
- **Relay** — associe Sender et Receiver, relaie les octets sans rien stocker (implémenté).
- **Receiver** — se connecte au relay et attend le Sender (connexion seulement).

Le chiffrement reposera sur TLS 1.3 (`crypto/tls`). Aucune base de données, aucun stockage
permanent sur le VPS.

## État

Le Relay TCP et les commandes `send` et `receive` sont implémentés et testés. `send`
génère le code de partage et streame un fichier avec `-file`. Le Receiver écrit le flux dans
le fichier indiqué par `-out`. Les métadonnées et TLS 1.3 arrivent ensuite.

## Démarrage

Prérequis — Go 1.27 ou plus récent.

Lancer le relay.

```sh
go run ./cmd/fdrop relay -addr :7000
```

Lancer l'envoi d'un fichier, le code de partage s'affiche puis attend le Receiver.

```sh
go run ./cmd/fdrop send -file ./mon-fichier.zip
```

Dans un autre terminal, lancer la réception avec ce code.

```sh
go run ./cmd/fdrop receive -code ABCD2345 -out ./recu.zip
```

Le fichier est écrit directement dans le chemin fourni, sans encore de nom automatique ni de
vérification d'intégrité.

Options du relay — `-max-conns` (256 par défaut), `-session-ttl` (10 min par défaut).
Options des clients — `-relay` (127.0.0.1:7000 par défaut), `-code` (généré pour `send`,
obligatoire pour `receive`), `-file` (fichier à envoyer, `send` uniquement), `-out` (fichier
de destination, `receive` uniquement).

## Licence

À définir.
