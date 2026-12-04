# Fdrop

Fdrop vise un transfert de fichiers chiffré de bout en bout via un relay TCP aveugle.

Trois composants Go prévus (standard library) :

- **Sender** — se connecte au relay, attend un Receiver puis envoie le fichier.
- **Relay** — associe Sender et Receiver, relaie les octets sans rien stocker (implémenté).
- **Receiver** — se connecte au relay avec le code puis écrit le fichier reçu.

Le chiffrement repose sur TLS 1.3 (`crypto/tls`) de bout en bout. Aucune base de données,
aucun stockage permanent sur le VPS.

## État

Le Relay TCP et les commandes `send` et `receive` sont implémentés et testés. Le Sender
annonce le nom et la taille du fichier, puis le streame avec `-file`. Le Receiver valide ces
métadonnées, affiche le nom et l'extension, et écrit dans le fichier indiqué par `-out`.
Le canal entre les deux clients est chiffré en TLS 1.3, le relay ne voit que du chiffré.
Chaque client présente un certificat éphémère et valide celui du pair, mais l'empreinte
n'est pas encore comparée.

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

Le nom et la taille annoncés sont validés avant l'écriture, puis le fichier est écrit dans le
chemin fourni. Les deux clients affichent `Canal chiffré — TLS 1.3` après l'appairage.
L'identité du Sender n'est pas encore vérifiée par empreinte, donc un relay malveillant
pourrait encore s'intercaler.

Options du relay — `-max-conns` (256 par défaut), `-session-ttl` (10 min par défaut).
Options des clients — `-relay` (127.0.0.1:7000 par défaut), `-code` (généré pour `send`,
obligatoire pour `receive`), `-file` (fichier à envoyer, `send` uniquement), `-out` (fichier
de destination, `receive` uniquement).

## Licence

À définir.
