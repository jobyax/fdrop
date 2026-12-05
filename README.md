# Fdrop

Fdrop vise un transfert de fichiers chiffré de bout en bout via un relay TCP aveugle.

Trois composants Go prévus (standard library) :

- **Sender** — se connecte au relay, attend un Receiver puis envoie le fichier.
- **Relay** — associe Sender et Receiver, relaie les octets sans rien stocker ni lire (implémenté).
- **Receiver** — se connecte au relay avec le code puis écrit le fichier reçu.

Le chiffrement repose sur TLS 1.3 (`crypto/tls`) de bout en bout. Aucune base de données,
aucun stockage permanent sur le VPS.

## État

Le Relay TCP et les commandes `send` et `receive` sont implémentés et testés. Le Sender
annonce le nom et la taille du fichier, puis le streame avec `-file`. Le Receiver valide ces
métadonnées, affiche le nom et l'extension, et écrit dans `<out>.part`, renommé en `<out>`
après vérification.
Le Sender envoie aussi l'empreinte SHA-256 du fichier. Le Receiver recalcule cette empreinte
pendant l'écriture, la compare, et supprime le fichier en cas d'écart.
Le canal entre les deux clients est chiffré en TLS 1.3, le relay ne voit que du chiffré.
Le code de partage n'est jamais envoyé au relay, qui ne reçoit qu'un identifiant dérivé.
Après le handshake TLS, chaque client prouve à l'autre qu'il connaît le code, preuve liée à
la session TLS, et le Sender n'envoie le fichier qu'après validation.
Chaque client présente un certificat éphémère et valide celui du pair. Le Sender affiche
l'empreinte de son certificat, le Receiver peut la vérifier avec `-fingerprint`.

## Démarrage

Prérequis — Go 1.27 ou plus récent.

Lancer le relay.

```sh
go run ./cmd/fdrop relay -addr :7000
```

Lancer l'envoi d'un fichier, le code de partage et l'empreinte du certificat s'affichent puis
attendent le Receiver.

```sh
go run ./cmd/fdrop send -file ./mon-fichier.zip
```

Dans un autre terminal, lancer la réception avec ce code et l'empreinte affichée.

```sh
go run ./cmd/fdrop receive -code ABCD2345 -out ./recu.zip -fingerprint A1B2C3D4...
```

Le nom et la taille annoncés sont validés avant l'écriture. Une taille au-delà de 4 Gio est
refusée, côté Sender comme côté Receiver. Le Receiver refuse un `<out>` déjà présent, écrit
dans `<out>.part` puis le renomme en `<out>` après vérification. Les deux clients affichent
`Canal chiffré — TLS 1.3` après l'appairage.
Sans `-fingerprint`, le Receiver affiche l'empreinte reçue comme non vérifiée. Avec l'option,
un écart d'empreinte interrompt le transfert avant toute écriture.
Le Sender et le Receiver affichent enfin la même empreinte `SHA-256` du fichier, comparable à
`sha256sum`. Le Receiver termine par `Intégrité vérifiée`, sinon il supprime le `.part` et
échoue.

Options du relay — `-max-conns` (256 par défaut), `-session-ttl` (10 min par défaut). Un Sender
qui se déconnecte pendant l'attente libère sa session immédiatement, un Receiver tardif reçoit
`aucune session pour ce code`. Un code ne sert qu'une fois, le relay refuse sa réutilisation
pendant `-session-ttl`. Le relay limite aussi les tentatives de connexion par adresse IP
(10 par minute) pour se protéger contre les essais répétés de codes. Un tunnel sans octets
échangés pendant 5 minutes est fermé des deux côtés, et un tunnel dont le débit moyen reste
sous 1 Kio/s sur cette même fenêtre est aussi fermé.
Options des clients — `-relay` (127.0.0.1:7000 par défaut), `-code` (généré pour `send`,
obligatoire pour `receive`), `-file` (fichier à envoyer, obligatoire pour `send`), `-out`
(fichier de destination, `receive` uniquement), `-fingerprint` (empreinte attendue du Sender,
`receive` uniquement), `-join-timeout` (attente du pair, 15 min par défaut, doit dépasser le
`-session-ttl` du relay). Une erreur indique l'étape concernée, ouverture, copie, empreinte ou
renommage, ou signale une destination existante.

## Licence

À définir.
