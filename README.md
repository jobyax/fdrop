# Fdrop

Transfert de fichiers chiffré de bout en bout (TLS 1.3) via un relay TCP aveugle.

## Composants

- **Sender** — se connecte au relay, attend un Receiver, envoie le fichier avec `-file`.
- **Relay** — appairne Sender et Receiver, retransmet les octets sans rien stocker.
- **Receiver** — se connecte au relay avec un code, écrit le fichier reçu.

## État actuel

- Relais TCP et commandes `send`/`receive` implantés et testés.
- Le Sender annonce le nom et la taille du fichier, puis le streame avec `-file`.
- Le Receiver valide les métadonnées, affiche le nom et l'extension, écrit dans `<out>.part`, renomme en `<out>` après vérification.
- Le Sender envoie aussi l'empreinte SHA-256 du fichier. Le Receiver recalcule pendant l'écriture, compare, et supprime le fichier en cas d'écart.
- Le lien entre clients est chiffré en TLS 1.3 ; le relay ne voit que du chiffré.
- Le code de partage n'est jamais envoyé au relay, lequel ne reçoit qu'un identifiant dérivé.
- Après le handshake TLS, chaque client prouve à l'autre qu'il connaît le code (preuve liée à la session TLS), et le Sender n'envoie le fichier qu'après validation.
- Chaque client présente un certificat éphémère et valide celui du pair. Le Sender affiche l'empreinte de son certificat, le Receiver peut la vérifier avec `-fingerprint`.

## Démarrage rapide

**Go 1.27+ requis.**

### Démarrer le relais

```sh
go run ./cmd/fdrop relay -addr :7000
```

### Envoyer un fichier

```sh
go run ./cmd/fdrop send -file ./mon-fichier.zip
```

Le code de partage et l'empreinte du certificat s'affichent. Attendez le Receiver.

### Recevoir le fichier

Dans un autre terminal :

```sh
go run ./cmd/fdrop receive -code ABCD2345 -out ./recu.zip -fingerprint A1B2C3D4...
```

- Nom et taille validés avant écriture.
- Dépassement de 4 Go refusé des deux côtés.
- Receiver écrit dans `<out>.part`, puis renomme en `<out>` après contrôle d'intégrité.
- Sans `-fingerprint`, l'empreinte reçue s'affiche comme "non vérifiée". Avec elle, un mismatch arrête le transfert avant toute écriture.
- Les deux côtés affichent enfin la même empreinte SHA-256 du fichier, comparable à `sha256sum`. Receiver termine par "Intégrité vérifiée", sinon il supprime `.part` et échoue.

## Options du relais

- `-max-conns` (256 par défaut) : connexions simultanées maximales.
- `-session-ttl` (10 min par défaut) : temps maximal d'attente d'un pair.
- 10 tentatives par minute par adresse IP (protection anti-brute-force).
- Les tunnels inactifs (aucun octet) fermés après 5 minutes.
- Les tunnels lents (débit moyen < 1 Kio/s) fermés après 5 minutes.

## Options des clients

- `-relay` (127.0.0.1:7000 par défaut) : adresse du relais.
- `-code` (généré pour `send`, requis pour `receive`) : code de partage.
- `-file` (requis pour `send`) : fichier à envoyer.
- `-out` (uniquement `receive`) : fichier de destination.
- `-fingerprint` (uniquement `receive`) : empreinte attendue du Sender.
- `-join-timeout` (15 min par défaut) : temps d'attente du pair, doit dépasser le `-session-ttl` du relais.

Les messages d'erreur indiquent l'étape concernée : ouverture, copie, empreinte ou renommage, ou signalent une destination existante.

## Contribuer

Les instructions de compilation, de test et les conventions de code sont dans [CONTRIBUTING.md](CONTRIBUTING.md). Pour signaler une vulnérabilité, n'ouvrez pas d'issue publique et référez-vous au fichier [SECURITY.md](SECURITY.md).

## Licence

Distribué sous [Licence MIT](LICENSE).
