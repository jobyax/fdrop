# Fdrop

Fdrop vise un transfert de fichiers chiffré de bout en bout via un relay TCP aveugle.

Trois composants Go prévus (standard library) :

- **Sender** — lit le fichier et l'envoie (à venir).
- **Relay** — associe Sender et Receiver, relaie les octets sans rien stocker (implémenté).
- **Receiver** — écrit le fichier sur disque et vérifie son intégrité (à venir).

Le chiffrement reposera sur TLS 1.3 (`crypto/tls`). Aucune base de données, aucun stockage
permanent sur le VPS.

## État

Seul le Relay TCP est implémenté et testé. Sender, Receiver et TLS 1.3 arrivent dans les
prochaines fonctionnalités.

## Démarrage

Prérequis — Go 1.27 ou plus récent.

```sh
go run ./cmd/fdrop relay -addr :7000
```

Le relay affiche son adresse d'écoute puis attend les connexions.

Options — `-max-conns` (256 par défaut), `-session-ttl` (2 min par défaut).

## Licence

À définir.
