# Contribuer à Fdrop

Merci de votre intérêt pour Fdrop. Ce guide décrit comment compiler, tester et proposer des changements.

## Prérequis

- Go 1.27 ou plus récent (`go version`).
- `make` pour les raccourcis du `Makefile`.
- Linux ou macOS ; les tests ouvrent des ports sur `127.0.0.1` et écrivent dans des répertoires temporaires.

## Démarrer

```sh
git clone https://github.com/jobyax/fdrop.git
cd fdrop
make build
make test
```

Le binaire est produit dans `bin/fdrop`.

## Commandes utiles

| Commande | Effet |
| -------- | ----- |
| `make build` | compile `bin/fdrop` |
| `make test` | lance `go test ./... -count=1` |
| `make fmt` | applique `go fmt ./...` |
| `make vet` | lance `go vet ./...` |
| `go test -race ./...` | reproduit les tests de la CI |

## Conventions de code

- **Bibliothèque standard uniquement.** Aucune dépendance externe n'est ajoutée sans discussion préalable dans une issue.
- **Français** pour les commentaires, les messages d'erreur et la documentation ; les commentaires exportés commencent par le nom de l'identifiant.
- **Erreurs enveloppées** avec `fmt.Errorf("étape %w", err)` pour conserver la cause, et messages qui indiquent l'étape concernée (ouverture, copie, empreinte, renommage).
- **Tests à côté du code** dans `*_test.go`, nommés `TestXxx` ; `t.TempDir()` pour les fichiers temporaires, écoute sur `127.0.0.1:0` pour les tests réseau. Les nouveaux cas limites (métadonnées, intégrité, expiration, limites de débit) méritent un test.
- **Code formaté** avec `gofmt` ; la CI refuse tout fichier non formaté.
- **Limite assumée** documentée par un commentaire `shortcut: ...` avec la condition de mise à niveau.

## Branches et commits

- Partez de `main` et travaillez sur une branche courte : `feat/...`, `fix/...`, `docs/...`, `ci/...`.
- Messages de commit en anglais, avec un préfixe conventionnel : `feat:`, `fix:`, `docs:`, `ci:`, `test:`.
- Un commit cohérent par changement ; ne commitez ni `bin/`, ni fichiers `*.part`, ni secrets.

## Pull request

1. Décrivez le problème et la solution, et liez l'issue concernée.
2. Vérifiez localement `gofmt -l .`, `go vet ./...` et `go test -race ./...`.
3. Attendez une CI verte : formatage, vet, tests et compilation.
4. Restez sur un changement par PR pour faciliter la relecture.

## Signaler un problème de sécurité

N'ouvrez pas d'issue publique et référez-vous au fichier [SECURITY.md](SECURITY.md).

## Licence

Les contributions sont publiées sous [Licence MIT](LICENSE).
