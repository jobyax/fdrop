# Compilation et tests pour le projet fdrop

.PHONY: all build run test clean bin

all: build ## compile binaires

build: ## compile vers bin/fdrop
	go build -o bin/fdrop ./cmd/fdrop/...

run: ## demarrer le relay
	@go run ./cmd/fdrop relay -addr :7000

test: ## lancer les tests
	go test ./... -count=1

fmt: ## formater le code
	go fmt ./...

vet: ## verifier le code
	go vet ./...

clean: ## supprimer bin/
	rm -rf bin/

bin: ## dossier bin
	@mkdir -p bin
