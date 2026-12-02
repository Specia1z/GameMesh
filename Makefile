.PHONY: dev infra test build web

dev:
	go run ./cmd/lanmeshd

infra:
	docker compose up -d postgres redis

test:
	go test ./... -count=1

build:
	go build ./cmd/lanmeshd

web:
	cd web && npm run dev
