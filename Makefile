SHELL := /bin/bash
GO ?= go

.PHONY: help dev-api dev-web test build up down logs demo clean

help:
	@echo "make dev-api   run the Go API on :8080 with an in-memory store"
	@echo "make dev-web   run the Vite dashboard on :5173"
	@echo "make test      run the Go test suite"
	@echo "make build     build the API binary and the dashboard bundle"
	@echo "make up        docker compose up with ClickHouse and NATS"
	@echo "make down      stop the docker compose stack"
	@echo "make demo      send one simulated database outage to a local API"

dev-api:
	cd backend && $(GO) run ./cmd/server

dev-web:
	cd web && npm run dev

test:
	cd backend && $(GO) test ./...

build:
	cd backend && $(GO) build -o bin/alertmind ./cmd/server
	cd web && npm ci && npm run build

up:
	docker compose up --build -d

down:
	docker compose down

logs:
	docker compose logs -f api

demo:
	curl -s -X POST http://127.0.0.1:8080/v1/demo/outage | head -40

clean:
	rm -rf backend/bin web/dist
