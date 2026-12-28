.PHONY: help build-cli build-runtime build-frontend test-go test-backend validate-spec export-zip

help:
	@echo "Encrypt Platform — Repository Makefile"
	@echo "  make validate-spec   Validate JSON Schema & OpenAPI syntax (requires python3)"
	@echo "  make build-cli       Build Go developer CLI: encrypt-cli/bin/encrypt"
	@echo "  make build-runtime   Build Go client runtime: client-runtime/bin/encrypt_platform"
	@echo "  make build-frontend  Build React control plane SPA (Stage 3)"
	@echo "  make test-go         Run Go unit tests with -race (Stages 4-5)"
	@echo "  make test-backend    Run Laravel PHPUnit tests (Stage 2)"
	@echo "  make export-zip      Export clean source ZIP for Ubuntu development"

validate-spec:
	python3 -m json.tool artifact-spec/v1/manifest.schema.json > /dev/null
	python3 -m json.tool packaging/laravel/detect-rules.json > /dev/null
	@echo "JSON specifications parsed successfully."

build-cli:
	cd encrypt-cli && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/encrypt ./cmd/encrypt

build-runtime:
	cd client-runtime && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/encrypt_platform ./cmd/encrypt_platform

build-frontend:
	cd control-plane/frontend && npm ci && npm run build

test-go:
	cd encrypt-cli && go test -race ./...
	cd client-runtime && go test -race ./...

test-backend:
	cd control-plane/backend && php artisan test

export-zip:
	bash scripts/export-zip.sh
