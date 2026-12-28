# Developer CLI (`encrypt`)

**Status:** Stage 4 Implemented — pure Go 1.22 standard library (zero external dependencies)

> Uses `gzip` archive compression (explicitly permitted by `artifact-spec/v1/manifest.schema.json`), `crypto/ecdh` (X25519), `crypto/ed25519`, `crypto/aes` + `crypto/cipher` (AES-256-GCM), and RFC 5869 HKDF-SHA256 from the Go standard library so builds work completely offline with zero supply-chain dependencies.

## Build & Test (Ubuntu)

```bash
cd encrypt-cli
go test -race ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/encrypt ./cmd/encrypt
```

## Workflow

```bash
# 1. Generate release signing keypair (register release_ed25519.pub in Control Plane UI)
./bin/encrypt keygen --out ~/.config/encrypt-platform/keys

# 2. Authenticate with scoped CLI token minted in Control Plane UI
./bin/encrypt login --server https://license.example.com \
  --signing-key-id dev-release-01 \
  --signing-key ~/.config/encrypt-platform/keys/release_ed25519.key

# 3. Initialize project config inside your Laravel folder
./bin/encrypt init /path/to/my_laravel_full_app_folder --project-id <PROJECT_UUID>

# 4. Package, encrypt, sign (and optionally --publish manifest + sealed DEK)
./bin/encrypt /path/to/my_laravel_full_app_folder --publish
# → produces /path/to/my_laravel_full_app_folder.secure

# 5. Offline integrity & Ed25519 signature check
./bin/encrypt verify /path/to/my_laravel_full_app_folder.secure \
  --pubkey-file ~/.config/encrypt-platform/keys/release_ed25519.pub
```
