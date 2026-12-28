# Client Runtime (`encrypt_platform`)

**Status:** Stage 5 Implemented — pure Go 1.22 standard library (zero external dependencies)

## Build & Test (Ubuntu)

```bash
cd client-runtime
go test -race ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/encrypt_platform ./cmd/encrypt_platform
sudo install -m 0755 bin/encrypt_platform /usr/local/bin/encrypt_platform
```

## Client VPS Deployment (Ubuntu, 6 GB RAM, 3 TB disk)

Existing client Docker installations and services remain untouched. The runtime uses an isolated Docker socket (`/run/encrypt-platform/docker.sock`) and binds exclusively to `127.0.0.1:18080`.

```bash
# 1. Pre-flight checks, isolated dirs & device Ed25519/X25519 keypair
sudo encrypt_platform install --server https://license.example.com

# 2. Fetch & pin Control Plane signed trust bundle
sudo encrypt_platform trust

# 3. Activate VPS with your issued license key (prompted securely if --license omitted)
sudo encrypt_platform activate my_laravel_full_app_folder.secure

# 4. Verify, decrypt to bounded RAM tmpfs, launch isolated container on 127.0.0.1:18080
sudo encrypt_platform open my_laravel_full_app_folder.secure

# 5. Check status / renew / stop (wipes RAM tmpfs, preserves /var/lib/encrypt-platform/data/)
sudo encrypt_platform status --slug <project_slug>
sudo encrypt_platform stop --slug <project_slug>
```
