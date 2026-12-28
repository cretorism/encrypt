# Encrypt Platform

Standalone Licensing & Application Protection System for PHP/Laravel applications.

**Current Stage:** Stage 1 — Architecture & Repository Foundation (awaiting approval for Stage 2)

## Repository Layout

```text
encrypt-platform/
├── control-plane/
│   ├── backend/          # Laravel 11+ API, licensing, envelope custody, audit logs (Stage 2)
│   └── frontend/         # React 19 + TypeScript dashboard using real API (Stage 3)
├── encrypt-cli/          # Go executable: encrypt (Stage 4)
├── client-runtime/       # Go executable: encrypt_platform (Stage 5)
├── artifact-spec/        # Versioned .secure binary & manifest specification (v1)
├── packaging/
│   ├── laravel/          # Project detection & exclusion rules
│   └── docker/           # Isolated container templates (127.0.0.1:18080)
├── deployment/
│   ├── dietpi/           # Celeron 4 GB licensing server templates + Cloudflare Tunnel
│   ├── ubuntu/           # Client VPS (6 GB RAM / 3 TB) isolated install config
│   └── systemd/          # Service unit templates
├── tests/                # Integration & security test plans (Stage 6)
├── scripts/              # Build & ZIP export scripts
└── docs/                 # Architecture, threat model, API, DB schema, shared interfaces
```

## Key Documents (Stage 1)

- [Architecture](docs/architecture.md)
- [Threat Model](docs/threat-model.md)
- [Artifact Specification v1](artifact-spec/v1/spec.md)
- [Manifest JSON Schema v1](artifact-spec/v1/manifest.schema.json)
- [Licensing API Specification](docs/licensing-api-spec.md) & [OpenAPI 3.1](docs/openapi.yaml)
- [Database Schema](docs/database-schema.md) & [SQL Reference](control-plane/backend/database/schema.sql)
- [Shared Cross-Component Interfaces](docs/shared-interfaces.md)
- [Local Development Plan & Environment Report](docs/local-development-plan.md)

## Quick Build Targets (available once Stages 2–5 land)

```bash
make help
```
