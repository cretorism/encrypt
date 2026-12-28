# Artifact Specification

This directory holds versioned binary container and manifest specifications for Encrypt Platform `.secure` packages.

- **`v1/spec.md`** — Binary layout (64-byte header, RFC 8785 JCS manifest, Ed25519 signature, 4 MiB chunked AES-256-GCM payload, X25519-HKDF-SHA256-AES-256-GCM envelope).
- **`v1/manifest.schema.json`** — JSON Schema Draft 2020-12 validator for the embedded manifest.

Any breaking format change must introduce a new `v2/` directory without altering `v1/`.
