# Encrypt Platform — Shared Cross-Component Interfaces (v1)

This document defines the frozen contracts shared by:
- `control-plane/backend` (Laravel)
- `control-plane/frontend` (React + TypeScript)
- `encrypt-cli` (Go binary: `encrypt`)
- `client-runtime` (Go binary: `encrypt_platform`)

---

## 1. Constants & Cryptographic Domain Separators

| Name | Value |
| --- | --- |
| Artifact Magic | `"ENCPKG\x01\x00"` (`8` bytes) |
| Artifact Spec Version | `1` (binary header) / `"1.0"` (manifest JSON) |
| Default Chunk Size | `4194304` bytes (`4 MiB`) |
| Payload Cipher | `AES-256-GCM` |
| Manifest Signature | `Ed25519` |
| Envelope Scheme | `X25519-HKDF-SHA256-AES-256-GCM` |
| Default Lease TTL | `1209600` seconds (`14 days`) |
| Default Grace Period | `86400` seconds (`24 hours`) |
| Default Runtime Bind | `127.0.0.1:18080` |
| Manifest Sign Domain | `"ENCRYPT-PLATFORM-MANIFEST-V1\x00"` + `SHA-256(jcs)` |
| Lease Sign Domain | `"ENCRYPT-PLATFORM-LEASE-V1\x00"` + `SHA-256(jcs)` |
| Trust Bundle Sign Domain | `"ENCRYPT-PLATFORM-TRUST-V1\x00"` + `SHA-256(jcs)` |
| Challenge Sign Domain | `"ENCRYPT-PLATFORM-CHALLENGE-V1\x00"` + `challenge_id + "\x00" + nonce_b64 + "\x00" + release_id + "\x00" + project_id` |
| Release Envelope AAD | `"RELEASE-DEK-V1\|" + project_id + "\|" + release_id + "\|" + server_kek_id` |
| Lease Envelope AAD | `"LEASE-DEK-V1\|" + lease_id + "\|" + release_id + "\|" + installation_id + "\|" + expires_at` |
| HKDF Info | `"ENCRYPT-PLATFORM-ENVELOPE-V1"` |

---

## 2. CLI Commands & Exit Codes

### Developer CLI: `encrypt`
```text
encrypt init                               # Initialize local project config & Ed25519 keypair
encrypt login --server <url>               # Store scoped developer API token securely
encrypt <app_folder>                       # Detect, package, encrypt, sign -> <app_folder>.secure
encrypt verify <artifact.secure>           # Offline header + manifest + Ed25519 signature check
encrypt publish <artifact.secure>          # Register manifest & sealed DEK with Control Plane
encrypt keygen --out <dir>                 # Generate Ed25519 release signing keypair
```

### Client Runtime: `encrypt_platform`
```text
encrypt_platform install                   # Pre-flight checks, dirs, identity keypair, isolated runtime
encrypt_platform trust --server <url>      # Fetch & pin Control Plane trust bundle
encrypt_platform activate --license <key>  # Enroll VPS with license key (or prompt securely)
encrypt_platform open <artifact.secure>    # Verify, lease, decrypt to tmpfs, launch at 127.0.0.1:18080
encrypt_platform status                    # Show active deployment, lease expiry, healthcheck status
encrypt_platform renew                     # Force immediate 14-day lease renewal
encrypt_platform stop                      # Graceful container stop + unmount & wipe tmpfs
encrypt_platform uninstall                 # Remove runtime binaries/units (prompts before data delete)
```

### Shared Process Exit Codes
| Code | Name | Meaning |
| --- | --- | --- |
| `0` | `OK` | Success |
| `1` | `ERR_GENERAL` | Unexpected operational failure |
| `2` | `ERR_USAGE` | Invalid command or flags |
| `10` | `ERR_ARTIFACT_INVALID` | Corrupted header, bad JSON, or tampered archive |
| `11` | `ERR_SIGNATURE_INVALID` | Unknown, revoked, or invalid Ed25519 signature |
| `12` | `ERR_LICENSE_DENIED` | Invalid, suspended, expired, or revoked license |
| `13` | `ERR_NETWORK` | Licensing server unreachable |
| `14` | `ERR_PORT_CONFLICT` | `127.0.0.1:18080` already in use |
| `15` | `ERR_RUNTIME_MISSING` | Isolated container runtime unavailable |
| `16` | `ERR_SECRET_DETECTED` | Forbidden file (`.env`, private key) detected in app folder |

---

## 3. Standard Client VPS Filesystem Layout

```text
/usr/local/bin/encrypt_platform                   # Static Go executable (0755)
/etc/encrypt-platform/
  ├── config.yaml                                 # Server URL, bind addr, tmpfs limit (0600)
  ├── trust.json                                  # Pinned Ed25519/X25519 trust bundle (0644)
  └── identity/
      ├── auth_ed25519.key                        # Private installation auth key (0400)
      ├── auth_ed25519.pub                        # Public installation auth key (0644)
      ├── seal_x25519.key                         # Private installation seal key (0400)
      └── seal_x25519.pub                         # Public installation seal key (0644)
/run/encrypt-platform/                            # Volatile RAM-backed tmpfs root (0700)
  ├── docker.sock                                 # Isolated container runtime socket
  ├── docker-exec/                                # Isolated container exec state
  └── apps/<project_slug>/app/                    # Decrypted Laravel code (mounted :ro)
/var/lib/encrypt-platform/
  ├── dockerd/                                    # Isolated container image & layer storage
  ├── leases/<project_slug>.lease.json            # Active signed 14-day lease (0600)
  ├── state/<project_slug>.state.json             # Monotonic clock high-water mark & metadata (0600)
  ├── artifacts/<project_slug>.secure             # Stored encrypted .secure artifact (0600)
  └── data/<project_slug>/                        # Persistent app data (3 TB disk)
      ├── .env                                    # Client-specific runtime environment (0600)
      ├── storage/app/                            # User uploads & generated files
      └── storage/logs/                           # Application logs
```

---

## 4. Go Shared Contract Files

Both Go modules mirror the exact v1 contract structs (to avoid cross-module import headaches when exported independently):
- `encrypt-cli/internal/spec/types.go`
- `client-runtime/internal/spec/types.go`

In Stage 6, automated contract tests validate round-trip serialization between CLI, Laravel Control Plane, and Client Runtime.
