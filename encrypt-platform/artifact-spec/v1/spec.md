# Encrypt Platform `.secure` Artifact Specification — v1

**Spec Version:** `1` (`artifact_spec_version = "1.0"`)  
**Extension:** `.secure`  
**Status:** Stage 1 — Frozen Draft for Stage 4 (CLI) & Stage 5 (Runtime)

---

## 1. Binary Container Layout

A `.secure` file is a self-contained, streamable binary container composed of four contiguous sections:

```text
+-------------------------------------------------------------------+
| 1. Fixed Header (64 bytes, network byte order / big-endian)       |
+-------------------------------------------------------------------+
| 2. Manifest JSON (manifest_len bytes, RFC 8785 JCS UTF-8)         |
+-------------------------------------------------------------------+
| 3. Ed25519 Signature (sig_len bytes, MUST be 64 bytes for v1)     |
+-------------------------------------------------------------------+
| 4. Encrypted Payload (payload_len bytes, chunked AES-256-GCM)     |
+-------------------------------------------------------------------+
```

### 1.1 Fixed 64-Byte Header

| Offset | Size | Type | Field | Description |
| --- | --- | --- | --- | --- |
| `0` | 8 | ASCII bytes | `magic` | Exact bytes: `45 4E 43 50 4B 47 01 00` (`"ENCPKG\x01\x00"`) |
| `8` | 4 | `uint32` BE | `spec_version` | MUST be `1` |
| `12` | 4 | `uint32` BE | `flags` | Bitmask reserved (`0x00000000` in v1) |
| `16` | 4 | `uint32` BE | `manifest_len` | Byte length of RFC 8785 canonical manifest (`1..1048576`) |
| `20` | 4 | `uint32` BE | `sig_len` | Byte length of manifest signature (`64` for Ed25519) |
| `24` | 8 | `uint64` BE | `payload_offset` | Exact byte offset where section 4 starts (`64 + manifest_len + sig_len`) |
| `32` | 8 | `uint64` BE | `payload_len` | Total byte length of section 4 (all ciphertext + GCM tags) |
| `40` | 8 | `uint64` BE | `total_chunks` | Number of encrypted chunks (`>= 1`) |
| `48` | 16 | bytes | `reserved` | MUST be all zero bytes (`0x00`) |

Validation rules:
- Readers MUST reject files with wrong `magic`, unsupported `spec_version`, non-zero unknown `flags`, `manifest_len > 1 MiB`, `sig_len != 64`, mismatched `payload_offset`, or file size `!= payload_offset + payload_len`.

---

## 2. Manifest Document (Section 2)

- Schema: `artifact-spec/v1/manifest.schema.json`.
- Canonicalization: **RFC 8785 JSON Canonicalization Scheme (JCS)**, UTF-8 without BOM, no trailing newline.
- The exact raw bytes stored in Section 2 are the bytes passed to `Ed25519.Verify`.

Required top-level fields:
- `spec_version` (`"1.0"`)
- `release_id` (UUID v4 string, globally unique per build)
- `project_id` (UUID v4 string)
- `project_slug` (`^[a-z0-9][a-z0-9-]{1,62}$`)
- `release_version` (SemVer string, e.g., `"1.4.2"`)
- `sequence_number` (monotonic positive integer per project, used for downgrade protection)
- `created_at` (RFC 3339 UTC timestamp, e.g., `"2026-12-28T12:00:00Z"`)
- `app` (type `"laravel"`, runtime versions, entrypoint, healthcheck path, tmpfs size hint, persistent paths)
- `payload` (compression `"zstd"` or `"gzip"`, archive format `"tar"`, plaintext size, plaintext SHA-256, file count)
- `encryption` (`algorithm: "AES-256-GCM"`, `chunk_size_bytes`, `total_chunks`, `nonce_prefix_b64` (8 bytes), `aad_version: 1`)
- `envelope` (`server_kek_id`, `scheme: "X25519-HKDF-SHA256-AES-256-GCM"`, `ephemeral_pubkey_b64`, `wrapped_dek_b64`, optional `recovery` envelope)
- `signing` (`algorithm: "Ed25519"`, `signing_key_id`)
- `metadata` (optional non-sensitive build info: `builder_version`, `target_arch`, `notes`)

**Important:** The manifest MUST NOT contain plaintext DEKs, private keys, client license keys, `.env` secrets, or credentials.

---

## 3. Signature (Section 3)

- Algorithm: `Ed25519` (RFC 8032).
- Signed message: domain separation prefix concatenated with SHA-256 of canonical manifest bytes:
  ```text
  signed_bytes = "ENCRYPT-PLATFORM-MANIFEST-V1\x00" || SHA-256(manifest_jcs_bytes)
  ```
- Domain separation prevents cross-protocol signature reuse (e.g., mistaking a lease signature for a manifest signature).
- Verification checks `signing.signing_key_id` against the Control Plane trust bundle (`trust.json`) and rejects unknown or revoked keys.

---

## 4. Payload Encryption (Section 4)

### 4.1 Inner Archive Format
- Archive format: POSIX `ustar`/`pax` tar compressed with `zstd` (default, level 3) or `gzip` (fallback).
- Deterministic build order: entries sorted lexicographically by normalized POSIX path, normalized `mtime` optional, numeric UID/GID `0`.
- Path safety: readers MUST reject absolute paths, `..` traversal components, symlinks escaping the app root, and device nodes during extraction.

### 4.2 Chunk Format
The compressed archive stream is split into `N = total_chunks` chunks of size `chunk_size_bytes` (default `4,194,304` = 4 MiB; final chunk may be shorter, `1..chunk_size_bytes`).

Each chunk `i` (`0 <= i < N`) is stored sequentially as:
```text
[4 bytes: plaintext_len (uint32 BE)] || [plaintext_len bytes: ciphertext] || [16 bytes: GCM tag]
```
Total bytes of chunk `i` on disk = `4 + plaintext_len + 16`.

### 4.3 Nonce Derivation (12 bytes)
```text
nonce[0..7]  = base64_decode(manifest.encryption.nonce_prefix_b64)  // 8 random bytes per release
nonce[8..11] = uint32_big_endian(chunk_index)                       // 0, 1, 2, ...
```
Maximum chunks per release: `2^32 - 1` (~16 PiB at 4 MiB chunks). Nonces never repeat because every release generates a fresh random `DEK` and fresh random `nonce_prefix`.

### 4.4 Additional Authenticated Data (AAD)
For `aad_version = 1` (exactly **37 bytes**):
```text
aad[0..7]   = "ENCPKG\x01\x00"               // 8 bytes header magic
aad[8..11]  = uint32_be(1)                    // 4 bytes spec_version
aad[12..27] = uuid_bytes(release_id)          // 16 bytes raw UUID
aad[28..31] = uint32_be(chunk_index)          // 4 bytes chunk index
aad[32..35] = uint32_be(total_chunks)         // 4 bytes total chunks
aad[36]     = is_final (0x01 if i == N-1 else 0x00) // 1 byte finality flag
```
Binding both `total_chunks` and `is_final` prevents chunk reordering, silent truncation, and trailing chunk injection.

After decrypting all chunks, the runtime MUST verify the compressed archive stream's `SHA-256` equals `manifest.payload.archive_sha256_hex` before extraction.

---

## 5. Envelope Encryption (DEK Wrapping)

Both directions (CLI → Control Plane and Control Plane → Client Runtime) use the same sealed-box scheme: **`X25519-HKDF-SHA256-AES-256-GCM`**.

### 5.1 Seal(recipient_pub, plaintext_dek, info_aad)
1. Generate ephemeral X25519 keypair `(eph_priv, eph_pub)`.
2. Compute `shared_secret = X25519(eph_priv, recipient_pub)` (reject all-zero shared secret).
3. Derive 32-byte wrapping key `kek_sym = HKDF-SHA256(ikm=shared_secret, salt=eph_pub || recipient_pub, info="ENCRYPT-PLATFORM-ENVELOPE-V1")`.
4. Generate 12-byte random `wrap_nonce`.
5. `wrapped_ciphertext_and_tag = AES-256-GCM-Seal(kek_sym, wrap_nonce, plaintext_dek, info_aad)`.
6. Output `wrapped_dek_b64 = base64(wrap_nonce || wrapped_ciphertext_and_tag)` and `ephemeral_pubkey_b64 = base64(eph_pub)`.
7. Zero `eph_priv`, `shared_secret`, and `kek_sym`.

### 5.2 Envelope `info_aad` Context
- **Release envelope (CLI → Server):**
  ```text
  "RELEASE-DEK-V1|" + project_id + "|" + release_id + "|" + server_kek_id
  ```
- **Lease envelope (Server → Client Installation):**
  ```text
  "LEASE-DEK-V1|" + lease_id + "|" + release_id + "|" + installation_id + "|" + expires_at
  ```

This guarantees an envelope created for one release, lease, or installation can never be transplanted to another.

---

## 6. Verification Sequence (Client Runtime)

Before mounting or starting any container, `encrypt_platform open <file.secure>` MUST execute in order:

1. Read & validate 64-byte header and file length bounds.
2. Read `manifest_jcs_bytes` and validate against JSON schema rules.
3. Read `sig_bytes` and verify Ed25519 signature against pinned/fetched `signing_key_id`.
4. Verify `manifest.app.type == "laravel"` and required runtime image compatibility.
5. Perform challenge-response authentication with Licensing Server using `release_id`, `project_id`, and `sequence_number`.
6. Receive & verify Ed25519-signed lease document (`ENCRYPT-PLATFORM-LEASE-V1\x00 || SHA-256(lease_jcs)`).
7. Unwrap `DEK` in memory using Installation X25519 private key and lease `info_aad`.
8. Verify RAM-backed `tmpfs` mount has sufficient space (`archive_size * 1.25` safety factor, capped by configured `max_tmpfs_mb`).
9. Stream-decrypt chunks, verify every GCM tag, verify archive SHA-256, extract safely into `tmpfs`, and immediately zero `DEK` in memory.
10. Mount extracted app **read-only** into isolated container, mount persistent data **read-write**, bind **strictly** to `127.0.0.1:18080`.
