# Integration & Security Test Plan (Stage 6)

1. **Header & Schema Validation** — Reject truncated header, wrong magic, unknown version, oversized manifest, bad signature length.
2. **Ed25519 Signature Verification** — Reject flipped byte in manifest, wrong `signing_key_id`, revoked key.
3. **Chunked AES-256-GCM Integrity** — Reject flipped ciphertext byte, swapped chunks, truncated final chunk, wrong DEK.
4. **Envelope Encryption Round-Trip** — CLI seals DEK with Server X25519 KEK → Laravel unwraps & re-seals to Client X25519 key → Client unwraps matching DEK; wrong lease/installation AAD fails.
5. **Secret Exclusion Gate** — `encrypt` aborts with exit code `16` if `.env` or `*.pem` is forced into package scope.
6. **14-Day Lease Lifecycle** — Activate → issue 14-day lease → renew after threshold → block replay of old nonce → enforce `max_installations`.
7. **Revocation & Expiry** — Admin revokes license → heartbeat/renew returns `403 LICENSE_REVOKED` → runtime stops container and wipes tmpfs while keeping persistent data intact.
8. **Downgrade Protection** — Older `sequence_number` rejected when `license.min_sequence_number` is higher.
9. **Host Safety (Ubuntu VPS)** — Verify pre-existing Docker containers, networks, and ports are unchanged after `install`, `open`, `stop`.
10. **Localhost Binding** — Confirm app responds on `http://127.0.0.1:18080` and is NOT listening on `0.0.0.0:18080`.
