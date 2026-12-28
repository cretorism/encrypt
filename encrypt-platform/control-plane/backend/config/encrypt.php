<?php

return [
    // Key custody files MUST reside outside web root with 0400 permissions.
    'server_kek_id' => env('ENCRYPT_SERVER_KEK_ID', ''),
    'server_kek_private_key_path' => env('ENCRYPT_SERVER_KEK_PRIVATE_KEY_PATH', '/etc/encrypt-control-plane/keys/server_kek_x25519.key'),

    'licensing_key_id' => env('ENCRYPT_LICENSING_KEY_ID', ''),
    'licensing_private_key_path' => env('ENCRYPT_LICENSING_PRIVATE_KEY_PATH', '/etc/encrypt-control-plane/keys/licensing_ed25519.key'),

    // Licensing defaults (Stage 1 frozen constants).
    'default_lease_ttl_seconds' => (int) env('ENCRYPT_DEFAULT_LEASE_TTL_SECONDS', 1209600), // 14 days
    'default_grace_period_seconds' => (int) env('ENCRYPT_DEFAULT_GRACE_PERIOD_SECONDS', 86400), // 24 hours
    'challenge_ttl_seconds' => (int) env('ENCRYPT_CHALLENGE_TTL_SECONDS', 120),
    'renew_threshold_ratio' => 0.5,

    // Cryptographic domain separators (MUST match Go CLI & Runtime).
    'domains' => [
        'manifest' => "ENCRYPT-PLATFORM-MANIFEST-V1\x00",
        'lease' => "ENCRYPT-PLATFORM-LEASE-V1\x00",
        'trust' => "ENCRYPT-PLATFORM-TRUST-V1\x00",
        'challenge' => "ENCRYPT-PLATFORM-CHALLENGE-V1\x00",
        'heartbeat' => "ENCRYPT-PLATFORM-HEARTBEAT-V1\x00",
        'hkdf_info' => 'ENCRYPT-PLATFORM-ENVELOPE-V1',
        'envelope_scheme' => 'X25519-HKDF-SHA256-AES-256-GCM',
    ],

    // Maximum JSON payload accepted on runtime licensing routes (bytes).
    'runtime_max_payload_bytes' => 65536,
];
