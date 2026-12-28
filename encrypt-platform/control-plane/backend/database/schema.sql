-- Encrypt Platform — Portable SQL Reference Schema (v1)
-- Compatible with SQLite 3, MariaDB 10.11+ / MySQL 8.0+, and PostgreSQL 15+.
-- Stage 2 will implement this canonically via Laravel migrations.

CREATE TABLE users (
    id CHAR(36) PRIMARY KEY,
    name VARCHAR(120) NOT NULL,
    email VARCHAR(190) NOT NULL UNIQUE,
    password VARCHAR(255) NOT NULL,
    role VARCHAR(32) NOT NULL DEFAULT 'operator',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    last_login_at TIMESTAMP NULL,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP NOT NULL
);

CREATE TABLE projects (
    id CHAR(36) PRIMARY KEY,
    slug VARCHAR(64) NOT NULL UNIQUE,
    name VARCHAR(120) NOT NULL,
    framework VARCHAR(32) NOT NULL DEFAULT 'laravel',
    default_php_version VARCHAR(16) NOT NULL DEFAULT '8.3',
    default_tmpfs_mb INTEGER NOT NULL DEFAULT 512,
    description TEXT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'active',
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP NOT NULL
);

CREATE TABLE clients (
    id CHAR(36) PRIMARY KEY,
    name VARCHAR(150) NOT NULL,
    company VARCHAR(150) NULL,
    contact_email VARCHAR(190) NOT NULL,
    notes TEXT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'active',
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP NOT NULL
);

CREATE TABLE signing_keys (
    id CHAR(36) PRIMARY KEY,
    key_id VARCHAR(64) NOT NULL UNIQUE,
    purpose VARCHAR(32) NOT NULL, -- release_signing | licensing_signing | server_kek
    algorithm VARCHAR(16) NOT NULL, -- Ed25519 | X25519
    public_key_b64 VARCHAR(128) NOT NULL,
    label VARCHAR(120) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'active', -- active | deprecated | revoked
    created_at TIMESTAMP NOT NULL,
    revoked_at TIMESTAMP NULL
);

CREATE TABLE releases (
    id CHAR(36) PRIMARY KEY,
    project_id CHAR(36) NOT NULL,
    version VARCHAR(64) NOT NULL,
    sequence_number INTEGER NOT NULL,
    spec_version VARCHAR(16) NOT NULL DEFAULT '1.0',
    manifest_json TEXT NOT NULL,
    manifest_signature_b64 VARCHAR(128) NOT NULL,
    signing_key_id VARCHAR(64) NOT NULL,
    archive_sha256_hex CHAR(64) NOT NULL,
    archive_size_bytes BIGINT NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'active', -- active | deprecated | revoked
    created_by_user_id CHAR(36) NULL,
    created_at TIMESTAMP NOT NULL,
    revoked_at TIMESTAMP NULL,
    CONSTRAINT fk_releases_project FOREIGN KEY (project_id) REFERENCES projects(id),
    CONSTRAINT fk_releases_signing_key FOREIGN KEY (signing_key_id) REFERENCES signing_keys(key_id),
    CONSTRAINT uq_releases_project_seq UNIQUE (project_id, sequence_number),
    CONSTRAINT uq_releases_project_ver UNIQUE (project_id, version)
);

CREATE TABLE release_keys (
    release_id CHAR(36) PRIMARY KEY,
    server_kek_id VARCHAR(64) NOT NULL,
    scheme VARCHAR(64) NOT NULL DEFAULT 'X25519-HKDF-SHA256-AES-256-GCM',
    ephemeral_pubkey_b64 VARCHAR(64) NOT NULL,
    wrapped_dek_b64 VARCHAR(160) NOT NULL,
    created_at TIMESTAMP NOT NULL,
    CONSTRAINT fk_release_keys_release FOREIGN KEY (release_id) REFERENCES releases(id),
    CONSTRAINT fk_release_keys_kek FOREIGN KEY (server_kek_id) REFERENCES signing_keys(key_id)
);

CREATE TABLE licenses (
    id CHAR(36) PRIMARY KEY,
    project_id CHAR(36) NOT NULL,
    client_id CHAR(36) NOT NULL,
    label VARCHAR(120) NOT NULL,
    key_prefix VARCHAR(16) NOT NULL,
    key_hash_sha256 CHAR(64) NOT NULL UNIQUE,
    status VARCHAR(32) NOT NULL DEFAULT 'active', -- active | suspended | revoked | expired
    expires_at TIMESTAMP NULL,
    lease_ttl_seconds INTEGER NOT NULL DEFAULT 1209600, -- 14 days
    grace_period_seconds INTEGER NOT NULL DEFAULT 86400, -- 24 hours
    max_installations INTEGER NOT NULL DEFAULT 1,
    min_sequence_number INTEGER NOT NULL DEFAULT 1,
    features_json TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP NOT NULL,
    revoked_at TIMESTAMP NULL,
    CONSTRAINT fk_licenses_project FOREIGN KEY (project_id) REFERENCES projects(id),
    CONSTRAINT fk_licenses_client FOREIGN KEY (client_id) REFERENCES clients(id)
);

CREATE TABLE installations (
    id CHAR(36) PRIMARY KEY,
    license_id CHAR(36) NOT NULL,
    hostname VARCHAR(190) NOT NULL,
    os_info VARCHAR(120) NOT NULL,
    arch VARCHAR(32) NOT NULL,
    fingerprint_hash CHAR(64) NOT NULL,
    auth_pubkey_ed25519_b64 VARCHAR(64) NOT NULL,
    seal_pubkey_x25519_b64 VARCHAR(64) NOT NULL,
    runtime_version VARCHAR(32) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'active', -- active | revoked
    last_ip VARCHAR(64) NULL,
    last_seen_at TIMESTAMP NULL,
    created_at TIMESTAMP NOT NULL,
    revoked_at TIMESTAMP NULL,
    CONSTRAINT fk_installations_license FOREIGN KEY (license_id) REFERENCES licenses(id)
);

CREATE TABLE leases (
    id CHAR(36) PRIMARY KEY,
    license_id CHAR(36) NOT NULL,
    installation_id CHAR(36) NOT NULL,
    release_id CHAR(36) NOT NULL,
    issued_at TIMESTAMP NOT NULL,
    renew_after TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    grace_period_seconds INTEGER NOT NULL DEFAULT 86400,
    signing_key_id VARCHAR(64) NOT NULL,
    signature_b64 VARCHAR(128) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'active', -- active | superseded | revoked | expired
    created_at TIMESTAMP NOT NULL,
    CONSTRAINT fk_leases_license FOREIGN KEY (license_id) REFERENCES licenses(id),
    CONSTRAINT fk_leases_installation FOREIGN KEY (installation_id) REFERENCES installations(id),
    CONSTRAINT fk_leases_release FOREIGN KEY (release_id) REFERENCES releases(id),
    CONSTRAINT fk_leases_signing_key FOREIGN KEY (signing_key_id) REFERENCES signing_keys(key_id)
);

CREATE TABLE deployments (
    id CHAR(36) PRIMARY KEY,
    installation_id CHAR(36) NOT NULL,
    release_id CHAR(36) NOT NULL,
    state VARCHAR(32) NOT NULL DEFAULT 'starting', -- starting | running | degraded | stopping | stopped | revoked
    listen_addr VARCHAR(64) NOT NULL DEFAULT '127.0.0.1:18080',
    uptime_seconds BIGINT NOT NULL DEFAULT 0,
    last_heartbeat_at TIMESTAMP NULL,
    last_error_code VARCHAR(64) NULL,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP NOT NULL,
    CONSTRAINT fk_deployments_installation FOREIGN KEY (installation_id) REFERENCES installations(id),
    CONSTRAINT fk_deployments_release FOREIGN KEY (release_id) REFERENCES releases(id)
);

CREATE TABLE challenges (
    id CHAR(36) PRIMARY KEY,
    nonce_b64 VARCHAR(64) NOT NULL UNIQUE,
    installation_fingerprint VARCHAR(128) NOT NULL,
    purpose VARCHAR(32) NOT NULL, -- activate | renew | heartbeat
    expires_at TIMESTAMP NOT NULL,
    consumed_at TIMESTAMP NULL,
    created_at TIMESTAMP NOT NULL
);

CREATE TABLE audit_logs (
    id CHAR(36) PRIMARY KEY,
    actor_type VARCHAR(32) NOT NULL, -- user | cli | runtime | system
    actor_id CHAR(36) NULL,
    action VARCHAR(96) NOT NULL,
    resource_type VARCHAR(64) NOT NULL,
    resource_id CHAR(36) NULL,
    ip_address VARCHAR(64) NULL,
    metadata_json TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX idx_installations_license_status ON installations(license_id, status);
CREATE INDEX idx_leases_installation_status_exp ON leases(installation_id, status, expires_at);
CREATE INDEX idx_deployments_installation ON deployments(installation_id);
CREATE INDEX idx_challenges_expires_at ON challenges(expires_at);
CREATE INDEX idx_audit_logs_created_at ON audit_logs(created_at);
CREATE INDEX idx_audit_logs_resource ON audit_logs(resource_type, resource_id);
