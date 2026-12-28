package spec

// Shared v1 contract definitions mirrored from encrypt-cli/internal/spec/types.go,
// plus signed Lease and TrustBundle structs specific to client-runtime.

const (
	MagicHeader          = "ENCPKG\x01\x00"
	BinarySpecVersion    = uint32(1)
	ManifestSpecVersion  = "1.0"
	FixedHeaderSize      = 64
	Ed25519SignatureSize = 64
	MaxManifestSize      = 1024 * 1024 // 1 MiB
	DefaultChunkSize     = 4 * 1024 * 1024
	DefaultListenPort    = 18080
	DefaultListenAddr    = "127.0.0.1:18080"
	DefaultLeaseTTLSec   = 1209600 // 14 days
	DefaultGraceSec      = 86400   // 24 hours

	ManifestSignDomain  = "ENCRYPT-PLATFORM-MANIFEST-V1\x00"
	LeaseSignDomain     = "ENCRYPT-PLATFORM-LEASE-V1\x00"
	TrustSignDomain     = "ENCRYPT-PLATFORM-TRUST-V1\x00"
	ChallengeSignDomain = "ENCRYPT-PLATFORM-CHALLENGE-V1\x00"
	HeartbeatSignDomain = "ENCRYPT-PLATFORM-HEARTBEAT-V1\x00"
	EnvelopeHKDFInfo    = "ENCRYPT-PLATFORM-ENVELOPE-V1"
	EnvelopeScheme      = "X25519-HKDF-SHA256-AES-256-GCM"
)

const (
	ExitOK               = 0
	ExitGeneral          = 1
	ExitUsage            = 2
	ExitArtifactInvalid  = 10
	ExitSignatureInvalid = 11
	ExitLicenseDenied    = 12
	ExitNetwork          = 13
	ExitPortConflict     = 14
	ExitRuntimeMissing   = 15
	ExitSecretDetected   = 16
)

type Manifest struct {
	SpecVersion    string         `json:"spec_version"`
	ReleaseID      string         `json:"release_id"`
	ProjectID      string         `json:"project_id"`
	ProjectSlug    string         `json:"project_slug"`
	ReleaseVersion string         `json:"release_version"`
	SequenceNumber int64          `json:"sequence_number"`
	CreatedAt      string         `json:"created_at"`
	App            AppSpec        `json:"app"`
	Payload        PayloadSpec    `json:"payload"`
	Encryption     EncryptionSpec `json:"encryption"`
	Envelope       EnvelopeSpec   `json:"envelope"`
	Signing        SigningSpec    `json:"signing"`
	Metadata       map[string]any `json:"metadata,omitempty"`
}

type AppSpec struct {
	Type                string   `json:"type"`
	FrameworkVersion    string   `json:"framework_version,omitempty"`
	PHPVersion          string   `json:"php_version"`
	DocumentRoot        string   `json:"document_root"`
	HealthcheckPath     string   `json:"healthcheck_path"`
	RecommendedTmpfsMB  int      `json:"recommended_tmpfs_mb"`
	PersistentPaths     []string `json:"persistent_paths"`
	RequiresQueueWorker bool     `json:"requires_queue_worker,omitempty"`
	RequiresScheduler   bool     `json:"requires_scheduler,omitempty"`
	ListenPort          int      `json:"listen_port,omitempty"`
}

type PayloadSpec struct {
	ArchiveFormat         string `json:"archive_format"`
	Compression           string `json:"compression"`
	ArchiveSizeBytes      int64  `json:"archive_size_bytes"`
	ArchiveSHA256Hex      string `json:"archive_sha256_hex"`
	CiphertextSHA256Hex   string `json:"ciphertext_sha256_hex,omitempty"`
	FileCount             int64  `json:"file_count"`
	UncompressedSizeBytes int64  `json:"uncompressed_size_bytes"`
}

type EncryptionSpec struct {
	Algorithm      string `json:"algorithm"`
	ChunkSizeBytes int    `json:"chunk_size_bytes"`
	TotalChunks    uint64 `json:"total_chunks"`
	NoncePrefixB64 string `json:"nonce_prefix_b64"`
	AADVersion     int    `json:"aad_version"`
}

type EnvelopeSpec struct {
	Scheme             string `json:"scheme"`
	ServerKEKID        string `json:"server_kek_id,omitempty"`
	EphemeralPubKeyB64 string `json:"ephemeral_pubkey_b64"`
	WrappedDEKB64      string `json:"wrapped_dek_b64"`
}

type SigningSpec struct {
	Algorithm    string `json:"algorithm"`
	SigningKeyID string `json:"signing_key_id"`
}

// SignedLeaseResponse matches POST /api/v1/runtime/activate and /leases/renew.
type SignedLeaseResponse struct {
	InstallationID string `json:"installation_id"`
	Lease          Lease  `json:"lease"`
	SignatureB64   string `json:"signature_b64"`
	ServerTime     string `json:"server_time"`
}

type Lease struct {
	LeaseID            string       `json:"lease_id"`
	LicenseID          string       `json:"license_id"`
	ProjectID          string       `json:"project_id"`
	ReleaseID          string       `json:"release_id"`
	InstallationID     string       `json:"installation_id"`
	IssuedAt           string       `json:"issued_at"`
	RenewAfter         string       `json:"renew_after"`
	ExpiresAt          string       `json:"expires_at"`
	GracePeriodSeconds int          `json:"grace_period_seconds"`
	MaxInstances       int          `json:"max_instances"`
	Features           []string     `json:"features"`
	Envelope           EnvelopeSpec `json:"envelope"`
	SigningKeyID       string       `json:"signing_key_id"`
}

type TrustKey struct {
	KeyID        string `json:"key_id"`
	Algorithm    string `json:"algorithm"`
	PublicKeyB64 string `json:"public_key_b64"`
	Status       string `json:"status"` // active | deprecated | revoked
}

type TrustBundle struct {
	GeneratedAt          string     `json:"generated_at"`
	LicensingSigningKeys []TrustKey `json:"licensing_signing_keys"`
	ReleaseSigningKeys   []TrustKey `json:"release_signing_keys"`
	ServerKEKs           []TrustKey `json:"server_keks"`
}
