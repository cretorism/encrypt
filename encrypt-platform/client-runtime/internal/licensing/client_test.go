package licensing

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"testing"
	"time"

	"encrypt-platform/client-runtime/internal/crypto"
	"encrypt-platform/client-runtime/internal/identity"
	"encrypt-platform/client-runtime/internal/spec"
)

func TestVerifySignedLeaseAndExpiry(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust := &spec.TrustBundle{
		LicensingSigningKeys: []spec.TrustKey{
			{
				KeyID:        "lic-01",
				Algorithm:    "Ed25519",
				PublicKeyB64: base64.StdEncoding.EncodeToString(pub),
				Status:       "active",
			},
		},
	}

	now := time.Now().UTC()
	lease := spec.Lease{
		LeaseID:            "11111111-1111-4111-8111-111111111111",
		LicenseID:          "22222222-2222-4222-8222-222222222222",
		ProjectID:          "33333333-3333-4333-8333-333333333333",
		ReleaseID:          "44444444-4444-4444-8444-444444444444",
		InstallationID:     "55555555-5555-4555-8555-555555555555",
		IssuedAt:           now.Format(time.RFC3339),
		RenewAfter:         now.Add(7 * 24 * time.Hour).Format(time.RFC3339),
		ExpiresAt:          now.Add(14 * 24 * time.Hour).Format(time.RFC3339),
		GracePeriodSeconds: 86400,
		MaxInstances:       1,
		Features:           []string{"standard"},
		SigningKeyID:       "lic-01",
	}

	jcs, err := crypto.CanonicalJSON(lease)
	if err != nil {
		t.Fatal(err)
	}
	msg := append([]byte(spec.LeaseSignDomain), sha256Sum(jcs)...)
	resp := &spec.SignedLeaseResponse{
		InstallationID: lease.InstallationID,
		Lease:          lease,
		SignatureB64:   base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg)),
	}

	if err := VerifySignedLease(resp, trust); err != nil {
		t.Fatalf("expected valid lease signature: %v", err)
	}
	if err := CheckLeaseValidity(&resp.Lease, now); err != nil {
		t.Fatalf("expected valid lease: %v", err)
	}
	if err := CheckLeaseValidity(&resp.Lease, now.Add(16*24*time.Hour)); err == nil {
		t.Fatal("expected expired lease past grace to fail")
	}
}

func TestTrustBundleRequiresPinningUnlessDevTOFU(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	fp, err := KeyFingerprint(pubB64)
	if err != nil {
		t.Fatal(err)
	}
	bundle := spec.TrustBundle{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		LicensingSigningKeys: []spec.TrustKey{
			{KeyID: "lic-01", Algorithm: "Ed25519", PublicKeyB64: pubB64, Status: "active"},
		},
	}
	jcs, err := crypto.CanonicalJSON(bundle)
	if err != nil {
		t.Fatal(err)
	}
	env := &SignedTrustEnvelope{
		Bundle:       bundle,
		SigningKeyID: "lic-01",
		SignatureB64: crypto.SignCanonicalJSON(spec.TrustSignDomain, jcs, priv),
	}

	if err := VerifyTrustBundleWithOptions(env, TrustPinOptions{}); err == nil {
		t.Fatal("expected unpinned trust bundle verification to fail by default")
	}
	if err := VerifyTrustBundle(env, ""); err == nil {
		t.Fatal("expected VerifyTrustBundle to refuse empty pinned key")
	}
	if err := VerifyTrustBundleWithOptions(env, TrustPinOptions{PinnedKeyB64: pubB64}); err != nil {
		t.Fatalf("expected pinned key verification to pass: %v", err)
	}
	if err := VerifyTrustBundleWithOptions(env, TrustPinOptions{PinnedFingerprint: fp}); err != nil {
		t.Fatalf("expected pinned fingerprint verification to pass: %v", err)
	}
	if err := VerifyTrustBundleWithOptions(env, TrustPinOptions{PinnedFingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000000"}); err == nil {
		t.Fatal("expected mismatched fingerprint to fail")
	}
	if err := VerifyTrustBundleWithOptions(env, TrustPinOptions{DevInsecureTOFU: true}); err != nil {
		t.Fatalf("expected explicit dev TOFU mode to pass: %v", err)
	}
}

func TestPinnedKeyRequiresExistingActiveBundleKey(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	otherPubB64 := base64.StdEncoding.EncodeToString(otherPub)

	makeEnv := func(keyID string, keys []spec.TrustKey) *SignedTrustEnvelope {
		bundle := spec.TrustBundle{
			GeneratedAt:          time.Now().UTC().Format(time.RFC3339),
			LicensingSigningKeys: keys,
		}
		jcs, err := crypto.CanonicalJSON(bundle)
		if err != nil {
			t.Fatal(err)
		}
		return &SignedTrustEnvelope{
			Bundle:       bundle,
			SigningKeyID: keyID,
			SignatureB64: crypto.SignCanonicalJSON(spec.TrustSignDomain, jcs, priv),
		}
	}

	cases := []struct {
		name      string
		env       *SignedTrustEnvelope
		pinnedKey string
		wantErr   bool
	}{
		{
			name:      "active matching key succeeds",
			env:       makeEnv("lic-01", []spec.TrustKey{{KeyID: "lic-01", Algorithm: "Ed25519", PublicKeyB64: pubB64, Status: "active"}}),
			pinnedKey: pubB64,
			wantErr:   false,
		},
		{
			name:      "missing signing key id fails",
			env:       makeEnv("lic-missing", []spec.TrustKey{{KeyID: "lic-01", Algorithm: "Ed25519", PublicKeyB64: pubB64, Status: "active"}}),
			pinnedKey: pubB64,
			wantErr:   true,
		},
		{
			name:      "revoked signing key fails",
			env:       makeEnv("lic-01", []spec.TrustKey{{KeyID: "lic-01", Algorithm: "Ed25519", PublicKeyB64: pubB64, Status: "revoked"}}),
			pinnedKey: pubB64,
			wantErr:   true,
		},
		{
			name:      "inactive deprecated signing key fails",
			env:       makeEnv("lic-01", []spec.TrustKey{{KeyID: "lic-01", Algorithm: "Ed25519", PublicKeyB64: pubB64, Status: "deprecated"}}),
			pinnedKey: pubB64,
			wantErr:   true,
		},
		{
			name:      "mismatched pinned key fails",
			env:       makeEnv("lic-01", []spec.TrustKey{{KeyID: "lic-01", Algorithm: "Ed25519", PublicKeyB64: otherPubB64, Status: "active"}}),
			pinnedKey: pubB64,
			wantErr:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := VerifyTrustBundleWithOptions(tc.env, TrustPinOptions{PinnedKeyB64: tc.pinnedKey})
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for case %q, got nil", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected success for case %q, got: %v", tc.name, err)
			}
		})
	}
}

func TestNewClientEnforcesHTTPSForNonLoopback(t *testing.T) {
	if _, err := NewClient("http://license.example.com", false); err == nil {
		t.Fatal("expected non-loopback http:// to be rejected without opt-in")
	}
	if _, err := NewClient("http://license.example.com", true); err != nil {
		t.Fatalf("expected explicit allowInsecureHTTP to succeed: %v", err)
	}
	if _, err := NewClient("http://127.0.0.1:8000", false); err != nil {
		t.Fatalf("expected loopback http:// to be allowed for local dev: %v", err)
	}
	if _, err := NewClient("https://license.example.com", false); err != nil {
		t.Fatalf("expected https:// to succeed: %v", err)
	}
}

func TestHeartbeatSignatureCoversAllFields(t *testing.T) {
	id, _, err := identity.Ensure(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer id.Zero()

	payload := identity.HeartbeatCanonicalPayload{
		ChallengeID:    "11111111-1111-4111-8111-111111111111",
		ErrorCode:      "",
		InstallationID: "22222222-2222-4222-8222-222222222222",
		ListenAddr:     "127.0.0.1:18080",
		NonceB64:       "AAAA",
		ProjectID:      "33333333-3333-4333-8333-333333333333",
		ReleaseID:      "44444444-4444-4444-8444-444444444444",
		State:          "running",
		UptimeSeconds:  120,
	}
	sig, err := id.SignHeartbeat(payload)
	if err != nil {
		t.Fatal(err)
	}
	jcs, _ := crypto.CanonicalJSON(payload)
	if !crypto.VerifyCanonicalJSON(spec.HeartbeatSignDomain, jcs, sig, id.AuthPubB64) {
		t.Fatal("expected valid canonical heartbeat signature")
	}

	tampered := payload
	tampered.State = "degraded"
	tamperedJCS, _ := crypto.CanonicalJSON(tampered)
	if crypto.VerifyCanonicalJSON(spec.HeartbeatSignDomain, tamperedJCS, sig, id.AuthPubB64) {
		t.Fatal("expected tampered heartbeat state to invalidate signature")
	}
}

func TestDetectClockRollback(t *testing.T) {
	now := time.Now().UTC()
	state := &StateFile{HighWaterUnix: now.Add(30 * time.Minute).Unix()}
	if err := DetectClockRollback(state, now); err == nil {
		t.Fatal("expected backward clock jump > 5m to be flagged")
	}
}

func sha256Sum(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}
