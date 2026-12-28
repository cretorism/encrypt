package licensing

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"testing"
	"time"

	"encrypt-platform/client-runtime/internal/crypto"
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
