package crypto

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"testing"

	"encrypt-platform/encrypt-cli/internal/spec"
)

func TestCanonicalJSONDeterministic(t *testing.T) {
	a, err := CanonicalJSON(map[string]any{"z": 1, "a": map[string]any{"d": 2, "b": "x/y"}})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":{"b":"x/y","d":2},"z":1}`
	if string(a) != want {
		t.Fatalf("got %s want %s", string(a), want)
	}
}

func TestEd25519DomainSeparation(t *testing.T) {
	privB64, pubB64, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	privRaw, _ := base64.StdEncoding.DecodeString(privB64)
	jcs := []byte(`{"release_id":"11111111-1111-4111-8111-111111111111"}`)
	sig := SignCanonicalJSON(spec.ManifestSignDomain, jcs, privRaw)

	if !VerifyCanonicalJSON(spec.ManifestSignDomain, jcs, sig, pubB64) {
		t.Fatal("expected valid manifest signature")
	}
	if VerifyCanonicalJSON(spec.LeaseSignDomain, jcs, sig, pubB64) {
		t.Fatal("wrong domain separator must fail verification")
	}
}

func TestEnvelopeSealAndOpenAADBinding(t *testing.T) {
	serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverPubB64 := base64.StdEncoding.EncodeToString(serverPriv.PublicKey().Bytes())
	dek := make([]byte, 32)
	_, _ = rand.Read(dek)

	aad := ReleaseEnvelopeAAD("proj-1", "rel-1", "kek-1")
	env, err := SealDEK(serverPubB64, dek, "kek-1", aad)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenDEK(serverPriv, env.EphemeralPubKeyB64, env.WrappedDEKB64, aad)
	if err != nil {
		t.Fatal(err)
	}
	if string(opened) != string(dek) {
		t.Fatal("unwrapped DEK mismatch")
	}
	if _, err := OpenDEK(serverPriv, env.EphemeralPubKeyB64, env.WrappedDEKB64, "WRONG-AAD"); err == nil {
		t.Fatal("expected error with wrong AAD")
	}
}

func TestChunkAADLengthAndFinalFlag(t *testing.T) {
	id, err := ParseUUIDBytes("550e8400-e29b-41d4-a716-446655440000")
	if err != nil {
		t.Fatal(err)
	}
	aadMid := BuildChunkAAD(id, 0, 2, false)
	aadEnd := BuildChunkAAD(id, 1, 2, true)
	if len(aadMid) != 37 || aadMid[36] != 0x00 || aadEnd[36] != 0x01 {
		t.Fatalf("unexpected AAD layout: mid=%x end=%x", aadMid[36], aadEnd[36])
	}
}
