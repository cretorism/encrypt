package artifact

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"encrypt-platform/encrypt-cli/internal/crypto"
	"encrypt-platform/encrypt-cli/internal/spec"
)

func TestBuildVerifyAndTamperRejection(t *testing.T) {
	appDir := t.TempDir()
	for _, rel := range []string{"artisan", "public/index.php", "bootstrap/app.php"} {
		full := filepath.Join(appDir, rel)
		_ = os.MkdirAll(filepath.Dir(full), 0755)
		_ = os.WriteFile(full, []byte("<?php echo 'ok';"), 0644)
	}
	_ = os.WriteFile(filepath.Join(appDir, "composer.json"), []byte(`{"require":{"php":"^8.3","laravel/framework":"^11.0"}}`), 0644)
	_ = os.WriteFile(filepath.Join(appDir, ".env"), []byte("APP_KEY=secret"), 0600)

	privB64, pubB64, err := crypto.GenerateEd25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	privRaw, _ := base64.StdEncoding.DecodeString(privB64)

	serverKEK, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kekPubB64 := base64.StdEncoding.EncodeToString(serverKEK.PublicKey().Bytes())
	outPath := filepath.Join(t.TempDir(), "app.secure")

	res, err := Build(BuildOptions{
		AppDir:         appDir,
		OutputPath:     outPath,
		ProjectID:      "11111111-1111-4111-8111-111111111111",
		ProjectSlug:    "test-app",
		ReleaseVersion: "1.0.0",
		SequenceNumber: 1,
		ServerKEKID:    "kek-test",
		ServerKEKPub:   kekPubB64,
		SigningKeyID:   "dev-test",
		SigningPrivKey: privRaw,
		BuilderVersion: "0.1.0-test",
	})
	if err != nil {
		t.Fatal(err)
	}

	verified, err := ReadAndVerify(res.OutputPath, pubB64)
	if err != nil {
		t.Fatalf("expected valid artifact: %v", err)
	}
	if verified.Manifest.ReleaseVersion != "1.0.0" {
		t.Fatalf("unexpected version: %s", verified.Manifest.ReleaseVersion)
	}

	// Flip last byte of ciphertext and confirm tamper rejection.
	raw, _ := os.ReadFile(outPath)
	raw[len(raw)-1] ^= 0xff
	tamperedPath := filepath.Join(t.TempDir(), "tampered.secure")
	_ = os.WriteFile(tamperedPath, raw, 0644)
	if _, err := ReadAndVerify(tamperedPath, pubB64); err == nil {
		t.Fatal("expected tampered artifact to be rejected")
	}
}

func TestAllowSecretsRecordedInManifestMetadata(t *testing.T) {
	normal := buildManifestMetadata("0.1.0", false)
	if _, exists := normal["allow_secrets"]; exists {
		t.Fatal("expected allow_secrets to be omitted when false")
	}
	bypassed := buildManifestMetadata("0.1.0", true)
	if val, ok := bypassed["allow_secrets"].(bool); !ok || !val {
		t.Fatal("expected allow_secrets=true when secret checks bypassed")
	}
	warnings, ok := bypassed["security_warnings"].([]string)
	if !ok || len(warnings) == 0 {
		t.Fatal("expected security_warnings to be populated when allow_secrets=true")
	}
}

func TestValidateManifestEnvelopeRejectsUnsupportedVersionAndAppType(t *testing.T) {
	base := func() *spec.Manifest {
		return &spec.Manifest{
			SpecVersion: spec.ManifestSpecVersion,
			App:         spec.AppSpec{Type: "laravel"},
			Encryption:  spec.EncryptionSpec{TotalChunks: 3},
		}
	}

	if err := validateManifestEnvelope(base(), 3); err != nil {
		t.Fatalf("expected valid manifest envelope to pass: %v", err)
	}

	badVersion := base()
	badVersion.SpecVersion = "2.0"
	if err := validateManifestEnvelope(badVersion, 3); err == nil {
		t.Fatal("expected unsupported spec_version to fail")
	}

	badAppType := base()
	badAppType.App.Type = "nodejs"
	if err := validateManifestEnvelope(badAppType, 3); err == nil {
		t.Fatal("expected unsupported app.type to fail")
	}

	badChunks := base()
	if err := validateManifestEnvelope(badChunks, 4); err == nil {
		t.Fatal("expected mismatched header total_chunks to fail")
	}
}

func TestReadAndVerifyRejectsUnsupportedVersionAndAppType(t *testing.T) {
	appDir := t.TempDir()
	for _, rel := range []string{"artisan", "public/index.php", "bootstrap/app.php"} {
		full := filepath.Join(appDir, rel)
		_ = os.MkdirAll(filepath.Dir(full), 0755)
		_ = os.WriteFile(full, []byte("<?php echo 'ok';"), 0644)
	}
	_ = os.WriteFile(filepath.Join(appDir, "composer.json"), []byte(`{"require":{"php":"^8.3","laravel/framework":"^11.0"}}`), 0644)

	privB64, pubB64, err := crypto.GenerateEd25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	privRaw, _ := base64.StdEncoding.DecodeString(privB64)
	serverKEK, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kekPubB64 := base64.StdEncoding.EncodeToString(serverKEK.PublicKey().Bytes())

	baseOut := filepath.Join(t.TempDir(), "base.secure")
	res, err := Build(BuildOptions{
		AppDir:         appDir,
		OutputPath:     baseOut,
		ProjectID:      "11111111-1111-4111-8111-111111111111",
		ProjectSlug:    "test-app",
		ReleaseVersion: "1.0.0",
		SequenceNumber: 1,
		ServerKEKID:    "kek-test",
		ServerKEKPub:   kekPubB64,
		SigningKeyID:   "dev-test",
		SigningPrivKey: privRaw,
		BuilderVersion: "0.1.0-test",
	})
	if err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(baseOut)
	if err != nil {
		t.Fatal(err)
	}
	var hdrBuf [spec.FixedHeaderSize]byte
	copy(hdrBuf[:], raw[:spec.FixedHeaderSize])
	hdr, err := DecodeHeader(hdrBuf)
	if err != nil {
		t.Fatal(err)
	}
	payload := raw[hdr.PayloadOffset:]

	writeSignedVariant := func(name string, mutate func(m *spec.Manifest)) string {
		m := res.Manifest
		mutate(&m)
		jcs, err := crypto.CanonicalJSON(m)
		if err != nil {
			t.Fatal(err)
		}
		sig := crypto.SignCanonicalJSON(spec.ManifestSignDomain, jcs, privRaw)
		outHdr := EncodeHeader(Header{
			SpecVersion:   spec.BinarySpecVersion,
			Flags:         0,
			ManifestLen:   uint32(len(jcs)),
			SigLen:        uint32(len(sig)),
			PayloadOffset: uint64(spec.FixedHeaderSize) + uint64(len(jcs)) + uint64(len(sig)),
			PayloadLen:    uint64(len(payload)),
			TotalChunks:   hdr.TotalChunks,
		})
		path := filepath.Join(t.TempDir(), name+".secure")
		var buf []byte
		buf = append(buf, outHdr[:]...)
		buf = append(buf, jcs...)
		buf = append(buf, sig...)
		buf = append(buf, payload...)
		if err := os.WriteFile(path, buf, 0644); err != nil {
			t.Fatal(err)
		}
		return path
	}

	badVersionPath := writeSignedVariant("bad-version", func(m *spec.Manifest) {
		m.SpecVersion = "2.0"
	})
	if _, err := ReadAndVerify(badVersionPath, pubB64); err == nil {
		t.Fatal("expected ReadAndVerify to reject unsupported spec_version")
	}

	badAppTypePath := writeSignedVariant("bad-apptype", func(m *spec.Manifest) {
		m.App.Type = "nodejs"
	})
	if _, err := ReadAndVerify(badAppTypePath, pubB64); err == nil {
		t.Fatal("expected ReadAndVerify to reject unsupported app.type")
	}
}
