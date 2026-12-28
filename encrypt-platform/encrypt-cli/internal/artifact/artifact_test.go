package artifact

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"encrypt-platform/encrypt-cli/internal/crypto"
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
