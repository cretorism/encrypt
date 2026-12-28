package identity

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"encrypt-platform/client-runtime/internal/crypto"
	"encrypt-platform/client-runtime/internal/spec"
)

type Identity struct {
	AuthPriv   ed25519.PrivateKey
	AuthPubB64 string
	SealPriv   *ecdh.PrivateKey
	SealPubB64 string
}

func (id *Identity) Zero() {
	if id.AuthPriv != nil {
		crypto.Zero(id.AuthPriv)
	}
}

func (id *Identity) Fingerprint() string {
	sum := sha256.Sum256([]byte(id.AuthPubB64 + "|" + id.SealPubB64))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (id *Identity) SignChallenge(challengeID, nonceB64, releaseID, projectID string) string {
	msg := spec.ChallengeSignDomain + challengeID + "\x00" + nonceB64 + "\x00" + releaseID + "\x00" + projectID
	sig := ed25519.Sign(id.AuthPriv, []byte(msg))
	return base64.StdEncoding.EncodeToString(sig)
}

// HeartbeatCanonicalPayload matches RuntimeLicensingController::heartbeat byte-for-byte.
type HeartbeatCanonicalPayload struct {
	ChallengeID    string `json:"challenge_id"`
	ErrorCode      string `json:"error_code"`
	InstallationID string `json:"installation_id"`
	ListenAddr     string `json:"listen_addr"`
	NonceB64       string `json:"nonce_b64"`
	ProjectID      string `json:"project_id"`
	ReleaseID      string `json:"release_id"`
	State          string `json:"state"`
	UptimeSeconds  int64  `json:"uptime_seconds"`
}

func (id *Identity) SignHeartbeat(payload HeartbeatCanonicalPayload) (string, error) {
	jcs, err := crypto.CanonicalJSON(payload)
	if err != nil {
		return "", err
	}
	return crypto.SignCanonicalJSON(spec.HeartbeatSignDomain, jcs, id.AuthPriv), nil
}

func Ensure(dir string) (*Identity, bool, error) {
	authPrivPath := filepath.Join(dir, "auth_ed25519.key")
	authPubPath := filepath.Join(dir, "auth_ed25519.pub")
	sealPrivPath := filepath.Join(dir, "seal_x25519.key")
	sealPubPath := filepath.Join(dir, "seal_x25519.pub")

	if _, err := os.Stat(authPrivPath); err == nil {
		id, err := Load(dir)
		return id, false, err
	}

	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, false, err
	}

	authPub, authPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, false, err
	}
	sealPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		crypto.Zero(authPriv)
		return nil, false, err
	}

	authPubB64 := base64.StdEncoding.EncodeToString(authPub)
	sealPubB64 := base64.StdEncoding.EncodeToString(sealPriv.PublicKey().Bytes())

	if err := os.WriteFile(authPrivPath, []byte(base64.StdEncoding.EncodeToString(authPriv)+"\n"), 0400); err != nil {
		crypto.Zero(authPriv)
		return nil, false, err
	}
	if err := os.WriteFile(authPubPath, []byte(authPubB64+"\n"), 0644); err != nil {
		crypto.Zero(authPriv)
		return nil, false, err
	}
	if err := os.WriteFile(sealPrivPath, []byte(base64.StdEncoding.EncodeToString(sealPriv.Bytes())+"\n"), 0400); err != nil {
		crypto.Zero(authPriv)
		return nil, false, err
	}
	if err := os.WriteFile(sealPubPath, []byte(sealPubB64+"\n"), 0644); err != nil {
		crypto.Zero(authPriv)
		return nil, false, err
	}

	return &Identity{
		AuthPriv:   authPriv,
		AuthPubB64: authPubB64,
		SealPriv:   sealPriv,
		SealPubB64: sealPubB64,
	}, true, nil
}

func Load(dir string) (*Identity, error) {
	authRaw, err := os.ReadFile(filepath.Join(dir, "auth_ed25519.key"))
	if err != nil {
		return nil, err
	}
	authBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(authRaw)))
	if err != nil || len(authBytes) != ed25519.PrivateKeySize {
		return nil, errors.New("corrupt installation auth_ed25519.key")
	}
	authPriv := ed25519.PrivateKey(authBytes)
	authPub := authPriv.Public().(ed25519.PublicKey)

	sealRaw, err := os.ReadFile(filepath.Join(dir, "seal_x25519.key"))
	if err != nil {
		crypto.Zero(authPriv)
		return nil, err
	}
	sealBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sealRaw)))
	if err != nil || len(sealBytes) != 32 {
		crypto.Zero(authPriv)
		return nil, errors.New("corrupt installation seal_x25519.key")
	}
	sealPriv, err := ecdh.X25519().NewPrivateKey(sealBytes)
	crypto.Zero(sealBytes)
	if err != nil {
		crypto.Zero(authPriv)
		return nil, fmt.Errorf("invalid installation seal_x25519.key: %w", err)
	}

	return &Identity{
		AuthPriv:   authPriv,
		AuthPubB64: base64.StdEncoding.EncodeToString(authPub),
		SealPriv:   sealPriv,
		SealPubB64: base64.StdEncoding.EncodeToString(sealPriv.PublicKey().Bytes()),
	}, nil
}
