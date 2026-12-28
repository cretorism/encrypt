package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"encrypt-platform/encrypt-cli/internal/spec"
)

// Zero overwrites sensitive key material in memory.
func Zero(b []byte) {
	clear(b)
}

// NewUUIDv4 generates a random RFC 4122 UUID v4 string without external deps.
func NewUUIDv4() (string, error) {
	var u [16]byte
	if _, err := io.ReadFull(rand.Reader, u[:]); err != nil {
		return "", err
	}
	u[6] = (u[6] & 0x0f) | 0x40
	u[8] = (u[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		u[0:4], u[4:6], u[6:8], u[8:10], u[10:16]), nil
}

// ParseUUIDBytes converts a canonical hyphenated UUID string into 16 raw bytes.
func ParseUUIDBytes(id string) ([16]byte, error) {
	var out [16]byte
	clean := strings.ReplaceAll(strings.TrimSpace(id), "-", "")
	if len(clean) != 32 {
		return out, fmt.Errorf("invalid UUID string length: %q", id)
	}
	raw, err := hex.DecodeString(clean)
	if err != nil || len(raw) != 16 {
		return out, fmt.Errorf("invalid UUID hex: %q", id)
	}
	copy(out[:], raw)
	return out, nil
}

// CanonicalJSON produces deterministic UTF-8 JSON with recursively sorted
// object keys, no HTML escaping, and no trailing newline (matches PHP CanonicalJson).
func CanonicalJSON(v any) ([]byte, error) {
	var raw []byte
	var err error
	if existing, ok := v.([]byte); ok {
		raw = existing
	} else {
		raw, err = json.Marshal(v)
		if err != nil {
			return nil, err
		}
	}

	var generic any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(generic); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// GenerateEd25519Keypair returns base64-encoded raw 64-byte private and 32-byte public keys.
func GenerateEd25519Keypair() (privB64, pubB64 string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	defer Zero(priv)
	return base64.StdEncoding.EncodeToString(priv), base64.StdEncoding.EncodeToString(pub), nil
}

// LoadEd25519PrivateKey reads a base64 or raw 64-byte Ed25519 private key from disk.
func LoadEd25519PrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == ed25519.PrivateKeySize {
		out := make([]byte, ed25519.PrivateKeySize)
		copy(out, trimmed)
		return ed25519.PrivateKey(out), nil
	}
	decoded, err := base64.StdEncoding.DecodeString(string(trimmed))
	if err != nil || len(decoded) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid Ed25519 private key at %s", path)
	}
	return ed25519.PrivateKey(decoded), nil
}

// SignCanonicalJSON signs domain || SHA-256(jcsBytes) with Ed25519.
func SignCanonicalJSON(domain string, jcsBytes []byte, priv ed25519.PrivateKey) []byte {
	digest := sha256.Sum256(jcsBytes)
	msg := make([]byte, 0, len(domain)+len(digest))
	msg = append(msg, domain...)
	msg = append(msg, digest[:]...)
	return ed25519.Sign(priv, msg)
}

// VerifyCanonicalJSON verifies a 64-byte Ed25519 signature over domain || SHA-256(jcsBytes).
func VerifyCanonicalJSON(domain string, jcsBytes, sig []byte, pubB64 string) bool {
	if len(sig) != ed25519.SignatureSize {
		return false
	}
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pubB64))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	digest := sha256.Sum256(jcsBytes)
	msg := make([]byte, 0, len(domain)+len(digest))
	msg = append(msg, domain...)
	msg = append(msg, digest[:]...)
	return ed25519.Verify(ed25519.PublicKey(pub), msg, sig)
}

// hkdfSHA256 implements RFC 5869 Extract + Expand (32-byte output) using stdlib only.
func hkdfSHA256(ikm, salt, info []byte, length int) ([]byte, error) {
	if length <= 0 || length > 255*sha256.Size {
		return nil, errors.New("invalid HKDF output length")
	}
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	extract := hmac.New(sha256.New, salt)
	extract.Write(ikm)
	prk := extract.Sum(nil)
	defer Zero(prk)

	var okm []byte
	var prev []byte
	for counter := byte(1); len(okm) < length; counter++ {
		h := hmac.New(sha256.New, prk)
		h.Write(prev)
		h.Write(info)
		h.Write([]byte{counter})
		prev = h.Sum(nil)
		okm = append(okm, prev...)
	}
	Zero(prev)
	return okm[:length], nil
}

// ReleaseEnvelopeAAD builds the exact context string matching Laravel CryptoEnvelopeService.
func ReleaseEnvelopeAAD(projectID, releaseID, serverKEKID string) string {
	return fmt.Sprintf("RELEASE-DEK-V1|%s|%s|%s", projectID, releaseID, serverKEKID)
}

// SealDEK wraps a 32-byte DEK to a recipient's raw 32-byte X25519 public key (base64).
// Matches artifact-spec/v1/spec.md section 5.1 and PHP CryptoEnvelopeService::sealDek.
func SealDEK(recipientPubB64 string, dek32 []byte, serverKEKID, infoAAD string) (spec.EnvelopeSpec, error) {
	if len(dek32) != 32 {
		return spec.EnvelopeSpec{}, errors.New("DEK must be exactly 32 bytes")
	}
	recipientRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(recipientPubB64))
	if err != nil || len(recipientRaw) != 32 {
		return spec.EnvelopeSpec{}, errors.New("recipient X25519 public key must be 32 raw bytes")
	}

	recipientPub, err := ecdh.X25519().NewPublicKey(recipientRaw)
	if err != nil {
		return spec.EnvelopeSpec{}, fmt.Errorf("invalid recipient X25519 public key: %w", err)
	}

	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return spec.EnvelopeSpec{}, err
	}
	ephPubBytes := ephPriv.PublicKey().Bytes()

	shared, err := ephPriv.ECDH(recipientPub)
	if err != nil {
		return spec.EnvelopeSpec{}, fmt.Errorf("X25519 ECDH failed: %w", err)
	}
	defer Zero(shared)

	salt := make([]byte, 0, len(ephPubBytes)+len(recipientRaw))
	salt = append(salt, ephPubBytes...)
	salt = append(salt, recipientRaw...)

	kekSym, err := hkdfSHA256(shared, salt, []byte(spec.EnvelopeHKDFInfo), 32)
	if err != nil {
		return spec.EnvelopeSpec{}, err
	}
	defer Zero(kekSym)

	block, err := aes.NewCipher(kekSym)
	if err != nil {
		return spec.EnvelopeSpec{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return spec.EnvelopeSpec{}, err
	}

	nonce := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return spec.EnvelopeSpec{}, err
	}

	sealed := gcm.Seal(nonce, nonce, dek32, []byte(infoAAD))
	return spec.EnvelopeSpec{
		Scheme:             spec.EnvelopeScheme,
		ServerKEKID:        serverKEKID,
		EphemeralPubKeyB64: base64.StdEncoding.EncodeToString(ephPubBytes),
		WrappedDEKB64:      base64.StdEncoding.EncodeToString(sealed),
	}, nil
}

// OpenDEK is used by contract tests to verify envelopes created by SealDEK.
func OpenDEK(recipientPriv *ecdh.PrivateKey, ephPubB64, wrappedB64, infoAAD string) ([]byte, error) {
	ephRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ephPubB64))
	if err != nil || len(ephRaw) != 32 {
		return nil, errors.New("invalid ephemeral X25519 public key")
	}
	wrapped, err := base64.StdEncoding.DecodeString(strings.TrimSpace(wrappedB64))
	if err != nil || len(wrapped) != 60 {
		return nil, errors.New("invalid wrapped DEK length")
	}
	ephPub, err := ecdh.X25519().NewPublicKey(ephRaw)
	if err != nil {
		return nil, err
	}
	shared, err := recipientPriv.ECDH(ephPub)
	if err != nil {
		return nil, err
	}
	defer Zero(shared)

	recPub := recipientPriv.PublicKey().Bytes()
	salt := append(append([]byte{}, ephRaw...), recPub...)
	kekSym, err := hkdfSHA256(shared, salt, []byte(spec.EnvelopeHKDFInfo), 32)
	if err != nil {
		return nil, err
	}
	defer Zero(kekSym)

	block, err := aes.NewCipher(kekSym)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, wrapped[:12], wrapped[12:], []byte(infoAAD))
}

// BuildChunkNonce returns the 12-byte nonce: prefix8 || uint32_be(chunkIndex).
func BuildChunkNonce(prefix8 []byte, chunkIndex uint32) [12]byte {
	var nonce [12]byte
	copy(nonce[0:8], prefix8)
	binary.BigEndian.PutUint32(nonce[8:12], chunkIndex)
	return nonce
}

// BuildChunkAAD returns the exact 37-byte AAD defined in artifact-spec/v1/spec.md §4.4.
func BuildChunkAAD(releaseIDBytes [16]byte, chunkIndex, totalChunks uint32, isFinal bool) [37]byte {
	var aad [37]byte
	copy(aad[0:8], spec.MagicHeader)
	binary.BigEndian.PutUint32(aad[8:12], spec.BinarySpecVersion)
	copy(aad[12:28], releaseIDBytes[:])
	binary.BigEndian.PutUint32(aad[28:32], chunkIndex)
	binary.BigEndian.PutUint32(aad[32:36], totalChunks)
	if isFinal {
		aad[36] = 0x01
	} else {
		aad[36] = 0x00
	}
	return aad
}
