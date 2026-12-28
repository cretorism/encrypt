package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"encrypt-platform/client-runtime/internal/spec"
)

func Zero(b []byte) {
	clear(b)
}

func ParseUUIDBytes(id string) ([16]byte, error) {
	var out [16]byte
	clean := strings.ReplaceAll(strings.TrimSpace(id), "-", "")
	if len(clean) != 32 {
		return out, fmt.Errorf("invalid UUID: %q", id)
	}
	raw, err := hex.DecodeString(clean)
	if err != nil || len(raw) != 16 {
		return out, fmt.Errorf("invalid UUID hex: %q", id)
	}
	copy(out[:], raw)
	return out, nil
}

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

func VerifyCanonicalJSON(domain string, jcsBytes []byte, sigB64, pubB64 string) bool {
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return VerifyCanonicalJSONBytes(domain, jcsBytes, sig, pubB64)
}

func VerifyCanonicalJSONBytes(domain string, jcsBytes, sig []byte, pubB64 string) bool {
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

func SignCanonicalJSON(domain string, jcsBytes []byte, priv ed25519.PrivateKey) string {
	digest := sha256.Sum256(jcsBytes)
	msg := make([]byte, 0, len(domain)+len(digest))
	msg = append(msg, domain...)
	msg = append(msg, digest[:]...)
	sig := ed25519.Sign(priv, msg)
	return base64.StdEncoding.EncodeToString(sig)
}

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

func LeaseEnvelopeAAD(leaseID, releaseID, installationID, expiresAtISO string) string {
	return fmt.Sprintf("LEASE-DEK-V1|%s|%s|%s|%s", leaseID, releaseID, installationID, expiresAtISO)
}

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

func BuildChunkNonce(prefix8 []byte, chunkIndex uint32) [12]byte {
	var nonce [12]byte
	copy(nonce[0:8], prefix8)
	binary.BigEndian.PutUint32(nonce[8:12], chunkIndex)
	return nonce
}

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
