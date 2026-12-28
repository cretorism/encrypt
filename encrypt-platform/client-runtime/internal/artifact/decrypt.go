package artifact

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"encrypt-platform/client-runtime/internal/crypto"
	"encrypt-platform/client-runtime/internal/spec"
)

type Header struct {
	SpecVersion   uint32
	Flags         uint32
	ManifestLen   uint32
	SigLen        uint32
	PayloadOffset uint64
	PayloadLen    uint64
	TotalChunks   uint64
}

type ParsedArtifact struct {
	Path                        string
	Header                      Header
	Manifest                    spec.Manifest
	ManifestJCS                 []byte
	Signature                   []byte
	VerifiedCiphertextSHA256Hex string
}

func DecodeHeader(buf [spec.FixedHeaderSize]byte) (Header, error) {
	if string(buf[0:8]) != spec.MagicHeader {
		return Header{}, errors.New("invalid artifact magic header")
	}
	h := Header{
		SpecVersion:   binary.BigEndian.Uint32(buf[8:12]),
		Flags:         binary.BigEndian.Uint32(buf[12:16]),
		ManifestLen:   binary.BigEndian.Uint32(buf[16:20]),
		SigLen:        binary.BigEndian.Uint32(buf[20:24]),
		PayloadOffset: binary.BigEndian.Uint64(buf[24:32]),
		PayloadLen:    binary.BigEndian.Uint64(buf[32:40]),
		TotalChunks:   binary.BigEndian.Uint64(buf[40:48]),
	}
	if h.SpecVersion != spec.BinarySpecVersion {
		return Header{}, fmt.Errorf("unsupported spec version: %d", h.SpecVersion)
	}
	if h.Flags != 0 {
		return Header{}, fmt.Errorf("unsupported header flags: %d", h.Flags)
	}
	if h.ManifestLen == 0 || h.ManifestLen > spec.MaxManifestSize {
		return Header{}, fmt.Errorf("invalid manifest length: %d", h.ManifestLen)
	}
	if h.SigLen != spec.Ed25519SignatureSize {
		return Header{}, fmt.Errorf("invalid signature length: %d", h.SigLen)
	}
	expectedOffset := uint64(spec.FixedHeaderSize) + uint64(h.ManifestLen) + uint64(h.SigLen)
	if h.PayloadOffset != expectedOffset {
		return Header{}, errors.New("header payload offset mismatch")
	}
	if h.TotalChunks == 0 {
		return Header{}, errors.New("header total_chunks must be >= 1")
	}
	for i := 48; i < spec.FixedHeaderSize; i++ {
		if buf[i] != 0 {
			return Header{}, errors.New("non-zero reserved header bytes")
		}
	}
	return h, nil
}

// OpenAndVerify parses header + canonical manifest and verifies the Ed25519 signature
// against an active release signing key in the pinned TrustBundle.
func OpenAndVerify(artifactPath string, trust *spec.TrustBundle) (*ParsedArtifact, error) {
	f, err := os.Open(artifactPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	stat, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if stat.Size() < spec.FixedHeaderSize {
		return nil, errors.New("artifact smaller than 64-byte header")
	}
	var rawHeader [spec.FixedHeaderSize]byte
	if _, err := io.ReadFull(f, rawHeader[:]); err != nil {
		return nil, err
	}
	hdr, err := DecodeHeader(rawHeader)
	if err != nil {
		return nil, err
	}
	if uint64(stat.Size()) < hdr.PayloadOffset || uint64(stat.Size())-hdr.PayloadOffset != hdr.PayloadLen {
		return nil, errors.New("artifact file length mismatch")
	}

	manifestJCS := make([]byte, hdr.ManifestLen)
	if _, err := io.ReadFull(f, manifestJCS); err != nil {
		return nil, err
	}
	sig := make([]byte, hdr.SigLen)
	if _, err := io.ReadFull(f, sig); err != nil {
		return nil, err
	}

	canon, err := crypto.CanonicalJSON(manifestJCS)
	if err != nil || !bytes.Equal(manifestJCS, canon) {
		return nil, errors.New("manifest is not valid canonical JCS JSON")
	}

	var manifest spec.Manifest
	if err := json.Unmarshal(manifestJCS, &manifest); err != nil {
		return nil, err
	}
	if manifest.SpecVersion != spec.ManifestSpecVersion {
		return nil, fmt.Errorf("unsupported manifest spec_version: %s", manifest.SpecVersion)
	}
	if manifest.App.Type != "laravel" {
		return nil, fmt.Errorf("unsupported app type: %s", manifest.App.Type)
	}
	if manifest.Encryption.TotalChunks != hdr.TotalChunks {
		return nil, errors.New("manifest total_chunks mismatch")
	}

	var pubB64 string
	for _, k := range trust.ReleaseSigningKeys {
		if k.KeyID == manifest.Signing.SigningKeyID && k.Status == "active" {
			pubB64 = k.PublicKeyB64
			break
		}
	}
	if pubB64 == "" {
		return nil, fmt.Errorf("release signing key %q is unknown or revoked", manifest.Signing.SigningKeyID)
	}
	if !crypto.VerifyCanonicalJSONBytes(spec.ManifestSignDomain, manifestJCS, sig, pubB64) {
		return nil, errors.New("manifest Ed25519 signature verification failed")
	}

	// Hash actual encrypted payload bytes on disk before contacting the licensing server.
	ctHasher := sha256.New()
	copied, err := io.Copy(ctHasher, f)
	if err != nil {
		return nil, fmt.Errorf("failed reading artifact payload: %w", err)
	}
	if uint64(copied) != hdr.PayloadLen {
		return nil, errors.New("artifact payload truncated during digest verification")
	}
	actualCiphertextHex := hex.EncodeToString(ctHasher.Sum(nil))
	if manifest.Payload.CiphertextSHA256Hex != "" && actualCiphertextHex != manifest.Payload.CiphertextSHA256Hex {
		return nil, errors.New("artifact ciphertext SHA-256 mismatch (file corrupted or tampered)")
	}

	return &ParsedArtifact{
		Path:                        artifactPath,
		Header:                      hdr,
		Manifest:                    manifest,
		ManifestJCS:                 manifestJCS,
		Signature:                   sig,
		VerifiedCiphertextSHA256Hex: actualCiphertextHex,
	}, nil
}

// DecryptAndExtract decrypts AES-256-GCM chunks using dek32 (verifying 37-byte AAD),
// checks the compressed archive SHA-256 digest, and safely extracts into destDir (tmpfs).
func DecryptAndExtract(parsed *ParsedArtifact, dek32 []byte, destDir string) error {
	if len(dek32) != 32 {
		return errors.New("DEK must be 32 bytes")
	}
	releaseIDBytes, err := crypto.ParseUUIDBytes(parsed.Manifest.ReleaseID)
	if err != nil {
		return err
	}
	noncePrefix, err := base64.StdEncoding.DecodeString(parsed.Manifest.Encryption.NoncePrefixB64)
	if err != nil || len(noncePrefix) != 8 {
		return errors.New("invalid encryption nonce_prefix_b64")
	}

	f, err := os.Open(parsed.Path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	if _, err := f.Seek(int64(parsed.Header.PayloadOffset), io.SeekStart); err != nil {
		return err
	}

	block, err := aes.NewCipher(dek32)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	// Decrypt to a volatile file inside destDir parent (RAM tmpfs) so archive SHA-256
	// is strictly verified BEFORE extracting any tar entry.
	if err := os.MkdirAll(destDir, 0700); err != nil {
		return err
	}
	tmpArchive, err := os.CreateTemp(filepath.Dir(destDir), ".encp-dec-*.tar.gz")
	if err != nil {
		return err
	}
	tmpArchivePath := tmpArchive.Name()
	defer func() {
		_ = tmpArchive.Close()
		_ = os.Remove(tmpArchivePath)
	}()

	archiveHasher := sha256.New()
	ctHasher := sha256.New()
	mw := io.MultiWriter(tmpArchive, archiveHasher)
	var lenBuf [4]byte

	for i := uint64(0); i < parsed.Header.TotalChunks; i++ {
		if _, err := io.ReadFull(f, lenBuf[:]); err != nil {
			return fmt.Errorf("failed reading chunk %d length: %w", i, err)
		}
		plainLen := binary.BigEndian.Uint32(lenBuf[:])
		if plainLen == 0 || int(plainLen) > parsed.Manifest.Encryption.ChunkSizeBytes {
			return fmt.Errorf("invalid chunk %d length: %d", i, plainLen)
		}
		ctLen := int(plainLen) + gcm.Overhead()
		ctBuf := make([]byte, ctLen)
		if _, err := io.ReadFull(f, ctBuf); err != nil {
			return fmt.Errorf("failed reading chunk %d ciphertext: %w", i, err)
		}
		ctHasher.Write(lenBuf[:])
		ctHasher.Write(ctBuf)

		isFinal := i == parsed.Header.TotalChunks-1
		nonce := crypto.BuildChunkNonce(noncePrefix, uint32(i))
		aad := crypto.BuildChunkAAD(releaseIDBytes, uint32(i), uint32(parsed.Header.TotalChunks), isFinal)

		plain, err := gcm.Open(nil, nonce[:], ctBuf, aad[:])
		if err != nil {
			return fmt.Errorf("chunk %d authentication failed: %w", i, err)
		}
		if _, err := mw.Write(plain); err != nil {
			crypto.Zero(plain)
			return err
		}
		crypto.Zero(plain)
	}

	if parsed.Manifest.Payload.CiphertextSHA256Hex != "" {
		if hex.EncodeToString(ctHasher.Sum(nil)) != parsed.Manifest.Payload.CiphertextSHA256Hex {
			return errors.New("ciphertext stream SHA-256 mismatch")
		}
	}
	if hex.EncodeToString(archiveHasher.Sum(nil)) != parsed.Manifest.Payload.ArchiveSHA256Hex {
		return errors.New("decrypted archive SHA-256 mismatch")
	}

	if _, err := tmpArchive.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return ExtractSafeTarGz(tmpArchive, destDir)
}

// ExtractSafeTarGz extracts a tar.gz stream strictly inside destDir,
// blocking absolute paths, `..` traversal, escaping symlinks, and device nodes.
func ExtractSafeTarGz(r io.Reader, destDir string) error {
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(absDest, 0700); err != nil {
		return err
	}
	destPrefix := absDest + string(filepath.Separator)

	gzr, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer func() { _ = gzr.Close() }()

	tr := tar.NewReader(gzr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}

		cleanName := filepath.Clean(filepath.FromSlash(hdr.Name))
		if filepath.IsAbs(cleanName) || cleanName == ".." || strings.HasPrefix(cleanName, ".."+string(filepath.Separator)) {
			return fmt.Errorf("unsafe archive entry path rejected: %s", hdr.Name)
		}

		targetPath := filepath.Join(absDest, cleanName)
		if !strings.HasPrefix(targetPath, destPrefix) && targetPath != absDest {
			return fmt.Errorf("archive entry escapes destination root: %s", hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(targetPath, 0755); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(targetPath), 0755); err != nil {
				return err
			}
			mode := os.FileMode(hdr.Mode) & 0755
			if mode == 0 {
				mode = 0644
			}
			out, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(out, tr)
			closeErr := out.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
		case tar.TypeSymlink:
			linkDest := filepath.Clean(filepath.Join(filepath.Dir(targetPath), hdr.Linkname))
			if filepath.IsAbs(hdr.Linkname) || (!strings.HasPrefix(linkDest, destPrefix) && linkDest != absDest) {
				return fmt.Errorf("unsafe symlink target rejected: %s -> %s", hdr.Name, hdr.Linkname)
			}
			if err := os.MkdirAll(filepath.Dir(targetPath), 0755); err != nil {
				return err
			}
			_ = os.Remove(targetPath)
			if err := os.Symlink(hdr.Linkname, targetPath); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported tar entry type (%d) for %s", hdr.Typeflag, hdr.Name)
		}
	}
	return nil
}
