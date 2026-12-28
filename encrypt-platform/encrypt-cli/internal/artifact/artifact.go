package artifact

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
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
	"path/filepath"
	"time"

	"encrypt-platform/encrypt-cli/internal/archive"
	"encrypt-platform/encrypt-cli/internal/crypto"
	"encrypt-platform/encrypt-cli/internal/detect"
	"encrypt-platform/encrypt-cli/internal/spec"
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

type BuildOptions struct {
	AppDir         string
	OutputPath     string
	ProjectID      string
	ProjectSlug    string
	ReleaseVersion string
	SequenceNumber int64
	ServerKEKID    string
	ServerKEKPub   string
	SigningKeyID   string
	SigningPrivKey ed25519.PrivateKey
	ChunkSizeBytes int
	TmpfsMB        int
	BuilderVersion string
	AllowSecrets   bool
}

type BuildResult struct {
	OutputPath   string
	Manifest     spec.Manifest
	ManifestJCS  []byte
	Signature    []byte
	ArtifactSize int64
}

type VerifiedArtifact struct {
	Header      Header
	Manifest    spec.Manifest
	ManifestJCS []byte
	Signature   []byte
}

func EncodeHeader(h Header) [spec.FixedHeaderSize]byte {
	var buf [spec.FixedHeaderSize]byte
	copy(buf[0:8], spec.MagicHeader)
	binary.BigEndian.PutUint32(buf[8:12], h.SpecVersion)
	binary.BigEndian.PutUint32(buf[12:16], h.Flags)
	binary.BigEndian.PutUint32(buf[16:20], h.ManifestLen)
	binary.BigEndian.PutUint32(buf[20:24], h.SigLen)
	binary.BigEndian.PutUint64(buf[24:32], h.PayloadOffset)
	binary.BigEndian.PutUint64(buf[32:40], h.PayloadLen)
	binary.BigEndian.PutUint64(buf[40:48], h.TotalChunks)
	// buf[48:64] remain zero (reserved)
	return buf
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
		return Header{}, fmt.Errorf("unsupported artifact spec version: %d", h.SpecVersion)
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
		return Header{}, fmt.Errorf("payload offset mismatch: got %d want %d", h.PayloadOffset, expectedOffset)
	}
	if h.TotalChunks == 0 {
		return Header{}, errors.New("artifact total_chunks must be >= 1")
	}
	for i := 48; i < spec.FixedHeaderSize; i++ {
		if buf[i] != 0 {
			return Header{}, errors.New("non-zero reserved header bytes")
		}
	}
	return h, nil
}

// Build packs, encrypts (chunked AES-256-GCM), seals the per-release DEK,
// signs the canonical manifest (Ed25519), and atomically writes the .secure file.
func Build(opts BuildOptions) (*BuildResult, error) {
	if opts.ChunkSizeBytes == 0 {
		opts.ChunkSizeBytes = spec.DefaultChunkSize
	}
	if opts.ChunkSizeBytes < 65536 || opts.ChunkSizeBytes > 16777216 {
		return nil, fmt.Errorf("chunk size out of spec range (64 KiB..16 MiB): %d", opts.ChunkSizeBytes)
	}
	if opts.ServerKEKID == "" || opts.ServerKEKPub == "" {
		return nil, errors.New("server KEK ID and public key are required")
	}
	if len(opts.SigningPrivKey) != ed25519.PrivateKeySize || opts.SigningKeyID == "" {
		return nil, errors.New("Ed25519 signing private key and signing_key_id are required")
	}
	if opts.SequenceNumber < 1 {
		return nil, errors.New("sequence_number must be >= 1")
	}

	info, err := detect.DetectLaravel(opts.AppDir)
	if err != nil {
		return nil, err
	}
	projectSlug := opts.ProjectSlug
	if projectSlug == "" {
		projectSlug = info.Slug
	}
	tmpfsMB := opts.TmpfsMB
	if tmpfsMB == 0 {
		tmpfsMB = 512
	}

	releaseID, err := crypto.NewUUIDv4()
	if err != nil {
		return nil, err
	}
	releaseIDBytes, err := crypto.ParseUUIDBytes(releaseID)
	if err != nil {
		return nil, err
	}

	packed, err := archive.PackDeterministic(info.RootDir, opts.AllowSecrets)
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.Remove(packed.ArchivePath) }()

	totalChunks := uint64((packed.ArchiveSizeBytes + int64(opts.ChunkSizeBytes) - 1) / int64(opts.ChunkSizeBytes))
	if totalChunks == 0 {
		return nil, errors.New("packed archive is empty")
	}

	dek := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return nil, err
	}
	defer crypto.Zero(dek)

	noncePrefix := make([]byte, 8)
	if _, err := io.ReadFull(rand.Reader, noncePrefix); err != nil {
		return nil, err
	}

	envelopeAAD := crypto.ReleaseEnvelopeAAD(opts.ProjectID, releaseID, opts.ServerKEKID)
	envelope, err := crypto.SealDEK(opts.ServerKEKPub, dek, opts.ServerKEKID, envelopeAAD)
	if err != nil {
		return nil, err
	}

	// Encrypt archive chunks to a temporary payload file to compute ciphertext SHA-256 & exact length.
	payloadTmp, err := os.CreateTemp("", "encp-payload-*.bin")
	if err != nil {
		return nil, err
	}
	payloadTmpPath := payloadTmp.Name()
	defer func() {
		_ = payloadTmp.Close()
		_ = os.Remove(payloadTmpPath)
	}()

	srcFile, err := os.Open(packed.ArchivePath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = srcFile.Close() }()

	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	ctHasher := sha256.New()
	plainBuf := make([]byte, opts.ChunkSizeBytes)
	var lenPrefix [4]byte
	var payloadLen uint64

	for i := uint64(0); i < totalChunks; i++ {
		n, readErr := io.ReadFull(srcFile, plainBuf)
		if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
			return nil, readErr
		}
		if n == 0 {
			return nil, fmt.Errorf("unexpected empty chunk at index %d", i)
		}

		isFinal := i == totalChunks-1
		nonce := crypto.BuildChunkNonce(noncePrefix, uint32(i))
		aad := crypto.BuildChunkAAD(releaseIDBytes, uint32(i), uint32(totalChunks), isFinal)
		ct := gcm.Seal(nil, nonce[:], plainBuf[:n], aad[:])

		binary.BigEndian.PutUint32(lenPrefix[:], uint32(n))
		if _, err := payloadTmp.Write(lenPrefix[:]); err != nil {
			return nil, err
		}
		if _, err := payloadTmp.Write(ct); err != nil {
			return nil, err
		}
		ctHasher.Write(lenPrefix[:])
		ctHasher.Write(ct)
		payloadLen += uint64(4 + len(ct))
	}
	if err := payloadTmp.Close(); err != nil {
		return nil, err
	}

	manifest := spec.Manifest{
		SpecVersion:    spec.ManifestSpecVersion,
		ReleaseID:      releaseID,
		ProjectID:      opts.ProjectID,
		ProjectSlug:    projectSlug,
		ReleaseVersion: opts.ReleaseVersion,
		SequenceNumber: opts.SequenceNumber,
		CreatedAt:      time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		App: spec.AppSpec{
			Type:               "laravel",
			FrameworkVersion:   info.FrameworkVersion,
			PHPVersion:         info.PHPVersion,
			DocumentRoot:       "public",
			HealthcheckPath:    "/up",
			RecommendedTmpfsMB: tmpfsMB,
			PersistentPaths:    info.PersistentPaths,
			ListenPort:         spec.DefaultListenPort,
		},
		Payload: spec.PayloadSpec{
			ArchiveFormat:         "tar",
			Compression:           "gzip",
			ArchiveSizeBytes:      packed.ArchiveSizeBytes,
			ArchiveSHA256Hex:      packed.ArchiveSHA256Hex,
			CiphertextSHA256Hex:   hex.EncodeToString(ctHasher.Sum(nil)),
			FileCount:             packed.FileCount,
			UncompressedSizeBytes: packed.UncompressedSizeBytes,
		},
		Encryption: spec.EncryptionSpec{
			Algorithm:      "AES-256-GCM",
			ChunkSizeBytes: opts.ChunkSizeBytes,
			TotalChunks:    totalChunks,
			NoncePrefixB64: base64.StdEncoding.EncodeToString(noncePrefix),
			AADVersion:     1,
		},
		Envelope: envelope,
		Signing: spec.SigningSpec{
			Algorithm:    "Ed25519",
			SigningKeyID: opts.SigningKeyID,
		},
		Metadata: buildManifestMetadata(opts.BuilderVersion, opts.AllowSecrets),
	}

	manifestJCS, err := crypto.CanonicalJSON(manifest)
	if err != nil {
		return nil, err
	}
	if len(manifestJCS) > spec.MaxManifestSize {
		return nil, fmt.Errorf("manifest exceeds max size (%d bytes)", spec.MaxManifestSize)
	}

	sig := crypto.SignCanonicalJSON(spec.ManifestSignDomain, manifestJCS, opts.SigningPrivKey)

	header := EncodeHeader(Header{
		SpecVersion:   spec.BinarySpecVersion,
		Flags:         0,
		ManifestLen:   uint32(len(manifestJCS)),
		SigLen:        uint32(len(sig)),
		PayloadOffset: uint64(spec.FixedHeaderSize) + uint64(len(manifestJCS)) + uint64(len(sig)),
		PayloadLen:    payloadLen,
		TotalChunks:   totalChunks,
	})

	outAbs, err := filepath.Abs(opts.OutputPath)
	if err != nil {
		return nil, err
	}
	outDir := filepath.Dir(outAbs)
	finalTmp, err := os.CreateTemp(outDir, ".encp-out-*.tmp")
	if err != nil {
		return nil, err
	}
	finalTmpPath := finalTmp.Name()
	removeFinalTmp := true
	defer func() {
		if removeFinalTmp {
			_ = finalTmp.Close()
			_ = os.Remove(finalTmpPath)
		}
	}()

	if _, err := finalTmp.Write(header[:]); err != nil {
		return nil, err
	}
	if _, err := finalTmp.Write(manifestJCS); err != nil {
		return nil, err
	}
	if _, err := finalTmp.Write(sig); err != nil {
		return nil, err
	}

	pIn, err := os.Open(payloadTmpPath)
	if err != nil {
		return nil, err
	}
	_, copyErr := io.Copy(finalTmp, pIn)
	closeInErr := pIn.Close()
	if copyErr != nil {
		return nil, copyErr
	}
	if closeInErr != nil {
		return nil, closeInErr
	}
	if err := finalTmp.Chmod(0644); err != nil {
		return nil, err
	}
	stat, err := finalTmp.Stat()
	if err != nil {
		return nil, err
	}
	if err := finalTmp.Close(); err != nil {
		return nil, err
	}

	if err := os.Rename(finalTmpPath, outAbs); err != nil {
		return nil, err
	}
	removeFinalTmp = false

	return &BuildResult{
		OutputPath:   outAbs,
		Manifest:     manifest,
		ManifestJCS:  manifestJCS,
		Signature:    sig,
		ArtifactSize: stat.Size(),
	}, nil
}

// ReadAndVerify parses the header, manifest, and signature, verifies file size,
// ciphertext digest, and optionally verifies the Ed25519 signature against pubKeyB64.
func ReadAndVerify(artifactPath, pubKeyB64 string) (*VerifiedArtifact, error) {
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
		return nil, errors.New("artifact file smaller than 64-byte header")
	}

	var rawHeader [spec.FixedHeaderSize]byte
	if _, err := io.ReadFull(f, rawHeader[:]); err != nil {
		return nil, err
	}
	hdr, err := DecodeHeader(rawHeader)
	if err != nil {
		return nil, err
	}

	expectedFileSize := hdr.PayloadOffset + hdr.PayloadLen
	if uint64(stat.Size()) != expectedFileSize {
		return nil, fmt.Errorf("file size mismatch: got %d want %d", stat.Size(), expectedFileSize)
	}

	manifestJCS := make([]byte, hdr.ManifestLen)
	if _, err := io.ReadFull(f, manifestJCS); err != nil {
		return nil, err
	}
	sig := make([]byte, hdr.SigLen)
	if _, err := io.ReadFull(f, sig); err != nil {
		return nil, err
	}

	// Verify manifest is canonical JSON and unmarshals cleanly.
	canonicalCheck, err := crypto.CanonicalJSON(manifestJCS)
	if err != nil {
		return nil, fmt.Errorf("invalid manifest JSON: %w", err)
	}
	if !bytes.Equal(manifestJCS, canonicalCheck) {
		return nil, errors.New("manifest is not canonical JCS JSON")
	}

	var manifest spec.Manifest
	if err := json.Unmarshal(manifestJCS, &manifest); err != nil {
		return nil, fmt.Errorf("failed to parse manifest: %w", err)
	}
	if err := validateManifestEnvelope(&manifest, hdr.TotalChunks); err != nil {
		return nil, err
	}

	if pubKeyB64 != "" {
		if !crypto.VerifyCanonicalJSON(spec.ManifestSignDomain, manifestJCS, sig, pubKeyB64) {
			return nil, errors.New("manifest Ed25519 signature verification failed")
		}
	}

	// Verify ciphertext stream SHA-256 if recorded in manifest.
	if manifest.Payload.CiphertextSHA256Hex != "" {
		hasher := sha256.New()
		n, err := io.Copy(hasher, f)
		if err != nil {
			return nil, err
		}
		if uint64(n) != hdr.PayloadLen {
			return nil, errors.New("truncated payload ciphertext")
		}
		gotHex := hex.EncodeToString(hasher.Sum(nil))
		if gotHex != manifest.Payload.CiphertextSHA256Hex {
			return nil, errors.New("payload ciphertext SHA-256 mismatch (artifact tampered)")
		}
	}

	return &VerifiedArtifact{
		Header:      hdr,
		Manifest:    manifest,
		ManifestJCS: manifestJCS,
		Signature:   sig,
	}, nil
}

func validateManifestEnvelope(manifest *spec.Manifest, headerTotalChunks uint64) error {
	if manifest.SpecVersion != spec.ManifestSpecVersion {
		return fmt.Errorf("unsupported manifest spec_version: %q (supported: %s)", manifest.SpecVersion, spec.ManifestSpecVersion)
	}
	if !spec.IsSupportedAppType(manifest.App.Type) {
		return fmt.Errorf("unsupported app type: %q", manifest.App.Type)
	}
	if manifest.Encryption.TotalChunks != headerTotalChunks {
		return errors.New("header total_chunks does not match manifest")
	}
	return nil
}

func buildManifestMetadata(builderVersion string, allowSecrets bool) map[string]any {
	meta := map[string]any{
		"builder_version": builderVersion,
		"target_arch":     "linux/amd64",
	}
	if allowSecrets {
		meta["allow_secrets"] = true
		meta["security_warnings"] = []string{"secret_file_checks_bypassed"}
	}
	return meta
}
