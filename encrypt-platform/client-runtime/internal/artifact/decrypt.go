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
	"math"
	"os"
	"path/filepath"
	"strings"

	"encrypt-platform/client-runtime/internal/crypto"
	"encrypt-platform/client-runtime/internal/spec"
)

const (
	// MaxChunkSizeBytes caps declared per-chunk plaintext allocation size (64 MiB).
	MaxChunkSizeBytes = 64 << 20
)

// ExtractLimits defines bounded decompression and archive extraction thresholds.
type ExtractLimits struct {
	MaxEncryptedPayloadBytes int64
	MaxArchiveBytes          int64
	MaxExpandedBytes         int64
	MaxEntryCount            int
	MaxFileCount             int
	MaxFileBytes             int64
	MaxPathLength            int
	MaxPathDepth             int
	AllowSymlinks            bool
}

// DefaultExtractLimits returns conservative defaults sized for a bounded RAM tmpfs.
func DefaultExtractLimits() ExtractLimits {
	return ExtractLimits{
		MaxEncryptedPayloadBytes: 512 << 20, // 512 MiB
		MaxArchiveBytes:          512 << 20, // 512 MiB
		MaxExpandedBytes:         1 << 30,   // 1 GiB (further clamped to tmpfs size by caller)
		MaxEntryCount:            50000,
		MaxFileCount:             40000,
		MaxFileBytes:             64 << 20, // 64 MiB per file
		MaxPathLength:            512,
		MaxPathDepth:             32,
		AllowSymlinks:            false,
	}
}

func validateExtractLimits(limits ExtractLimits) (ExtractLimits, error) {
	defaults := DefaultExtractLimits()
	if limits.MaxEncryptedPayloadBytes < 0 ||
		limits.MaxArchiveBytes < 0 ||
		limits.MaxExpandedBytes < 0 ||
		limits.MaxEntryCount < 0 ||
		limits.MaxFileCount < 0 ||
		limits.MaxFileBytes < 0 ||
		limits.MaxPathLength < 0 ||
		limits.MaxPathDepth < 0 {
		return ExtractLimits{}, errors.New("extraction limits must be non-negative")
	}
	if limits.MaxEncryptedPayloadBytes == 0 {
		limits.MaxEncryptedPayloadBytes = defaults.MaxEncryptedPayloadBytes
	}
	if limits.MaxArchiveBytes == 0 {
		limits.MaxArchiveBytes = defaults.MaxArchiveBytes
	}
	if limits.MaxExpandedBytes == 0 {
		limits.MaxExpandedBytes = defaults.MaxExpandedBytes
	}
	if limits.MaxEntryCount == 0 {
		limits.MaxEntryCount = defaults.MaxEntryCount
	}
	if limits.MaxFileCount == 0 {
		limits.MaxFileCount = defaults.MaxFileCount
	}
	if limits.MaxFileBytes == 0 {
		limits.MaxFileBytes = defaults.MaxFileBytes
	}
	if limits.MaxPathLength == 0 {
		limits.MaxPathLength = defaults.MaxPathLength
	}
	if limits.MaxPathDepth == 0 {
		limits.MaxPathDepth = defaults.MaxPathDepth
	}
	return limits, nil
}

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
	if h.TotalChunks == 0 || h.TotalChunks > math.MaxUint32 {
		return Header{}, errors.New("header total_chunks must be between 1 and uint32 max")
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

// DecryptAndExtract decrypts AES-256-GCM chunks using default extraction limits.
func DecryptAndExtract(parsed *ParsedArtifact, dek32 []byte, destDir string) error {
	return DecryptAndExtractWithLimits(parsed, dek32, destDir, DefaultExtractLimits())
}

// DecryptAndExtractWithLimits decrypts AES-256-GCM chunks using dek32 (verifying 37-byte AAD),
// checks payload/archive size caps and SHA-256 digests, and safely extracts into destDir (tmpfs).
func DecryptAndExtractWithLimits(parsed *ParsedArtifact, dek32 []byte, destDir string, limits ExtractLimits) error {
	limits, err := validateExtractLimits(limits)
	if err != nil {
		return err
	}
	if len(dek32) != 32 {
		return errors.New("DEK must be 32 bytes")
	}
	if parsed.Header.PayloadLen > uint64(limits.MaxEncryptedPayloadBytes) {
		return fmt.Errorf("encrypted payload size %d exceeds limit %d", parsed.Header.PayloadLen, limits.MaxEncryptedPayloadBytes)
	}
	if parsed.Header.PayloadOffset > math.MaxInt64 {
		return errors.New("artifact payload offset overflows int64")
	}
	if parsed.Header.TotalChunks == 0 || parsed.Header.TotalChunks > math.MaxUint32 {
		return errors.New("artifact total_chunks out of supported range")
	}
	chunkSize := parsed.Manifest.Encryption.ChunkSizeBytes
	if chunkSize <= 0 || chunkSize > MaxChunkSizeBytes {
		return fmt.Errorf("invalid manifest chunk_size_bytes: %d", chunkSize)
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
	var remainingPayload = parsed.Header.PayloadLen
	var totalArchiveBytes int64

	for i := uint64(0); i < parsed.Header.TotalChunks; i++ {
		if remainingPayload < 4 {
			return fmt.Errorf("encrypted payload truncated before chunk %d length", i)
		}
		if _, err := io.ReadFull(f, lenBuf[:]); err != nil {
			return fmt.Errorf("failed reading chunk %d length: %w", i, err)
		}
		remainingPayload -= 4

		plainLen := binary.BigEndian.Uint32(lenBuf[:])
		if plainLen == 0 || uint64(plainLen) > uint64(chunkSize) {
			return fmt.Errorf("invalid chunk %d length: %d", i, plainLen)
		}
		if int64(plainLen) > limits.MaxArchiveBytes-totalArchiveBytes {
			return fmt.Errorf("decrypted archive exceeds MaxArchiveBytes limit (%d)", limits.MaxArchiveBytes)
		}
		ctLen64 := uint64(plainLen) + uint64(gcm.Overhead())
		if ctLen64 > remainingPayload || ctLen64 > uint64(math.MaxInt32) {
			return fmt.Errorf("chunk %d ciphertext length %d exceeds remaining payload", i, ctLen64)
		}
		ctBuf := make([]byte, int(ctLen64))
		if _, err := io.ReadFull(f, ctBuf); err != nil {
			return fmt.Errorf("failed reading chunk %d ciphertext: %w", i, err)
		}
		remainingPayload -= ctLen64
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
		totalArchiveBytes += int64(len(plain))
		crypto.Zero(plain)
	}
	if remainingPayload != 0 {
		return errors.New("unexpected trailing bytes in encrypted payload")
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
	return ExtractSafeTarGzWithLimits(tmpArchive, destDir, limits)
}

// ExtractSafeTarGz extracts a tar.gz stream strictly inside destDir using DefaultExtractLimits.
func ExtractSafeTarGz(r io.Reader, destDir string) error {
	return ExtractSafeTarGzWithLimits(r, destDir, DefaultExtractLimits())
}

// ExtractSafeTarGzWithLimits extracts a tar.gz stream strictly inside destDir while enforcing
// archive size, expanded size, per-file size, entry/file counts, path length/depth, duplicate
// path rejection, symlink/hardlink policy, and cleanup of partial extraction on error.
func ExtractSafeTarGzWithLimits(r io.Reader, destDir string, limits ExtractLimits) (retErr error) {
	limits, err := validateExtractLimits(limits)
	if err != nil {
		return err
	}
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(absDest, 0700); err != nil {
		return err
	}
	// Clean up any partially extracted contents inside absDest on error
	// (without removing absDest itself, which may be a mounted tmpfs).
	defer func() {
		if retErr != nil {
			_ = clearDirectoryContents(absDest)
		}
	}()
	destPrefix := absDest + string(filepath.Separator)

	limitedCompressed := &io.LimitedReader{R: r, N: limits.MaxArchiveBytes + 1}
	gzr, err := gzip.NewReader(limitedCompressed)
	if err != nil {
		if limitedCompressed.N <= 0 {
			return fmt.Errorf("compressed archive exceeds MaxArchiveBytes limit (%d)", limits.MaxArchiveBytes)
		}
		return err
	}
	defer func() { _ = gzr.Close() }()

	tr := tar.NewReader(gzr)
	seen := make(map[string]struct{})
	var entryCount int
	var fileCount int
	var totalExpanded int64

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			if limitedCompressed.N <= 0 {
				return fmt.Errorf("compressed archive exceeds MaxArchiveBytes limit (%d)", limits.MaxArchiveBytes)
			}
			break
		}
		if err != nil {
			if limitedCompressed.N <= 0 {
				return fmt.Errorf("compressed archive exceeds MaxArchiveBytes limit (%d)", limits.MaxArchiveBytes)
			}
			return err
		}

		entryCount++
		if entryCount > limits.MaxEntryCount {
			return fmt.Errorf("archive entry count exceeds limit (%d)", limits.MaxEntryCount)
		}
		if err := validateTarEntryName(hdr.Name, limits.MaxPathLength); err != nil {
			return err
		}
		cleanName := filepath.Clean(filepath.FromSlash(hdr.Name))
		if len(cleanName) > limits.MaxPathLength {
			return fmt.Errorf("archive entry path exceeds MaxPathLength (%d): %s", limits.MaxPathLength, hdr.Name)
		}
		if filepath.IsAbs(cleanName) || cleanName == ".." || strings.HasPrefix(cleanName, ".."+string(filepath.Separator)) {
			return fmt.Errorf("unsafe archive entry path rejected: %s", hdr.Name)
		}
		if cleanName == "." {
			if hdr.Typeflag == tar.TypeDir {
				continue
			}
			return fmt.Errorf("invalid non-directory root archive entry: %s", hdr.Name)
		}
		depth := strings.Count(cleanName, string(filepath.Separator)) + 1
		if depth > limits.MaxPathDepth {
			return fmt.Errorf("archive entry depth %d exceeds MaxPathDepth (%d): %s", depth, limits.MaxPathDepth, hdr.Name)
		}
		if _, dup := seen[cleanName]; dup {
			return fmt.Errorf("duplicate archive entry path rejected: %s", cleanName)
		}
		seen[cleanName] = struct{}{}

		targetPath := filepath.Join(absDest, cleanName)
		if !strings.HasPrefix(targetPath, destPrefix) {
			return fmt.Errorf("archive entry escapes destination root: %s", hdr.Name)
		}
		if err := ensureNoSymlinkParents(absDest, targetPath); err != nil {
			return err
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(targetPath, 0755); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			fileCount++
			if fileCount > limits.MaxFileCount {
				return fmt.Errorf("archive file count exceeds limit (%d)", limits.MaxFileCount)
			}
			if hdr.Size < 0 {
				return fmt.Errorf("negative file size rejected for %s", hdr.Name)
			}
			if hdr.Size > limits.MaxFileBytes {
				return fmt.Errorf("file %s size %d exceeds MaxFileBytes (%d)", hdr.Name, hdr.Size, limits.MaxFileBytes)
			}
			if hdr.Size > limits.MaxExpandedBytes-totalExpanded {
				return fmt.Errorf("expanded archive size exceeds MaxExpandedBytes (%d)", limits.MaxExpandedBytes)
			}
			if err := os.MkdirAll(filepath.Dir(targetPath), 0755); err != nil {
				return err
			}
			if err := ensureNoSymlinkParents(absDest, targetPath); err != nil {
				return err
			}
			mode := os.FileMode(hdr.Mode) & 0755
			if mode == 0 {
				mode = 0644
			}
			out, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, mode)
			if err != nil {
				return err
			}
			remainingAllowed := limits.MaxExpandedBytes - totalExpanded
			maxRead := limits.MaxFileBytes
			if remainingAllowed < maxRead {
				maxRead = remainingAllowed
			}
			written, copyErr := io.Copy(out, io.LimitReader(tr, maxRead+1))
			closeErr := out.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			if written > maxRead || written != hdr.Size {
				return fmt.Errorf("file %s expanded size mismatch or limit exceeded (wrote %d, header %d)", hdr.Name, written, hdr.Size)
			}
			totalExpanded += written
		case tar.TypeLink:
			return fmt.Errorf("hardlink archive entry rejected: %s -> %s", hdr.Name, hdr.Linkname)
		case tar.TypeSymlink:
			if !limits.AllowSymlinks {
				return fmt.Errorf("symlink archive entry rejected by policy: %s -> %s", hdr.Name, hdr.Linkname)
			}
			if err := validateTarEntryName(hdr.Linkname, limits.MaxPathLength); err != nil {
				return fmt.Errorf("unsafe symlink target rejected: %w", err)
			}
			if filepath.IsAbs(hdr.Linkname) {
				return fmt.Errorf("absolute symlink target rejected: %s -> %s", hdr.Name, hdr.Linkname)
			}
			linkDest := filepath.Clean(filepath.Join(filepath.Dir(targetPath), filepath.FromSlash(hdr.Linkname)))
			if !strings.HasPrefix(linkDest, destPrefix) && linkDest != absDest {
				return fmt.Errorf("unsafe symlink target rejected: %s -> %s", hdr.Name, hdr.Linkname)
			}
			if err := os.MkdirAll(filepath.Dir(targetPath), 0755); err != nil {
				return err
			}
			if err := os.Symlink(hdr.Linkname, targetPath); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported tar entry type (%d) for %s", hdr.Typeflag, hdr.Name)
		}
	}
	return nil
}

func validateTarEntryName(name string, maxLen int) error {
	if name == "" {
		return errors.New("empty archive entry path rejected")
	}
	if len(name) > maxLen {
		return fmt.Errorf("archive entry path exceeds MaxPathLength (%d)", maxLen)
	}
	if strings.HasPrefix(name, "/") {
		return fmt.Errorf("absolute archive entry path rejected: %s", name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c == '\\' || c < 0x20 || c == 0x7f {
			return fmt.Errorf("unsafe character in archive entry path rejected: %q", name)
		}
	}
	return nil
}

func ensureNoSymlinkParents(absDest, targetPath string) error {
	rel, err := filepath.Rel(absDest, filepath.Dir(targetPath))
	if err != nil {
		return err
	}
	if rel == "." {
		return nil
	}
	cur := absDest
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing extraction through symlink parent directory: %s", cur)
		}
	}
	return nil
}

func clearDirectoryContents(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var firstErr error
	for _, entry := range entries {
		if rmErr := os.RemoveAll(filepath.Join(dir, entry.Name())); rmErr != nil && firstErr == nil {
			firstErr = rmErr
		}
	}
	return firstErr
}
