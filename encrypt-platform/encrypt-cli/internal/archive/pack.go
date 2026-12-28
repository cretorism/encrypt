package archive

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"encrypt-platform/encrypt-cli/internal/detect"
)

type PackResult struct {
	ArchivePath           string
	ArchiveSizeBytes      int64
	ArchiveSHA256Hex      string
	FileCount             int64
	UncompressedSizeBytes int64
}

type SecretDetectedError struct {
	RelPath string
}

func (e *SecretDetectedError) Error() string {
	return fmt.Sprintf("forbidden secret file detected in package scope: %s", e.RelPath)
}

// PackDeterministic writes a sorted, normalized tar.gz archive to a temp file.
// The caller MUST remove result.ArchivePath when finished.
func PackDeterministic(rootDir string, allowSecrets bool) (*PackResult, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, err
	}

	var relPaths []string
	err = filepath.WalkDir(absRoot, func(fullPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(absRoot, fullPath)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		posixRel := filepath.ToSlash(rel)
		if detect.ShouldExclude(posixRel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if !allowSecrets && detect.IsForbiddenSecret(posixRel) {
			return &SecretDetectedError{RelPath: posixRel}
		}
		if d.Type()&os.ModeSymlink != 0 {
			target, err := filepath.EvalSymlinks(fullPath)
			if err != nil {
				return fmt.Errorf("broken symlink %s: %w", posixRel, err)
			}
			relTarget, err := filepath.Rel(absRoot, target)
			if err != nil || relTarget == ".." || strings.HasPrefix(relTarget, ".."+string(filepath.Separator)) {
				return fmt.Errorf("symlink escapes project root: %s", posixRel)
			}
		}
		relPaths = append(relPaths, posixRel)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(relPaths) == 0 {
		return nil, fmt.Errorf("no files remain after exclusions in %s", absRoot)
	}

	sort.Strings(relPaths)

	tmpFile, err := os.CreateTemp("", "encp-archive-*.tar.gz")
	if err != nil {
		return nil, err
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	mw := io.MultiWriter(tmpFile, hasher)
	gzw, err := gzip.NewWriterLevel(mw, gzip.DefaultCompression)
	if err != nil {
		return nil, err
	}
	gzw.Header.ModTime = time.Unix(0, 0).UTC()
	tw := tar.NewWriter(gzw)

	var fileCount int64
	var uncompressed int64

	for _, posixRel := range relPaths {
		fullPath := filepath.Join(absRoot, filepath.FromSlash(posixRel))
		info, err := os.Lstat(fullPath)
		if err != nil {
			return nil, err
		}

		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return nil, err
		}
		hdr.Name = posixRel
		hdr.Uid = 0
		hdr.Gid = 0
		hdr.Uname = ""
		hdr.Gname = ""
		hdr.ModTime = time.Unix(0, 0).UTC()

		if info.Mode()&os.ModeSymlink != 0 {
			linkTarget, err := os.Readlink(fullPath)
			if err != nil {
				return nil, err
			}
			hdr.Linkname = linkTarget
			if err := tw.WriteHeader(hdr); err != nil {
				return nil, err
			}
			fileCount++
			continue
		}

		if !info.Mode().IsRegular() {
			continue
		}

		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}

		f, err := os.Open(fullPath)
		if err != nil {
			return nil, err
		}
		n, copyErr := io.Copy(tw, f)
		closeErr := f.Close()
		if copyErr != nil {
			return nil, copyErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		fileCount++
		uncompressed += n
	}

	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gzw.Close(); err != nil {
		return nil, err
	}
	stat, err := tmpFile.Stat()
	if err != nil {
		return nil, err
	}
	if err := tmpFile.Close(); err != nil {
		return nil, err
	}

	cleanup = false
	return &PackResult{
		ArchivePath:           tmpPath,
		ArchiveSizeBytes:      stat.Size(),
		ArchiveSHA256Hex:      hex.EncodeToString(hasher.Sum(nil)),
		FileCount:             fileCount,
		UncompressedSizeBytes: uncompressed,
	}, nil
}
