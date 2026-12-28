package detect

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
)

type ProjectInfo struct {
	RootDir          string
	Slug             string
	FrameworkVersion string
	PHPVersion       string
	PersistentPaths  []string
}

var requiredMarkers = []string{
	"artisan",
	"composer.json",
	"public/index.php",
	"bootstrap/app.php",
}

var excludedPrefixes = []string{
	".git/",
	"node_modules/",
	"tests/",
	"storage/app/",
	"storage/logs/",
	"storage/framework/cache/",
	"storage/framework/sessions/",
	"storage/framework/views/",
}

var excludedExact = map[string]bool{
	".git":          true,
	".env":          true,
	"node_modules":  true,
	"tests":         true,
	"encrypt.json":  true,
}

var forbiddenExts = []string{".pem", ".key", ".p12", ".pfx"}
var forbiddenNames = map[string]bool{
	"id_rsa":     true,
	"id_ed25519": true,
}

// DetectLaravel validates required Laravel files and reads composer metadata.
func DetectLaravel(dir string) (*ProjectInfo, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	stat, err := os.Stat(abs)
	if err != nil || !stat.IsDir() {
		return nil, fmt.Errorf("target path is not a directory: %s", abs)
	}

	for _, marker := range requiredMarkers {
		if _, err := os.Stat(filepath.Join(abs, marker)); err != nil {
			return nil, fmt.Errorf("not a valid Laravel app (missing %s)", marker)
		}
	}

	composerRaw, err := os.ReadFile(filepath.Join(abs, "composer.json"))
	if err != nil {
		return nil, err
	}

	var composer struct {
		Require map[string]string `json:"require"`
	}
	if err := json.Unmarshal(composerRaw, &composer); err != nil {
		return nil, fmt.Errorf("invalid composer.json: %w", err)
	}

	frameworkVer, ok := composer.Require["laravel/framework"]
	if !ok {
		return nil, fmt.Errorf("composer.json does not require laravel/framework")
	}

	phpVer := normalizePHPVersion(composer.Require["php"])
	slug := sanitizeSlug(filepath.Base(abs))

	return &ProjectInfo{
		RootDir:          abs,
		Slug:             slug,
		FrameworkVersion: frameworkVer,
		PHPVersion:       phpVer,
		PersistentPaths:  []string{"storage/app", "storage/logs", ".env"},
	}, nil
}

// ShouldExclude reports whether a slash-normalized relative path should be skipped.
func ShouldExclude(rel string) bool {
	clean := strings.TrimPrefix(path.Clean("/"+filepath.ToSlash(rel)), "/")
	if clean == "" || clean == "." {
		return false
	}
	if excludedExact[clean] {
		return true
	}
	base := path.Base(clean)
	if strings.HasPrefix(base, ".env.") || base == ".env" {
		return true
	}
	for _, prefix := range excludedPrefixes {
		if strings.HasPrefix(clean, prefix) {
			return true
		}
	}
	lower := strings.ToLower(base)
	for _, ext := range []string{".sqlite", ".sqlite-wal", ".sqlite-shm", ".log", ".secure"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

// IsForbiddenSecret reports whether a non-excluded file looks like a private key or certificate.
func IsForbiddenSecret(rel string) bool {
	base := strings.ToLower(path.Base(filepath.ToSlash(rel)))
	if forbiddenNames[base] {
		return true
	}
	for _, ext := range forbiddenExts {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return false
}

func normalizePHPVersion(constraint string) string {
	for _, candidate := range []string{"8.4", "8.3", "8.2", "8.1"} {
		if strings.Contains(constraint, candidate) {
			return candidate
		}
	}
	return "8.3"
}

func sanitizeSlug(name string) string {
	lower := strings.ToLower(name)
	var b strings.Builder
	for _, r := range lower {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	slug := strings.Trim(b.String(), "-")
	for strings.Contains(slug, "--") {
		slug = strings.ReplaceAll(slug, "--", "-")
	}
	if len(slug) < 2 {
		return "laravel-app"
	}
	if len(slug) > 62 {
		slug = strings.TrimRight(slug[:62], "-")
	}
	return slug
}
