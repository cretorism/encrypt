package detect

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDetectLaravelAndExclusions(t *testing.T) {
	dir := t.TempDir()
	for _, rel := range []string{"artisan", "public/index.php", "bootstrap/app.php"} {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("<?php"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	composer := `{"require":{"php":"^8.3","laravel/framework":"^11.0"}}`
	if err := os.WriteFile(filepath.Join(dir, "composer.json"), []byte(composer), 0644); err != nil {
		t.Fatal(err)
	}

	info, err := DetectLaravel(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.PHPVersion != "8.3" {
		t.Fatalf("expected PHP 8.3, got %s", info.PHPVersion)
	}

	if !ShouldExclude(".env") || !ShouldExclude("storage/logs/laravel.log") || !ShouldExclude(".git/config") {
		t.Fatal("expected sensitive/mutable paths to be excluded")
	}
	if ShouldExclude("app/Http/Controllers/HomeController.php") {
		t.Fatal("application source file must not be excluded")
	}
	if !IsForbiddenSecret("certs/server.key") || !IsForbiddenSecret("id_ed25519") {
		t.Fatal("expected private keys to trigger forbidden secret gate")
	}
}
