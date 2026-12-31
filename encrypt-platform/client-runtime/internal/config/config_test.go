package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateIPv4LoopbackAddr(t *testing.T) {
	valid := []string{
		"127.0.0.1:18080",
		"127.0.0.1:1",
		"127.0.0.1:65535",
		"127.0.0.2:8080",
		"127.255.255.254:9000",
	}
	for _, addr := range valid {
		if err := ValidateIPv4LoopbackAddr(addr); err != nil {
			t.Errorf("expected valid IPv4 loopback %q, got error: %v", addr, err)
		}
	}

	invalid := []string{
		"",
		"0.0.0.0:18080",
		"192.168.1.10:18080",
		"10.0.0.5:18080",
		"8.8.8.8:18080",
		"[::]:18080",
		"[::1]:18080",
		"::1:18080",
		"[::ffff:127.0.0.1]:18080",
		"::ffff:127.0.0.1:18080",
		"localhost:18080",
		"127.0.0.1:0",
		"127.0.0.1:65536",
		"127.0.0.1:-1",
		"127.0.0.1:abc",
		"127.0.0.1:08080",
		"127.000.0.1:18080",
		"127.0.0.1",
		"127.0.0.1:18080\n      - \"0.0.0.0:80",
		"127.0.0.1:18080\" # comment",
		"127.0.0.1:18080 ",
		" 127.0.0.1:18080",
	}
	for _, addr := range invalid {
		if err := ValidateIPv4LoopbackAddr(addr); err == nil {
			t.Errorf("expected invalid/unsafe listen address %q to be rejected", addr)
		}
	}
}

func TestValidateRuntimeImageRef(t *testing.T) {
	for _, ok := range []string{
		"encrypt-platform/php-runtime:8.3-v1",
		"registry.example.com:5000/org/php:8.3@sha256:0123456789abcdef",
	} {
		if err := ValidateRuntimeImageRef(ok); err != nil {
			t.Errorf("expected valid image ref %q, got: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"",
		"image:tag\n    privileged: true",
		"image with spaces:1",
		"repo/../evil:1",
		"image:tag\"quoted",
	} {
		if err := ValidateRuntimeImageRef(bad); err == nil {
			t.Errorf("expected invalid image ref %q to be rejected", bad)
		}
	}
}

func TestValidatePHPMemoryBudget(t *testing.T) {
	cfg := Default()
	if cfg.PHPFpmMaxChildren != 3 {
		t.Fatalf("expected default php_fpm_max_children=3, got %d", cfg.PHPFpmMaxChildren)
	}
	if got := TotalContainerTmpfsMB(cfg); got != 152 {
		t.Fatalf("expected default total tmpfs ceilings=152 MB, got %d", got)
	}
	if err := ValidatePHPMemoryBudget(cfg); err != nil {
		t.Fatalf("expected default PHP-FPM + tmpfs budget (680m) to fit inside 768m, got: %v", err)
	}

	// 4 * 128M + 64M OPcache + 80M overhead + 152M tmpfs = 808M > 768M must fail.
	fourWorkers := Default()
	fourWorkers.PHPFpmMaxChildren = 4
	if err := ValidatePHPMemoryBudget(fourWorkers); err == nil {
		t.Fatal("expected 4*128M + 152M tmpfs (808m) to be rejected for 768m container limit")
	}

	// Oversized container-local tmpfs ceiling must fail.
	bigTmpfs := Default()
	bigTmpfs.TmpfsFrameworkCacheMB = 200 // 680 - 32 + 200 = 848M > 768M
	if err := ValidatePHPMemoryBudget(bigTmpfs); err == nil {
		t.Fatal("expected oversized tmpfs_framework_cache_mb to be rejected for 768m container limit")
	}

	// Old unsafe Stage A4 defaults (8 * 256M + ...) must fail.
	over := Default()
	over.PHPFpmMaxChildren = 8
	over.PHPMemoryLimitMB = 256
	over.PHPOpcacheMB = 128
	if err := ValidatePHPMemoryBudget(over); err == nil {
		t.Fatal("expected 8*256M PHP-FPM config to be rejected for 768m container limit")
	}

	scaled := Default()
	scaled.ContainerMemoryMB = 1024
	scaled.PHPFpmMaxChildren = 4
	if err := ValidatePHPMemoryBudget(scaled); err != nil {
		t.Fatalf("expected scaled 1024m config with 4 workers (808m) to pass, got: %v", err)
	}

	scaledLarge := Default()
	scaledLarge.ContainerMemoryMB = 1792
	scaledLarge.PHPFpmMaxChildren = 8
	scaledLarge.PHPMemoryLimitMB = 160
	scaledLarge.PHPOpcacheMB = 96
	if err := ValidatePHPMemoryBudget(scaledLarge); err != nil {
		t.Fatalf("expected scaled 1792m config (1608m) to pass, got: %v", err)
	}
}

func TestLoadRejectsInvalidMemoryAndTmpfsEnv(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "missing.json")

	t.Setenv("ENCRYPT_CONTAINER_MEMORY_MB", "not-a-number")
	if _, err := Load(cfgPath); err == nil {
		t.Fatal("expected Load to reject non-integer ENCRYPT_CONTAINER_MEMORY_MB")
	}
	t.Setenv("ENCRYPT_CONTAINER_MEMORY_MB", "")

	t.Setenv("ENCRYPT_TMPFS_TMP_MB", "abc")
	if _, err := Load(cfgPath); err == nil {
		t.Fatal("expected Load to reject non-integer ENCRYPT_TMPFS_TMP_MB")
	}
	t.Setenv("ENCRYPT_TMPFS_TMP_MB", "")

	t.Setenv("ENCRYPT_TMPFS_FRAMEWORK_CACHE_MB", "256")
	if _, err := Load(cfgPath); err == nil {
		t.Fatal("expected Load to reject over-budget ENCRYPT_TMPFS_FRAMEWORK_CACHE_MB=256 on 768m limit")
	}
}

func TestLoadAndSaveRejectUnsafeListenAddr(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")

	bad := Default()
	bad.ListenAddr = "0.0.0.0:18080"
	if err := Save(cfgPath, bad); err == nil {
		t.Fatal("expected Save to reject 0.0.0.0:18080")
	}

	if err := os.WriteFile(cfgPath, []byte(`{"listen_addr":"0.0.0.0:18080","runtime_image":"encrypt-platform/php-runtime:8.3-v1"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(cfgPath); err == nil {
		t.Fatal("expected Load to reject 0.0.0.0:18080")
	}
}
