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
	if err := ValidatePHPMemoryBudget(cfg); err != nil {
		t.Fatalf("expected default PHP-FPM memory budget to fit inside 768m, got: %v", err)
	}

	// Old unsafe Stage A4 defaults (8 * 256M + 128M OPcache + 80M overhead = 2256M > 768M) must fail.
	over := Default()
	over.PHPFpmMaxChildren = 8
	over.PHPMemoryLimitMB = 256
	over.PHPOpcacheMB = 128
	if err := ValidatePHPMemoryBudget(over); err == nil {
		t.Fatal("expected 8*256M PHP-FPM config to be rejected for 768m container limit")
	}

	scaled := Default()
	scaled.ContainerMemoryMB = 1536
	scaled.PHPFpmMaxChildren = 8
	scaled.PHPMemoryLimitMB = 160
	scaled.PHPOpcacheMB = 96
	if err := ValidatePHPMemoryBudget(scaled); err != nil {
		t.Fatalf("expected scaled config to pass, got: %v", err)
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
