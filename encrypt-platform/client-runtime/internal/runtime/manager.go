package runtime

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"encrypt-platform/client-runtime/internal/config"
)

var slugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

func ValidateSlug(slug string) error {
	if !slugPattern.MatchString(slug) {
		return fmt.Errorf("invalid project slug: %q", slug)
	}
	return nil
}

// CheckPortAvailable ensures 127.0.0.1:18080 is loopback-only and not already bound.
func CheckPortAvailable(listenAddr string) error {
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", listenAddr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("refusing non-loopback listen address %q (must bind 127.0.0.1:18080)", listenAddr)
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("port conflict on %s: %w", listenAddr, err)
	}
	return ln.Close()
}

func AppTmpfsPath(cfg *config.Config, slug string) string {
	return filepath.Join(cfg.RunRoot, "apps", slug, "app")
}

func AppDataPath(cfg *config.Config, slug string) string {
	return filepath.Join(cfg.DataRoot, slug)
}

func ComposeFilePath(cfg *config.Config, slug string) string {
	return filepath.Join(cfg.RunRoot, "apps", slug, "compose.yml")
}

func EnsureDataDirs(cfg *config.Config, slug string) error {
	if err := ValidateSlug(slug); err != nil {
		return err
	}
	base := AppDataPath(cfg, slug)
	for _, sub := range []string{"storage/app", "storage/logs"} {
		if err := os.MkdirAll(filepath.Join(base, sub), 0775); err != nil {
			return err
		}
	}
	envPath := filepath.Join(base, ".env")
	if _, err := os.Stat(envPath); os.IsNotExist(err) {
		template := "# Client-specific runtime environment (edit before production traffic)\nAPP_ENV=production\nAPP_DEBUG=false\n"
		if err := os.WriteFile(envPath, []byte(template), 0600); err != nil {
			return err
		}
	}
	return nil
}

// MountTmpfs mounts a bounded RAM-backed tmpfs workspace (root on Linux).
func MountTmpfs(mountDir string, sizeMB int) error {
	if sizeMB < 64 {
		sizeMB = 64
	}
	if err := os.MkdirAll(mountDir, 0700); err != nil {
		return err
	}
	opts := fmt.Sprintf("size=%dm,mode=0700,nosuid,nodev", sizeMB)
	cmd := exec.Command("mount", "-t", "tmpfs", "-o", opts, "tmpfs", mountDir)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("failed to mount tmpfs at %s: %s (%w)", mountDir, strings.TrimSpace(string(out)), err)
	}
	return nil
}

// UnmountAndWipe gracefully unmounts the RAM tmpfs and cleans the directory.
func UnmountAndWipe(mountDir string) error {
	_ = exec.Command("umount", mountDir).Run()
	return os.RemoveAll(mountDir)
}

// WriteIsolatedCompose emits the compose file strictly bound to 127.0.0.1:18080.
func WriteIsolatedCompose(cfg *config.Config, slug string, listenAddr string) (string, error) {
	if err := ValidateSlug(slug); err != nil {
		return "", err
	}
	appDir := AppTmpfsPath(cfg, slug)
	dataDir := AppDataPath(cfg, slug)
	composePath := ComposeFilePath(cfg, slug)

	yaml := fmt.Sprintf(`name: encp_%s

services:
  app:
    image: %s
    restart: unless-stopped
    read_only: true
    security_opt:
      - no-new-privileges:true
    ports:
      - "%s:8080"
    volumes:
      - type: bind
        source: %s
        target: /var/www/app
        read_only: true
      - type: bind
        source: %s/storage/app
        target: /var/www/app/storage/app
      - type: bind
        source: %s/storage/logs
        target: /var/www/app/storage/logs
      - type: bind
        source: %s/.env
        target: /var/www/app/.env
        read_only: true
    tmpfs:
      - /tmp:size=64m,mode=1777
      - /run:size=16m
      - /var/www/app/bootstrap/cache:size=32m
      - /var/www/app/storage/framework/cache:size=64m
      - /var/www/app/storage/framework/sessions:size=32m
      - /var/www/app/storage/framework/views:size=64m
    mem_limit: 1024m
    cpus: "1.5"
`, slug, cfg.RuntimeImage, listenAddr, appDir, dataDir, dataDir, dataDir)

	if err := os.MkdirAll(filepath.Dir(composePath), 0700); err != nil {
		return "", err
	}
	if err := os.WriteFile(composePath, []byte(yaml), 0600); err != nil {
		return "", err
	}
	return composePath, nil
}

// StartContainer starts the isolated runtime container strictly via cfg.DockerSocket.
func StartContainer(cfg *config.Config, slug string) error {
	if _, err := os.Stat(cfg.DockerSocket); err != nil {
		return fmt.Errorf("isolated docker socket not found at %s (start isolated dockerd first)", cfg.DockerSocket)
	}
	composePath := ComposeFilePath(cfg, slug)
	cmd := exec.Command("docker", "compose", "-f", composePath, "up", "-d")
	cmd.Env = append(os.Environ(), "DOCKER_HOST=unix://"+cfg.DockerSocket)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("failed starting isolated container: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	return nil
}

// StopContainer stops only the isolated project container using cfg.DockerSocket.
func StopContainer(cfg *config.Config, slug string) error {
	if err := ValidateSlug(slug); err != nil {
		return err
	}
	composePath := ComposeFilePath(cfg, slug)
	if _, err := os.Stat(composePath); err != nil {
		return nil
	}
	cmd := exec.Command("docker", "compose", "-f", composePath, "down", "--remove-orphans")
	cmd.Env = append(os.Environ(), "DOCKER_HOST=unix://"+cfg.DockerSocket)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("failed stopping isolated container: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func CheckHealth(listenAddr, healthPath string) error {
	if healthPath == "" {
		healthPath = "/up"
	}
	if !strings.HasPrefix(healthPath, "/") {
		healthPath = "/" + healthPath
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("http://" + listenAddr + healthPath)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("healthcheck returned HTTP %d", resp.StatusCode)
	}
	return nil
}
