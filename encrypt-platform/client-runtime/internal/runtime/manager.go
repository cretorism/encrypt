package runtime

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"encrypt-platform/client-runtime/internal/config"
)

const (
	DefaultStopTimeoutSeconds = 15
	DefaultKillTimeout        = 15 * time.Second
	DefaultDockerCmdTimeout   = 30 * time.Second
	DefaultUnmountAttempts    = 3
	DefaultUnmountRetryDelay  = 300 * time.Millisecond
)

var (
	slugPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	cpuPattern    = regexp.MustCompile(`^[0-9]+(\.[0-9]{1,2})?$`)
	trustedBinDir = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}
	// Known system Docker and containerd paths that Encrypt Platform must NEVER target.
	forbiddenDockerPaths = []string{
		"/var/run/docker.sock",
		"/run/docker.sock",
		"/var/lib/docker",
		"/var/run/containerd/containerd.sock",
		"/run/containerd/containerd.sock",
		"/var/lib/containerd",
	}
)

// CommandRunner executes external host commands (injectable for unit tests).
type CommandRunner interface {
	Run(ctx context.Context, env []string, name string, args ...string) ([]byte, error)
}

// HostProbe reads Linux kernel/host state (injectable for unit tests).
type HostProbe interface {
	ReadFile(path string) ([]byte, error)
	Lstat(path string) (os.FileInfo, error)
	KernelRelease() (string, error)
	ResolveBinary(name string) (string, error)
	EUID() int
}

type osCommandRunner struct{}

func (osCommandRunner) Run(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if env != nil {
		cmd.Env = env
	}
	return cmd.CombinedOutput()
}

type osHostProbe struct{}

func (osHostProbe) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func (osHostProbe) Lstat(path string) (os.FileInfo, error) {
	return os.Lstat(path)
}

func (osHostProbe) KernelRelease() (string, error) {
	raw, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

func (osHostProbe) ResolveBinary(name string) (string, error) {
	return ResolveTrustedBinary(name)
}

func (osHostProbe) EUID() int {
	return os.Geteuid()
}

var (
	// ActiveRunner and ActiveProbe default to real OS implementations and can be swapped in tests.
	ActiveRunner CommandRunner = osCommandRunner{}
	ActiveProbe  HostProbe     = osHostProbe{}
)

// ResolveTrustedBinary locates name strictly within fixed system directories,
// refusing arbitrary executables supplied via an untrusted inherited PATH.
func ResolveTrustedBinary(name string) (string, error) {
	if name == "" || strings.ContainsAny(name, `/\`) {
		return "", fmt.Errorf("invalid binary name: %q", name)
	}
	for _, dir := range trustedBinDir {
		candidate := filepath.Join(dir, name)
		info, err := os.Stat(candidate)
		if err != nil || info.IsDir() {
			continue
		}
		if info.Mode()&0111 != 0 {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("trusted executable %q not found in standard system directories", name)
}

func ValidateSlug(slug string) error {
	if !slugPattern.MatchString(slug) {
		return fmt.Errorf("invalid project slug: %q", slug)
	}
	return nil
}

// ValidateContainerIdentity refuses root (UID 0 / GID 0) and negative IDs.
func ValidateContainerIdentity(cfg *config.Config) error {
	if cfg.ContainerUID <= 0 || cfg.ContainerGID <= 0 {
		return fmt.Errorf("refusing root or invalid container UID:GID (%d:%d); configure non-root unprivileged IDs (default 10001:10001)", cfg.ContainerUID, cfg.ContainerGID)
	}
	return nil
}

// ValidateDockerIsolationPaths verifies socket, data-root, and docker-config paths
// are absolute, non-symlink, clean paths distinct from the host's system Docker daemon.
func ValidateDockerIsolationPaths(cfg *config.Config, requireExistingSocket bool) error {
	if cfg.DockerSocket == "" || cfg.DockerDataRoot == "" || cfg.DockerConfigDir == "" {
		return errors.New("docker_socket, docker_data_root, and docker_config_dir must all be configured")
	}
	for label, p := range map[string]string{
		"docker_socket":     cfg.DockerSocket,
		"docker_data_root":  cfg.DockerDataRoot,
		"docker_config_dir": cfg.DockerConfigDir,
	} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.Contains(p, "..") {
			return fmt.Errorf("%s must be a clean absolute path without traversal: %q", label, p)
		}
	}
	for _, forbidden := range forbiddenDockerPaths {
		if cfg.DockerSocket == forbidden || cfg.DockerDataRoot == forbidden || strings.HasPrefix(cfg.DockerDataRoot, forbidden+string(filepath.Separator)) {
			return fmt.Errorf("refusing to target system Docker path %q", forbidden)
		}
	}
	if sockInfo, err := ActiveProbe.Lstat(cfg.DockerSocket); err == nil {
		if sockInfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink docker socket at %s", cfg.DockerSocket)
		}
		if sockInfo.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("isolated docker socket path %s is not a Unix domain socket", cfg.DockerSocket)
		}
	} else if requireExistingSocket {
		return fmt.Errorf("isolated docker socket not found at %s (start isolated dockerd first): %w", cfg.DockerSocket, err)
	}
	if rootInfo, err := ActiveProbe.Lstat(cfg.DockerDataRoot); err == nil {
		if rootInfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink docker_data_root at %s", cfg.DockerDataRoot)
		}
		if !rootInfo.IsDir() {
			return fmt.Errorf("docker_data_root %s is not a directory", cfg.DockerDataRoot)
		}
	}
	return nil
}

// SanitizedDockerEnv returns a minimal allowlisted environment for Docker commands,
// stripping inherited DOCKER_CONTEXT, DOCKER_HOST, DOCKER_TLS_VERIFY, COMPOSE_*, LD_PRELOAD, etc.
func SanitizedDockerEnv(cfg *config.Config) []string {
	return []string{
		"PATH=" + strings.Join(trustedBinDir, ":"),
		"HOME=" + cfg.DockerConfigDir,
		"DOCKER_CONFIG=" + cfg.DockerConfigDir,
		"DOCKER_HOST=unix://" + cfg.DockerSocket,
		"TMPDIR=" + filepath.Join(cfg.RunRoot, "tmp"),
	}
}

func dockerBaseArgs(cfg *config.Config, subArgs ...string) []string {
	args := []string{"--host", "unix://" + cfg.DockerSocket}
	return append(args, subArgs...)
}

// VerifyDockerIsolation confirms the daemon reachable at cfg.DockerSocket actually uses
// cfg.DockerDataRoot, refusing to run commands if it unexpectedly resolves to another daemon.
func VerifyDockerIsolation(ctx context.Context, cfg *config.Config) error {
	if err := ValidateDockerIsolationPaths(cfg, true); err != nil {
		return err
	}
	dockerBin, err := ActiveProbe.ResolveBinary("docker")
	if err != nil {
		return err
	}
	cmdCtx, cancel := context.WithTimeout(ctx, DefaultDockerCmdTimeout)
	defer cancel()

	out, err := ActiveRunner.Run(cmdCtx, SanitizedDockerEnv(cfg), dockerBin, dockerBaseArgs(cfg, "info", "--format", "{{.DockerRootDir}}")...)
	if err != nil {
		return fmt.Errorf("failed verifying isolated docker daemon at %s: %s (%w)", cfg.DockerSocket, strings.TrimSpace(string(out)), err)
	}
	actualRoot := filepath.Clean(strings.TrimSpace(string(out)))
	expectedRoot := filepath.Clean(cfg.DockerDataRoot)
	if actualRoot == "" || actualRoot != expectedRoot {
		return fmt.Errorf("docker isolation check failed: daemon at %s reported root %q, expected %q", cfg.DockerSocket, actualRoot, expectedRoot)
	}
	return nil
}

// CheckPortAvailable ensures the listen address is a canonical IPv4 loopback address and not already bound.
func CheckPortAvailable(listenAddr string) error {
	if err := config.ValidateIPv4LoopbackAddr(listenAddr); err != nil {
		return err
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

func ComposeProjectName(slug string) string {
	return "encp_" + slug
}

func EnsureDataDirs(cfg *config.Config, slug string) error {
	if err := ValidateSlug(slug); err != nil {
		return err
	}
	if err := ValidateContainerIdentity(cfg); err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.DockerConfigDir, 0700); err != nil {
		return fmt.Errorf("failed creating docker config dir %s: %w", cfg.DockerConfigDir, err)
	}
	if err := os.MkdirAll(filepath.Join(cfg.RunRoot, "tmp"), 0700); err != nil {
		return fmt.Errorf("failed creating runtime tmp dir: %w", err)
	}
	base := AppDataPath(cfg, slug)
	for _, sub := range []string{"storage/app", "storage/logs"} {
		dir := filepath.Join(base, sub)
		if err := os.MkdirAll(dir, 0750); err != nil {
			return err
		}
		if ActiveProbe.EUID() == 0 {
			if err := os.Chown(dir, cfg.ContainerUID, cfg.ContainerGID); err != nil {
				return fmt.Errorf("failed setting ownership on %s to %d:%d: %w", dir, cfg.ContainerUID, cfg.ContainerGID, err)
			}
		}
	}
	envPath := filepath.Join(base, ".env")
	if _, err := os.Stat(envPath); os.IsNotExist(err) {
		template := "# Client-specific runtime environment (edit before production traffic)\nAPP_ENV=production\nAPP_DEBUG=false\n"
		if err := os.WriteFile(envPath, []byte(template), 0640); err != nil {
			return err
		}
		if ActiveProbe.EUID() == 0 {
			if err := os.Chown(envPath, 0, cfg.ContainerGID); err != nil {
				return fmt.Errorf("failed setting group ownership on %s: %w", envPath, err)
			}
		}
	}
	return nil
}

// ChownTreeForContainer sets ownership on extracted tmpfs app files so the non-root container can read them.
func ChownTreeForContainer(root string, uid, gid int) error {
	if ActiveProbe.EUID() != 0 {
		return nil
	}
	return filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return os.Lchown(p, uid, gid)
		}
		return os.Chown(p, uid, gid)
	})
}

// ReadMemAvailableMB parses MemAvailable from /proc/meminfo.
func ReadMemAvailableMB() (int, error) {
	raw, err := ActiveProbe.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, fmt.Errorf("failed reading /proc/meminfo: %w", err)
	}
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "MemAvailable:") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				break
			}
			kb, err := strconv.ParseInt(fields[1], 10, 64)
			if err != nil {
				return 0, fmt.Errorf("invalid MemAvailable value: %w", err)
			}
			return int(kb / 1024), nil
		}
	}
	return 0, errors.New("MemAvailable field not found in /proc/meminfo")
}

// CheckMemoryAvailable refuses extraction when host RAM headroom would drop below minFreeMB.
func CheckMemoryAvailable(requiredMB, minFreeMB int) (int, error) {
	if requiredMB < 0 || minFreeMB < 0 {
		return 0, errors.New("memory requirements must be non-negative")
	}
	availMB, err := ReadMemAvailableMB()
	if err != nil {
		return 0, err
	}
	needed := requiredMB + minFreeMB
	if availMB < needed {
		return availMB, fmt.Errorf("insufficient available RAM: %d MB available, need at least %d MB (%d MB tmpfs + %d MB safety floor)", availMB, needed, requiredMB, minFreeMB)
	}
	return availMB, nil
}

// DetectActiveSwap parses /proc/swaps and returns active swap device/file paths.
func DetectActiveSwap() ([]string, error) {
	raw, err := ActiveProbe.ReadFile("/proc/swaps")
	if err != nil {
		return nil, fmt.Errorf("failed reading /proc/swaps: %w", err)
	}
	var swaps []string
	lines := strings.Split(string(raw), "\n")
	for i, line := range lines {
		if i == 0 {
			continue // header
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) > 0 {
			swaps = append(swaps, fields[0])
		}
	}
	return swaps, nil
}

// SupportsTmpfsNoSwap returns true on Linux kernels >= 6.4 (where tmpfs noswap is supported).
func SupportsTmpfsNoSwap() bool {
	rel, err := ActiveProbe.KernelRelease()
	if err != nil {
		return false
	}
	return kernelSupportsNoSwap(rel)
}

func kernelSupportsNoSwap(release string) bool {
	parts := strings.Split(release, ".")
	if len(parts) < 2 {
		return false
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return false
	}
	minorStr := parts[1]
	for i, ch := range minorStr {
		if ch < '0' || ch > '9' {
			minorStr = minorStr[:i]
			break
		}
	}
	minor, err := strconv.Atoi(minorStr)
	if err != nil {
		return false
	}
	return major > 6 || (major == 6 && minor >= 4)
}

// TmpfsMountOptions configures bounded tmpfs mounting and swap safeguards.
type TmpfsMountOptions struct {
	SizeMB        int
	UID           int
	GID           int
	MinFreeMB     int
	RequireNoSwap bool
}

// TmpfsMountResult describes warnings or protections applied when mounting tmpfs.
type TmpfsMountResult struct {
	NoSwapEnabled bool
	AvailableMB   int
	ActiveSwaps   []string
	Warnings      []string
}

// MountTmpfs preserves backward-compatible call signature using safe defaults.
func MountTmpfs(mountDir string, sizeMB int) error {
	_, err := MountTmpfsWithOptions(mountDir, TmpfsMountOptions{
		SizeMB:    sizeMB,
		UID:       config.DefaultContainerUID,
		GID:       config.DefaultContainerGID,
		MinFreeMB: config.DefaultMinAvailMemMB,
	})
	return err
}

// MountTmpfsWithOptions validates available memory, checks swap exposure,
// probes kernel noswap support, and mounts a bounded RAM-backed tmpfs.
func MountTmpfsWithOptions(mountDir string, opts TmpfsMountOptions) (TmpfsMountResult, error) {
	var res TmpfsMountResult
	if !filepath.IsAbs(mountDir) || filepath.Clean(mountDir) != mountDir || strings.Contains(mountDir, "..") {
		return res, fmt.Errorf("invalid tmpfs mount path: %q", mountDir)
	}
	if opts.SizeMB < 64 {
		opts.SizeMB = 64
	}
	if opts.UID <= 0 || opts.GID <= 0 {
		return res, fmt.Errorf("refusing root or invalid tmpfs UID:GID (%d:%d)", opts.UID, opts.GID)
	}
	if mounted, err := IsMounted(mountDir); err != nil {
		return res, fmt.Errorf("failed checking mount state of %s: %w", mountDir, err)
	} else if mounted {
		return res, fmt.Errorf("refusing to mount over already-mounted tmpfs at %s; run cleanup/stop first", mountDir)
	}

	availMB, err := CheckMemoryAvailable(opts.SizeMB, opts.MinFreeMB)
	if err != nil {
		return res, err
	}
	res.AvailableMB = availMB

	swaps, swapErr := DetectActiveSwap()
	if swapErr == nil {
		res.ActiveSwaps = swaps
	} else {
		res.Warnings = append(res.Warnings, fmt.Sprintf("unable to inspect /proc/swaps: %v", swapErr))
	}

	noSwapSupported := SupportsTmpfsNoSwap()
	if len(swaps) > 0 && !noSwapSupported {
		msg := fmt.Sprintf("active swap detected (%s) and kernel does not support tmpfs noswap (<6.4); decrypted tmpfs pages may swap to disk under pressure", strings.Join(swaps, ", "))
		if opts.RequireNoSwap {
			return res, errors.New(msg + " (require_no_swap=true)")
		}
		res.Warnings = append(res.Warnings, msg)
	}

	if err := os.MkdirAll(mountDir, 0750); err != nil {
		return res, err
	}
	mountBin, err := ActiveProbe.ResolveBinary("mount")
	if err != nil {
		return res, err
	}

	baseOpts := fmt.Sprintf("size=%dm,mode=0750,uid=%d,gid=%d,nosuid,nodev", opts.SizeMB, opts.UID, opts.GID)
	attemptOpts := baseOpts
	triedNoSwap := false
	if noSwapSupported {
		attemptOpts = baseOpts + ",noswap"
		triedNoSwap = true
	}

	ctx, cancel := context.WithTimeout(context.Background(), DefaultDockerCmdTimeout)
	defer cancel()
	out, err := ActiveRunner.Run(ctx, []string{"PATH=" + strings.Join(trustedBinDir, ":")}, mountBin, "-t", "tmpfs", "-o", attemptOpts, "tmpfs", mountDir)
	if err != nil && triedNoSwap && !opts.RequireNoSwap {
		outStr := strings.ToLower(string(out))
		if strings.Contains(outStr, "noswap") || strings.Contains(outStr, "bad option") || strings.Contains(outStr, "invalid argument") {
			res.Warnings = append(res.Warnings, "tmpfs noswap option was rejected by kernel; falling back without noswap")
			out, err = ActiveRunner.Run(ctx, []string{"PATH=" + strings.Join(trustedBinDir, ":")}, mountBin, "-t", "tmpfs", "-o", baseOpts, "tmpfs", mountDir)
			triedNoSwap = false
		}
	}
	if err != nil {
		return res, fmt.Errorf("failed to mount tmpfs at %s: %s (%w)", mountDir, strings.TrimSpace(string(out)), err)
	}
	res.NoSwapEnabled = triedNoSwap
	if !res.NoSwapEnabled && len(swaps) > 0 && opts.RequireNoSwap {
		_ = UnmountAndWipe(mountDir)
		return res, errors.New("refusing to continue with active swap when tmpfs noswap is unavailable")
	}
	return res, nil
}

// IsMounted checks /proc/mounts to verify whether target is an active mountpoint.
func IsMounted(target string) (bool, error) {
	cleanTarget := filepath.Clean(target)
	raw, err := ActiveProbe.ReadFile("/proc/mounts")
	if err != nil {
		return false, fmt.Errorf("failed reading /proc/mounts: %w", err)
	}
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		mountPoint := unescapeProcMountPath(fields[1])
		if filepath.Clean(mountPoint) == cleanTarget {
			return true, nil
		}
	}
	return false, scanner.Err()
}

func unescapeProcMountPath(p string) string {
	r := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	return r.Replace(p)
}

// UnmountAndWipe verifies mount state, unmounts tmpfs, verifies the mount is gone,
// and only then removes the empty directory. Never calls os.RemoveAll on a mounted path.
func UnmountAndWipe(mountDir string) error {
	cleanDir := filepath.Clean(mountDir)
	if !filepath.IsAbs(cleanDir) || cleanDir == "/" {
		return fmt.Errorf("refusing to wipe invalid mount directory: %q", mountDir)
	}

	mounted, err := IsMounted(cleanDir)
	if err != nil {
		return fmt.Errorf("cannot verify mount state for %s (refusing removal): %w", cleanDir, err)
	}

	if mounted {
		umountBin, err := ActiveProbe.ResolveBinary("umount")
		if err != nil {
			return fmt.Errorf("cannot unmount %s: %w", cleanDir, err)
		}
		var lastErr error
		var lastOut string
		for attempt := 0; attempt < DefaultUnmountAttempts; attempt++ {
			ctx, cancel := context.WithTimeout(context.Background(), DefaultDockerCmdTimeout)
			out, runErr := ActiveRunner.Run(ctx, []string{"PATH=" + strings.Join(trustedBinDir, ":")}, umountBin, cleanDir)
			cancel()
			if runErr == nil {
				lastErr = nil
				break
			}
			lastErr = runErr
			lastOut = strings.TrimSpace(string(out))
			if attempt < DefaultUnmountAttempts-1 {
				time.Sleep(DefaultUnmountRetryDelay)
			}
		}
		if lastErr != nil {
			return fmt.Errorf("failed to unmount tmpfs at %s: %s (%w)", cleanDir, lastOut, lastErr)
		}

		stillMounted, verifyErr := IsMounted(cleanDir)
		if verifyErr != nil {
			return fmt.Errorf("unmount ran for %s, but post-unmount verification failed: %w", cleanDir, verifyErr)
		}
		if stillMounted {
			return fmt.Errorf("tmpfs mount at %s is still present after unmount; refusing directory removal", cleanDir)
		}
	}

	if err := os.RemoveAll(cleanDir); err != nil {
		return fmt.Errorf("unmounted %s, but failed removing directory: %w", cleanDir, err)
	}
	return nil
}

// WriteIsolatedCompose emits a hardened non-root compose file strictly bound to IPv4 loopback.
func WriteIsolatedCompose(cfg *config.Config, slug string, listenAddr string) (string, error) {
	if err := ValidateSlug(slug); err != nil {
		return "", err
	}
	if err := ValidateContainerIdentity(cfg); err != nil {
		return "", err
	}
	if err := ValidateDockerIsolationPaths(cfg, false); err != nil {
		return "", err
	}
	if err := config.ValidateIPv4LoopbackAddr(listenAddr); err != nil {
		return "", err
	}
	if err := config.ValidateRuntimeImageRef(cfg.RuntimeImage); err != nil {
		return "", err
	}
	if err := config.ValidatePHPMemoryBudget(cfg); err != nil {
		return "", err
	}
	cpus := strings.TrimSpace(cfg.ContainerCPUs)
	if !cpuPattern.MatchString(cpus) {
		return "", fmt.Errorf("invalid container_cpus value: %q", cfg.ContainerCPUs)
	}
	memMB := cfg.ContainerMemoryMB
	if memMB < 128 {
		memMB = config.DefaultContainerMemMB
	}
	phpWorkers := cfg.PHPFpmMaxChildren
	if phpWorkers == 0 {
		phpWorkers = config.DefaultPHPFpmMaxChildren
	}
	phpMemMB := cfg.PHPMemoryLimitMB
	if phpMemMB == 0 {
		phpMemMB = config.DefaultPHPMemoryLimitMB
	}
	phpOpcacheMB := cfg.PHPOpcacheMB
	if phpOpcacheMB == 0 {
		phpOpcacheMB = config.DefaultPHPOpcacheMB
	}
	tmpMB, runMB, bootstrapMB, cacheMB, sessionsMB, viewsMB := config.ContainerTmpfsCeilings(cfg)
	tmpfsTotalMB := tmpMB + runMB + bootstrapMB + cacheMB + sessionsMB + viewsMB
	appDir := AppTmpfsPath(cfg, slug)
	dataDir := AppDataPath(cfg, slug)
	composePath := ComposeFilePath(cfg, slug)
	uid := cfg.ContainerUID
	gid := cfg.ContainerGID

	yaml := fmt.Sprintf(`name: %s

services:
  app:
    image: %s
    user: "%d:%d"
    restart: "no"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 256
    ulimits:
      core: 0
    environment:
      ENCRYPT_PHP_FPM_MAX_CHILDREN: "%d"
      ENCRYPT_PHP_MEMORY_LIMIT_MB: "%d"
      ENCRYPT_PHP_OPCACHE_MB: "%d"
      ENCRYPT_CONTAINER_MEMORY_MB: "%d"
      ENCRYPT_CONTAINER_TMPFS_TOTAL_MB: "%d"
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
      - /tmp:size=%dm,mode=1770,uid=%d,gid=%d,nosuid,nodev,noexec
      - /run:size=%dm,mode=0750,uid=%d,gid=%d,nosuid,nodev,noexec
      - /var/www/app/bootstrap/cache:size=%dm,mode=0750,uid=%d,gid=%d,nosuid,nodev,noexec
      - /var/www/app/storage/framework/cache:size=%dm,mode=0750,uid=%d,gid=%d,nosuid,nodev,noexec
      - /var/www/app/storage/framework/sessions:size=%dm,mode=0750,uid=%d,gid=%d,nosuid,nodev,noexec
      - /var/www/app/storage/framework/views:size=%dm,mode=0750,uid=%d,gid=%d,nosuid,nodev,noexec
    mem_limit: %dm
    memswap_limit: %dm
    cpus: "%s"
    healthcheck:
      test: ["CMD", "curl", "-fsS", "http://127.0.0.1:8081/healthz"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 15s
`, ComposeProjectName(slug), cfg.RuntimeImage, uid, gid,
		phpWorkers, phpMemMB, phpOpcacheMB, memMB, tmpfsTotalMB,
		listenAddr, appDir, dataDir, dataDir, dataDir,
		tmpMB, uid, gid,
		runMB, uid, gid,
		bootstrapMB, uid, gid,
		cacheMB, uid, gid,
		sessionsMB, uid, gid,
		viewsMB, uid, gid,
		memMB, memMB, cpus)

	if err := os.MkdirAll(filepath.Dir(composePath), 0700); err != nil {
		return "", err
	}
	if err := os.WriteFile(composePath, []byte(yaml), 0600); err != nil {
		return "", err
	}
	return composePath, nil
}

// StartContainer verifies isolation and starts the runtime container strictly via cfg.DockerSocket.
func StartContainer(cfg *config.Config, slug string) error {
	if err := ValidateSlug(slug); err != nil {
		return err
	}
	if err := ValidateContainerIdentity(cfg); err != nil {
		return err
	}
	ctx := context.Background()
	if err := VerifyDockerIsolation(ctx, cfg); err != nil {
		return err
	}
	dockerBin, err := ActiveProbe.ResolveBinary("docker")
	if err != nil {
		return err
	}
	composePath := ComposeFilePath(cfg, slug)
	cmdCtx, cancel := context.WithTimeout(ctx, DefaultDockerCmdTimeout)
	defer cancel()

	out, err := ActiveRunner.Run(cmdCtx, SanitizedDockerEnv(cfg), dockerBin, dockerBaseArgs(cfg, "compose", "-f", composePath, "up", "-d")...)
	if err != nil {
		return fmt.Errorf("failed starting isolated container: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	return nil
}

// ListRunningContainers returns IDs of currently running containers belonging to encp_<slug>.
func ListRunningContainers(ctx context.Context, cfg *config.Config, slug string) ([]string, error) {
	dockerBin, err := ActiveProbe.ResolveBinary("docker")
	if err != nil {
		return nil, err
	}
	cmdCtx, cancel := context.WithTimeout(ctx, DefaultDockerCmdTimeout)
	defer cancel()

	out, err := ActiveRunner.Run(
		cmdCtx,
		SanitizedDockerEnv(cfg),
		dockerBin,
		dockerBaseArgs(cfg, "ps", "-q", "--filter", "label=com.docker.compose.project="+ComposeProjectName(slug))...,
	)
	if err != nil {
		return nil, fmt.Errorf("failed verifying container state for %s: %s (%w)", slug, strings.TrimSpace(string(out)), err)
	}
	var ids []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		id := strings.TrimSpace(line)
		if id != "" {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// StopContainer stops the isolated deployment container, verifies it is no longer running,
// force-kills if necessary with a bounded timeout, and fails closed if still running.
func StopContainer(cfg *config.Config, slug string) error {
	if err := ValidateSlug(slug); err != nil {
		return err
	}
	ctx := context.Background()
	if err := VerifyDockerIsolation(ctx, cfg); err != nil {
		return err
	}
	dockerBin, err := ActiveProbe.ResolveBinary("docker")
	if err != nil {
		return err
	}
	env := SanitizedDockerEnv(cfg)
	composePath := ComposeFilePath(cfg, slug)

	var downErr error
	if _, statErr := ActiveProbe.Lstat(composePath); statErr == nil {
		cmdCtx, cancel := context.WithTimeout(ctx, time.Duration(DefaultStopTimeoutSeconds+15)*time.Second)
		out, runErr := ActiveRunner.Run(
			cmdCtx,
			env,
			dockerBin,
			dockerBaseArgs(cfg, "compose", "-f", composePath, "down", "--remove-orphans", "--timeout", strconv.Itoa(DefaultStopTimeoutSeconds))...,
		)
		cancel()
		if runErr != nil {
			downErr = fmt.Errorf("docker compose down failed: %s (%w)", strings.TrimSpace(string(out)), runErr)
		}
	}

	running, checkErr := ListRunningContainers(ctx, cfg, slug)
	if checkErr != nil {
		if downErr != nil {
			return fmt.Errorf("%w; also %v", downErr, checkErr)
		}
		return checkErr
	}

	if len(running) > 0 {
		killCtx, cancel := context.WithTimeout(ctx, DefaultKillTimeout)
		killArgs := dockerBaseArgs(cfg, append([]string{"kill"}, running...)...)
		killOut, killErr := ActiveRunner.Run(killCtx, env, dockerBin, killArgs...)
		cancel()
		if killErr != nil {
			return fmt.Errorf("failed force-killing still-running container(s) %v for %s: %s (%w)", running, slug, strings.TrimSpace(string(killOut)), killErr)
		}

		rmCtx, rmCancel := context.WithTimeout(ctx, DefaultKillTimeout)
		rmArgs := dockerBaseArgs(cfg, append([]string{"rm", "-f"}, running...)...)
		_, _ = ActiveRunner.Run(rmCtx, env, dockerBin, rmArgs...)
		rmCancel()

		stillRunning, verifyErr := ListRunningContainers(ctx, cfg, slug)
		if verifyErr != nil {
			return fmt.Errorf("force-kill issued for %s, but post-kill verification failed: %w", slug, verifyErr)
		}
		if len(stillRunning) > 0 {
			return fmt.Errorf("container(s) %v for %s are still running after stop and force-kill", stillRunning, slug)
		}
	}

	if downErr != nil {
		// Compose down reported an error, yet we verified zero running containers remain.
		return fmt.Errorf("no running containers remain for %s, but compose down reported an error (keeping state for retry): %w", slug, downErr)
	}
	return nil
}

// ShutdownDeployment executes the full fail-closed teardown sequence:
// 1. Stop and verify zero containers remain running.
// 2. Unmount and verify tmpfs mount is gone (never calls RemoveAll if mounted).
// 3. Clean up compose file only after container stop and unmount are both verified.
func ShutdownDeployment(cfg *config.Config, slug string) error {
	if err := ValidateSlug(slug); err != nil {
		return err
	}
	if err := StopContainer(cfg, slug); err != nil {
		return fmt.Errorf("shutdown halted before unmount because container stop was not verified: %w", err)
	}
	appDir := AppTmpfsPath(cfg, slug)
	if err := UnmountAndWipe(appDir); err != nil {
		return fmt.Errorf("container stopped for %s, but tmpfs cleanup failed (state preserved for retry): %w", slug, err)
	}
	composePath := ComposeFilePath(cfg, slug)
	if err := os.Remove(composePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("container stopped and tmpfs removed for %s, but failed removing compose file %s: %w", slug, composePath, err)
	}
	return nil
}

// CheckContainerRuntimeHealth verifies the container's internal application-independent
// runtime healthcheck (Nginx + PHP-FPM on loopback 127.0.0.1:8081/healthz) reports "healthy".
func CheckContainerRuntimeHealth(ctx context.Context, cfg *config.Config, slug string) error {
	if err := ValidateSlug(slug); err != nil {
		return err
	}
	if err := VerifyDockerIsolation(ctx, cfg); err != nil {
		return err
	}
	ids, err := ListRunningContainers(ctx, cfg, slug)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		return fmt.Errorf("no running container found for %s", slug)
	}
	dockerBin, err := ActiveProbe.ResolveBinary("docker")
	if err != nil {
		return err
	}
	for _, id := range ids {
		cmdCtx, cancel := context.WithTimeout(ctx, DefaultDockerCmdTimeout)
		out, inspectErr := ActiveRunner.Run(cmdCtx, SanitizedDockerEnv(cfg), dockerBin, dockerBaseArgs(cfg, "inspect", "--format", "{{if .State.Health}}{{.State.Health.Status}}{{else}}missing{{end}}", id)...)
		cancel()
		if inspectErr != nil {
			return fmt.Errorf("failed inspecting runtime health for container %s: %s (%w)", id, strings.TrimSpace(string(out)), inspectErr)
		}
		status := strings.TrimSpace(string(out))
		if status != "healthy" {
			return fmt.Errorf("container %s runtime health is %q (expected \"healthy\")", id, status)
		}
	}
	return nil
}

// CheckHealth performs an optional application-level HTTP healthcheck against an
// IPv4 loopback address and explicit route path (such as /up).
// Call CheckContainerRuntimeHealth for application-independent Nginx + PHP-FPM health.
func CheckHealth(listenAddr, healthPath string) error {
	if err := config.ValidateIPv4LoopbackAddr(listenAddr); err != nil {
		return err
	}
	if healthPath == "" {
		return errors.New("application healthcheck path must not be empty (use CheckContainerRuntimeHealth for runtime-only health)")
	}
	for _, r := range healthPath {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("healthcheck path contains control characters: %q", healthPath)
		}
	}
	if strings.ContainsAny(healthPath, " \t\\#") {
		return fmt.Errorf("healthcheck path contains disallowed characters: %q", healthPath)
	}
	if !strings.HasPrefix(healthPath, "/") {
		healthPath = "/" + healthPath
	}
	if strings.HasPrefix(healthPath, "//") {
		return fmt.Errorf("invalid healthcheck path: %q", healthPath)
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
