package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultConfigPath               = "/etc/encrypt-platform/config.json"
	DefaultTrustPath                = "/etc/encrypt-platform/trust.json"
	DefaultIdentityDir              = "/etc/encrypt-platform/identity"
	DefaultRunRoot                  = "/run/encrypt-platform"
	DefaultDataRoot                 = "/var/lib/encrypt-platform/data"
	DefaultLeaseDir                 = "/var/lib/encrypt-platform/leases"
	DefaultStateDir                 = "/var/lib/encrypt-platform/state"
	DefaultArtifactDir              = "/var/lib/encrypt-platform/artifacts"
	DefaultDockerSocket             = "/run/encrypt-platform/docker.sock"
	DefaultDockerRoot               = "/var/lib/encrypt-platform/dockerd"
	DefaultDockerConfigDir          = "/run/encrypt-platform/docker-config"
	DefaultDockerAddressPoolBase    = "10.244.0.0/16"
	DefaultDockerAddressPoolSize    = 24
	DefaultContainerdSocket         = "/run/encrypt-platform/containerd.sock"
	DefaultContainerdRoot           = "/var/lib/encrypt-platform/containerd"
	DefaultContainerdState          = "/run/encrypt-platform/containerd-state"
	DefaultListenAddr               = "127.0.0.1:18080"
	DefaultMinAvailMemMB            = 512
	DefaultContainerMemMB           = 768
	DefaultContainerCPUs            = "1.5"
	DefaultContainerUID             = 10001
	DefaultContainerGID             = 10001
	DefaultPHPFpmMaxChildren        = 3
	DefaultPHPMemoryLimitMB         = 128
	DefaultPHPOpcacheMB             = 64
	DefaultPHPRuntimeOverheadMB     = 80
	DefaultTmpfsTmpMB               = 48
	DefaultTmpfsRunMB               = 8
	DefaultTmpfsBootstrapCacheMB    = 16
	DefaultTmpfsFrameworkCacheMB    = 32
	DefaultTmpfsFrameworkSessionsMB = 16
	DefaultTmpfsFrameworkViewsMB    = 32
)

var (
	strictDigitsPattern = regexp.MustCompile(`^[1-9][0-9]*$`)
	strictIPv4Pattern   = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){3}$`)
	imageRefPattern     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/:@-]{0,254}$`)
)

type Config struct {
	ServerURL                string `json:"server_url"`
	ListenAddr               string `json:"listen_addr"`
	MaxTmpfsMB               int    `json:"max_tmpfs_mb"`
	MinAvailableMemoryMB     int    `json:"min_available_memory_mb,omitempty"`
	ContainerMemoryMB        int    `json:"container_memory_mb,omitempty"`
	ContainerCPUs            string `json:"container_cpus,omitempty"`
	ContainerUID             int    `json:"container_uid,omitempty"`
	ContainerGID             int    `json:"container_gid,omitempty"`
	PHPFpmMaxChildren        int    `json:"php_fpm_max_children,omitempty"`
	PHPMemoryLimitMB         int    `json:"php_memory_limit_mb,omitempty"`
	PHPOpcacheMB             int    `json:"php_opcache_mb,omitempty"`
	TmpfsTmpMB               int    `json:"tmpfs_tmp_mb,omitempty"`
	TmpfsRunMB               int    `json:"tmpfs_run_mb,omitempty"`
	TmpfsBootstrapCacheMB    int    `json:"tmpfs_bootstrap_cache_mb,omitempty"`
	TmpfsFrameworkCacheMB    int    `json:"tmpfs_framework_cache_mb,omitempty"`
	TmpfsFrameworkSessionsMB int    `json:"tmpfs_framework_sessions_mb,omitempty"`
	TmpfsFrameworkViewsMB    int    `json:"tmpfs_framework_views_mb,omitempty"`
	RequireNoSwap            bool   `json:"require_no_swap,omitempty"`
	DockerSocket             string `json:"docker_socket"`
	DockerDataRoot           string `json:"docker_data_root"`
	DockerConfigDir          string `json:"docker_config_dir,omitempty"`
	DockerAddressPoolBase    string `json:"docker_address_pool_base,omitempty"`
	DockerAddressPoolSize    int    `json:"docker_address_pool_size,omitempty"`
	ContainerdSocket         string `json:"containerd_socket,omitempty"`
	ContainerdRoot           string `json:"containerd_root,omitempty"`
	ContainerdState          string `json:"containerd_state,omitempty"`
	RuntimeImage             string `json:"runtime_image"`
	DataRoot                 string `json:"data_root"`
	RunRoot                  string `json:"run_root"`
	IdentityDir              string `json:"identity_dir"`
	TrustPath                string `json:"trust_path"`
	LeaseDir                 string `json:"lease_dir"`
	StateDir                 string `json:"state_dir"`
	ArtifactDir              string `json:"artifact_dir"`
	HeartbeatInterval        string `json:"heartbeat_interval"`
	RenewCheckInterval       string `json:"renew_check_interval"`
	AllowInsecureHTTP        bool   `json:"allow_insecure_http,omitempty"`
}

func Default() *Config {
	return &Config{
		ListenAddr:               DefaultListenAddr,
		MaxTmpfsMB:               512,
		MinAvailableMemoryMB:     DefaultMinAvailMemMB,
		ContainerMemoryMB:        DefaultContainerMemMB,
		ContainerCPUs:            DefaultContainerCPUs,
		ContainerUID:             DefaultContainerUID,
		ContainerGID:             DefaultContainerGID,
		PHPFpmMaxChildren:        DefaultPHPFpmMaxChildren,
		PHPMemoryLimitMB:         DefaultPHPMemoryLimitMB,
		PHPOpcacheMB:             DefaultPHPOpcacheMB,
		TmpfsTmpMB:               DefaultTmpfsTmpMB,
		TmpfsRunMB:               DefaultTmpfsRunMB,
		TmpfsBootstrapCacheMB:    DefaultTmpfsBootstrapCacheMB,
		TmpfsFrameworkCacheMB:    DefaultTmpfsFrameworkCacheMB,
		TmpfsFrameworkSessionsMB: DefaultTmpfsFrameworkSessionsMB,
		TmpfsFrameworkViewsMB:    DefaultTmpfsFrameworkViewsMB,
		RequireNoSwap:            false,
		DockerSocket:             DefaultDockerSocket,
		DockerDataRoot:           DefaultDockerRoot,
		DockerConfigDir:          DefaultDockerConfigDir,
		DockerAddressPoolBase:    DefaultDockerAddressPoolBase,
		DockerAddressPoolSize:    DefaultDockerAddressPoolSize,
		ContainerdSocket:         DefaultContainerdSocket,
		ContainerdRoot:           DefaultContainerdRoot,
		ContainerdState:          DefaultContainerdState,
		RuntimeImage:             "encrypt-platform/php-runtime:8.3-v1",
		DataRoot:                 DefaultDataRoot,
		RunRoot:                  DefaultRunRoot,
		IdentityDir:              DefaultIdentityDir,
		TrustPath:                DefaultTrustPath,
		LeaseDir:                 DefaultLeaseDir,
		StateDir:                 DefaultStateDir,
		ArtifactDir:              DefaultArtifactDir,
		HeartbeatInterval:        "6h",
		RenewCheckInterval:       "1h",
	}
}

// ValidateIPv4LoopbackAddr strictly requires a canonical IPv4 loopback address
// (127.0.0.0/8) paired with a valid TCP port (1..65535), rejecting wildcards,
// public IPs, IPv6/IPv4-mapped forms, control characters, and YAML metacharacters.
func ValidateIPv4LoopbackAddr(addr string) error {
	if addr == "" {
		return errors.New("listen address must not be empty (expected canonical IPv4 loopback such as 127.0.0.1:18080)")
	}
	for _, r := range addr {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("listen address contains control characters: %q", addr)
		}
	}
	if strings.ContainsAny(addr, " \t\"'#\\,;[]") {
		return fmt.Errorf("listen address contains disallowed characters: %q", addr)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if !strictIPv4Pattern.MatchString(host) {
		return fmt.Errorf("refusing non-IPv4 loopback listen address %q (must be canonical IPv4 127.0.0.0/8 such as 127.0.0.1:18080)", addr)
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil || !ip.IsLoopback() || ip.String() != host {
		return fmt.Errorf("refusing non-loopback or non-canonical listen address %q (must be 127.0.0.0/8 such as 127.0.0.1:18080)", addr)
	}
	if !strictDigitsPattern.MatchString(portStr) {
		return fmt.Errorf("invalid TCP port in listen address %q", addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("TCP port out of range (1..65535) in listen address %q", addr)
	}
	return nil
}

// ValidateRuntimeImageRef ensures the configured runtime image reference is safe
// to embed in generated Compose YAML without injection or whitespace tricks.
func ValidateRuntimeImageRef(image string) error {
	if image == "" {
		return errors.New("runtime_image must not be empty")
	}
	if strings.Contains(image, "..") || !imageRefPattern.MatchString(image) {
		return fmt.Errorf("invalid runtime_image reference: %q", image)
	}
	return nil
}

// ContainerTmpfsCeilings returns the effective per-mount container-local tmpfs
// size ceilings in MiB (falling back to safe defaults for zero values).
func ContainerTmpfsCeilings(cfg *Config) (tmpMB, runMB, bootstrapMB, cacheMB, sessionsMB, viewsMB int) {
	tmpMB = DefaultTmpfsTmpMB
	runMB = DefaultTmpfsRunMB
	bootstrapMB = DefaultTmpfsBootstrapCacheMB
	cacheMB = DefaultTmpfsFrameworkCacheMB
	sessionsMB = DefaultTmpfsFrameworkSessionsMB
	viewsMB = DefaultTmpfsFrameworkViewsMB
	if cfg == nil {
		return
	}
	if cfg.TmpfsTmpMB != 0 {
		tmpMB = cfg.TmpfsTmpMB
	}
	if cfg.TmpfsRunMB != 0 {
		runMB = cfg.TmpfsRunMB
	}
	if cfg.TmpfsBootstrapCacheMB != 0 {
		bootstrapMB = cfg.TmpfsBootstrapCacheMB
	}
	if cfg.TmpfsFrameworkCacheMB != 0 {
		cacheMB = cfg.TmpfsFrameworkCacheMB
	}
	if cfg.TmpfsFrameworkSessionsMB != 0 {
		sessionsMB = cfg.TmpfsFrameworkSessionsMB
	}
	if cfg.TmpfsFrameworkViewsMB != 0 {
		viewsMB = cfg.TmpfsFrameworkViewsMB
	}
	return
}

// TotalContainerTmpfsMB returns the sum of all configured container-local tmpfs ceilings in MiB.
func TotalContainerTmpfsMB(cfg *Config) int {
	tmpMB, runMB, bootstrapMB, cacheMB, sessionsMB, viewsMB := ContainerTmpfsCeilings(cfg)
	return tmpMB + runMB + bootstrapMB + cacheMB + sessionsMB + viewsMB
}

// ValidatePHPMemoryBudget verifies that the planned container memory budget:
//
//	php_fpm_max_children * php_memory_limit_mb + php_opcache_mb + runtime_overhead_mb + total_tmpfs_mb
//
// fits inside container_memory_mb. Note: PHP memory_limit is a per-script userland
// allocation limit, NOT a strict OS process-memory cap; real container RSS depends
// on workload, C extensions, shared memory, kernel accounting, and live tmpfs usage.
func ValidatePHPMemoryBudget(cfg *Config) error {
	if cfg == nil {
		return errors.New("config is nil")
	}
	memMB := cfg.ContainerMemoryMB
	if memMB == 0 {
		memMB = DefaultContainerMemMB
	}
	workers := cfg.PHPFpmMaxChildren
	if workers == 0 {
		workers = DefaultPHPFpmMaxChildren
	}
	phpLimitMB := cfg.PHPMemoryLimitMB
	if phpLimitMB == 0 {
		phpLimitMB = DefaultPHPMemoryLimitMB
	}
	opcacheMB := cfg.PHPOpcacheMB
	if opcacheMB == 0 {
		opcacheMB = DefaultPHPOpcacheMB
	}

	if memMB < 128 || memMB > 8192 {
		return fmt.Errorf("container_memory_mb must be between 128 and 8192 (got %d)", memMB)
	}
	if workers < 1 || workers > 64 {
		return fmt.Errorf("php_fpm_max_children must be between 1 and 64 (got %d)", workers)
	}
	if phpLimitMB < 32 || phpLimitMB > 1024 {
		return fmt.Errorf("php_memory_limit_mb must be between 32 and 1024 (got %d)", phpLimitMB)
	}
	if opcacheMB < 16 || opcacheMB > 512 {
		return fmt.Errorf("php_opcache_mb must be between 16 and 512 (got %d)", opcacheMB)
	}

	tmpMB, runMB, bootstrapMB, cacheMB, sessionsMB, viewsMB := ContainerTmpfsCeilings(cfg)
	for label, val := range map[string]int{
		"tmpfs_tmp_mb":                tmpMB,
		"tmpfs_run_mb":                runMB,
		"tmpfs_bootstrap_cache_mb":    bootstrapMB,
		"tmpfs_framework_cache_mb":    cacheMB,
		"tmpfs_framework_sessions_mb": sessionsMB,
		"tmpfs_framework_views_mb":    viewsMB,
	} {
		if val < 4 || val > 2048 {
			return fmt.Errorf("%s must be between 4 and 2048 (got %d)", label, val)
		}
	}
	tmpfsTotalMB := tmpMB + runMB + bootstrapMB + cacheMB + sessionsMB + viewsMB
	plannedMB := workers*phpLimitMB + opcacheMB + DefaultPHPRuntimeOverheadMB + tmpfsTotalMB
	if plannedMB > memMB {
		return fmt.Errorf("planned container memory budget (%d workers * %dM PHP allowance + %dM OPcache + %dM overhead + %dM tmpfs ceilings = %dM) exceeds container_memory_mb (%dM)",
			workers, phpLimitMB, opcacheMB, DefaultPHPRuntimeOverheadMB, tmpfsTotalMB, plannedMB, memMB)
	}
	return nil
}

func Load(path string) (*Config, error) {
	cfg := Default()
	if path == "" {
		path = DefaultConfigPath
	}
	raw, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(raw, cfg); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	if v := os.Getenv("ENCRYPT_SERVER_URL"); v != "" {
		cfg.ServerURL = v
	}
	if v := os.Getenv("ENCRYPT_LISTEN_ADDR"); v != "" {
		cfg.ListenAddr = v
	}
	if v := os.Getenv("ENCRYPT_MAX_TMPFS_MB"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 64 && n <= 4096 {
			cfg.MaxTmpfsMB = n
		}
	}
	if v := os.Getenv("ENCRYPT_MIN_AVAILABLE_MEMORY_MB"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 128 && n <= 16384 {
			cfg.MinAvailableMemoryMB = n
		}
	}
	if v := os.Getenv("ENCRYPT_CONTAINER_MEMORY_MB"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("invalid ENCRYPT_CONTAINER_MEMORY_MB %q: %w", v, err)
		}
		cfg.ContainerMemoryMB = n
	}
	if v := os.Getenv("ENCRYPT_CONTAINER_CPUS"); v != "" {
		cfg.ContainerCPUs = v
	}
	if v := os.Getenv("ENCRYPT_CONTAINER_UID"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.ContainerUID = n
		}
	}
	if v := os.Getenv("ENCRYPT_CONTAINER_GID"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.ContainerGID = n
		}
	}
	if v := os.Getenv("ENCRYPT_PHP_FPM_MAX_CHILDREN"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("invalid ENCRYPT_PHP_FPM_MAX_CHILDREN %q: %w", v, err)
		}
		cfg.PHPFpmMaxChildren = n
	}
	if v := os.Getenv("ENCRYPT_PHP_MEMORY_LIMIT_MB"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("invalid ENCRYPT_PHP_MEMORY_LIMIT_MB %q: %w", v, err)
		}
		cfg.PHPMemoryLimitMB = n
	}
	if v := os.Getenv("ENCRYPT_PHP_OPCACHE_MB"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("invalid ENCRYPT_PHP_OPCACHE_MB %q: %w", v, err)
		}
		cfg.PHPOpcacheMB = n
	}
	for envName, dst := range map[string]*int{
		"ENCRYPT_TMPFS_TMP_MB":                &cfg.TmpfsTmpMB,
		"ENCRYPT_TMPFS_RUN_MB":                &cfg.TmpfsRunMB,
		"ENCRYPT_TMPFS_BOOTSTRAP_CACHE_MB":    &cfg.TmpfsBootstrapCacheMB,
		"ENCRYPT_TMPFS_FRAMEWORK_CACHE_MB":    &cfg.TmpfsFrameworkCacheMB,
		"ENCRYPT_TMPFS_FRAMEWORK_SESSIONS_MB": &cfg.TmpfsFrameworkSessionsMB,
		"ENCRYPT_TMPFS_FRAMEWORK_VIEWS_MB":    &cfg.TmpfsFrameworkViewsMB,
	} {
		if v := os.Getenv(envName); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				return nil, fmt.Errorf("invalid %s %q: %w", envName, v, err)
			}
			*dst = n
		}
	}
	if v := os.Getenv("ENCRYPT_REQUIRE_NO_SWAP"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.RequireNoSwap = b
		}
	}
	if v := os.Getenv("ENCRYPT_DOCKER_SOCKET"); v != "" {
		cfg.DockerSocket = v
	}
	if v := os.Getenv("ENCRYPT_DOCKER_DATA_ROOT"); v != "" {
		cfg.DockerDataRoot = v
	}
	if v := os.Getenv("ENCRYPT_DOCKER_CONFIG_DIR"); v != "" {
		cfg.DockerConfigDir = v
	}
	if v := os.Getenv("ENCRYPT_DOCKER_ADDRESS_POOL_BASE"); v != "" {
		cfg.DockerAddressPoolBase = v
	}
	if v := os.Getenv("ENCRYPT_DOCKER_ADDRESS_POOL_SIZE"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("invalid ENCRYPT_DOCKER_ADDRESS_POOL_SIZE %q: %w", v, err)
		}
		cfg.DockerAddressPoolSize = n
	}
	if v := os.Getenv("ENCRYPT_CONTAINERD_SOCKET"); v != "" {
		cfg.ContainerdSocket = v
	}
	if v := os.Getenv("ENCRYPT_CONTAINERD_ROOT"); v != "" {
		cfg.ContainerdRoot = v
	}
	if v := os.Getenv("ENCRYPT_CONTAINERD_STATE"); v != "" {
		cfg.ContainerdState = v
	}
	if v := os.Getenv("ENCRYPT_DATA_ROOT"); v != "" {
		cfg.DataRoot = v
	}
	if v := os.Getenv("ENCRYPT_HEARTBEAT_INTERVAL"); v != "" {
		cfg.HeartbeatInterval = v
	}
	if v := os.Getenv("ENCRYPT_RENEW_CHECK_INTERVAL"); v != "" {
		cfg.RenewCheckInterval = v
	}
	if v := os.Getenv("ENCRYPT_ALLOW_INSECURE_HTTP"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.AllowInsecureHTTP = b
		}
	}

	// Preserve safe defaults for legacy config.json files missing newer optional keys.
	if cfg.MinAvailableMemoryMB == 0 {
		cfg.MinAvailableMemoryMB = DefaultMinAvailMemMB
	}
	if cfg.ContainerMemoryMB == 0 {
		cfg.ContainerMemoryMB = DefaultContainerMemMB
	}
	if cfg.ContainerCPUs == "" {
		cfg.ContainerCPUs = DefaultContainerCPUs
	}
	if cfg.PHPFpmMaxChildren == 0 {
		cfg.PHPFpmMaxChildren = DefaultPHPFpmMaxChildren
	}
	if cfg.PHPMemoryLimitMB == 0 {
		cfg.PHPMemoryLimitMB = DefaultPHPMemoryLimitMB
	}
	if cfg.PHPOpcacheMB == 0 {
		cfg.PHPOpcacheMB = DefaultPHPOpcacheMB
	}
	if cfg.TmpfsTmpMB == 0 {
		cfg.TmpfsTmpMB = DefaultTmpfsTmpMB
	}
	if cfg.TmpfsRunMB == 0 {
		cfg.TmpfsRunMB = DefaultTmpfsRunMB
	}
	if cfg.TmpfsBootstrapCacheMB == 0 {
		cfg.TmpfsBootstrapCacheMB = DefaultTmpfsBootstrapCacheMB
	}
	if cfg.TmpfsFrameworkCacheMB == 0 {
		cfg.TmpfsFrameworkCacheMB = DefaultTmpfsFrameworkCacheMB
	}
	if cfg.TmpfsFrameworkSessionsMB == 0 {
		cfg.TmpfsFrameworkSessionsMB = DefaultTmpfsFrameworkSessionsMB
	}
	if cfg.TmpfsFrameworkViewsMB == 0 {
		cfg.TmpfsFrameworkViewsMB = DefaultTmpfsFrameworkViewsMB
	}
	if cfg.DockerConfigDir == "" {
		cfg.DockerConfigDir = filepath.Join(cfg.RunRoot, "docker-config")
	}
	if cfg.DockerAddressPoolBase == "" {
		cfg.DockerAddressPoolBase = DefaultDockerAddressPoolBase
	}
	if cfg.DockerAddressPoolSize == 0 {
		cfg.DockerAddressPoolSize = DefaultDockerAddressPoolSize
	}
	if cfg.ContainerdSocket == "" {
		cfg.ContainerdSocket = filepath.Join(cfg.RunRoot, "containerd.sock")
	}
	if cfg.ContainerdRoot == "" {
		cfg.ContainerdRoot = DefaultContainerdRoot
	}
	if cfg.ContainerdState == "" {
		cfg.ContainerdState = filepath.Join(cfg.RunRoot, "containerd-state")
	}

	if err := ValidateIPv4LoopbackAddr(cfg.ListenAddr); err != nil {
		return nil, err
	}
	if err := ValidateRuntimeImageRef(cfg.RuntimeImage); err != nil {
		return nil, err
	}
	if err := ValidatePHPMemoryBudget(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func Save(path string, cfg *Config) error {
	if path == "" {
		path = DefaultConfigPath
	}
	if cfg.ServerURL != "" {
		u, err := url.Parse(cfg.ServerURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("server_url must be a valid http:// or https:// URL")
		}
	}
	if err := ValidateIPv4LoopbackAddr(cfg.ListenAddr); err != nil {
		return err
	}
	if err := ValidateRuntimeImageRef(cfg.RuntimeImage); err != nil {
		return err
	}
	if err := ValidatePHPMemoryBudget(cfg); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0600)
}

func (c *Config) HeartbeatDuration() time.Duration {
	if d, err := time.ParseDuration(c.HeartbeatInterval); err == nil && d >= time.Minute {
		return d
	}
	return 6 * time.Hour
}

func (c *Config) RenewCheckDuration() time.Duration {
	if d, err := time.ParseDuration(c.RenewCheckInterval); err == nil && d >= time.Minute {
		return d
	}
	return time.Hour
}
