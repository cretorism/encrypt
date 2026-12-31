package config

import (
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

const (
	DefaultConfigPath       = "/etc/encrypt-platform/config.json"
	DefaultTrustPath        = "/etc/encrypt-platform/trust.json"
	DefaultIdentityDir      = "/etc/encrypt-platform/identity"
	DefaultRunRoot          = "/run/encrypt-platform"
	DefaultDataRoot         = "/var/lib/encrypt-platform/data"
	DefaultLeaseDir         = "/var/lib/encrypt-platform/leases"
	DefaultStateDir         = "/var/lib/encrypt-platform/state"
	DefaultArtifactDir      = "/var/lib/encrypt-platform/artifacts"
	DefaultDockerSocket     = "/run/encrypt-platform/docker.sock"
	DefaultDockerRoot       = "/var/lib/encrypt-platform/dockerd"
	DefaultDockerConfigDir  = "/run/encrypt-platform/docker-config"
	DefaultContainerdSocket = "/run/encrypt-platform/containerd.sock"
	DefaultContainerdRoot   = "/var/lib/encrypt-platform/containerd"
	DefaultContainerdState  = "/run/encrypt-platform/containerd-state"
	DefaultListenAddr       = "127.0.0.1:18080"
	DefaultMinAvailMemMB    = 512
	DefaultContainerMemMB   = 768
	DefaultContainerCPUs    = "1.5"
	DefaultContainerUID     = 10001
	DefaultContainerGID     = 10001
)

type Config struct {
	ServerURL            string `json:"server_url"`
	ListenAddr           string `json:"listen_addr"`
	MaxTmpfsMB           int    `json:"max_tmpfs_mb"`
	MinAvailableMemoryMB int    `json:"min_available_memory_mb,omitempty"`
	ContainerMemoryMB    int    `json:"container_memory_mb,omitempty"`
	ContainerCPUs        string `json:"container_cpus,omitempty"`
	ContainerUID         int    `json:"container_uid,omitempty"`
	ContainerGID         int    `json:"container_gid,omitempty"`
	RequireNoSwap        bool   `json:"require_no_swap,omitempty"`
	DockerSocket         string `json:"docker_socket"`
	DockerDataRoot       string `json:"docker_data_root"`
	DockerConfigDir      string `json:"docker_config_dir,omitempty"`
	ContainerdSocket     string `json:"containerd_socket,omitempty"`
	ContainerdRoot       string `json:"containerd_root,omitempty"`
	ContainerdState      string `json:"containerd_state,omitempty"`
	RuntimeImage         string `json:"runtime_image"`
	DataRoot             string `json:"data_root"`
	RunRoot              string `json:"run_root"`
	IdentityDir          string `json:"identity_dir"`
	TrustPath            string `json:"trust_path"`
	LeaseDir             string `json:"lease_dir"`
	StateDir             string `json:"state_dir"`
	ArtifactDir          string `json:"artifact_dir"`
	HeartbeatInterval    string `json:"heartbeat_interval"`
	RenewCheckInterval   string `json:"renew_check_interval"`
	AllowInsecureHTTP    bool   `json:"allow_insecure_http,omitempty"`
}

func Default() *Config {
	return &Config{
		ListenAddr:           DefaultListenAddr,
		MaxTmpfsMB:           512,
		MinAvailableMemoryMB: DefaultMinAvailMemMB,
		ContainerMemoryMB:    DefaultContainerMemMB,
		ContainerCPUs:        DefaultContainerCPUs,
		ContainerUID:         DefaultContainerUID,
		ContainerGID:         DefaultContainerGID,
		RequireNoSwap:        false,
		DockerSocket:         DefaultDockerSocket,
		DockerDataRoot:       DefaultDockerRoot,
		DockerConfigDir:      DefaultDockerConfigDir,
		ContainerdSocket:     DefaultContainerdSocket,
		ContainerdRoot:       DefaultContainerdRoot,
		ContainerdState:      DefaultContainerdState,
		RuntimeImage:         "encrypt-platform/php-runtime:8.3-v1",
		DataRoot:             DefaultDataRoot,
		RunRoot:              DefaultRunRoot,
		IdentityDir:          DefaultIdentityDir,
		TrustPath:            DefaultTrustPath,
		LeaseDir:             DefaultLeaseDir,
		StateDir:             DefaultStateDir,
		ArtifactDir:          DefaultArtifactDir,
		HeartbeatInterval:    "6h",
		RenewCheckInterval:   "1h",
	}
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
		if n, err := strconv.Atoi(v); err == nil && n >= 128 && n <= 8192 {
			cfg.ContainerMemoryMB = n
		}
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
	if cfg.DockerConfigDir == "" {
		cfg.DockerConfigDir = filepath.Join(cfg.RunRoot, "docker-config")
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
