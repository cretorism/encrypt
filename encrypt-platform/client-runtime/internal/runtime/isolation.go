package runtime

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"encrypt-platform/client-runtime/internal/config"
)

// DoctorCheck represents a single read-only host readiness check.
type DoctorCheck struct {
	Name   string
	Status string // "pass", "warn", or "fail"
	Detail string
}

func EffectiveContainerdSocket(cfg *config.Config) string {
	if cfg.ContainerdSocket != "" {
		return cfg.ContainerdSocket
	}
	return filepath.Join(cfg.RunRoot, "containerd.sock")
}

func EffectiveContainerdRoot(cfg *config.Config) string {
	if cfg.ContainerdRoot != "" {
		return cfg.ContainerdRoot
	}
	return config.DefaultContainerdRoot
}

func EffectiveContainerdState(cfg *config.Config) string {
	if cfg.ContainerdState != "" {
		return cfg.ContainerdState
	}
	return filepath.Join(cfg.RunRoot, "containerd-state")
}

// ValidateContainerdIsolationPaths ensures dedicated containerd paths are clean,
// absolute, non-symlink paths distinct from the host's system containerd and Docker paths.
func ValidateContainerdIsolationPaths(cfg *config.Config, requireExistingSocket bool) error {
	paths := map[string]string{
		"containerd_socket": EffectiveContainerdSocket(cfg),
		"containerd_root":   EffectiveContainerdRoot(cfg),
		"containerd_state":  EffectiveContainerdState(cfg),
	}
	for label, p := range paths {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.Contains(p, "..") {
			return fmt.Errorf("%s must be a clean absolute path without traversal: %q", label, p)
		}
		for _, forbidden := range forbiddenDockerPaths {
			if p == forbidden || strings.HasPrefix(p, forbidden+string(filepath.Separator)) {
				return fmt.Errorf("refusing to target system container runtime path %q via %s", forbidden, label)
			}
		}
	}

	sock := paths["containerd_socket"]
	if info, err := ActiveProbe.Lstat(sock); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink containerd socket at %s", sock)
		}
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("isolated containerd socket path %s is not a Unix domain socket", sock)
		}
	} else if requireExistingSocket {
		return fmt.Errorf("isolated containerd socket not found at %s (start encrypt-platform-containerd first): %w", sock, err)
	}

	root := paths["containerd_root"]
	if info, err := ActiveProbe.Lstat(root); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink containerd_root at %s", root)
		}
		if !info.IsDir() {
			return fmt.Errorf("containerd_root %s is not a directory", root)
		}
	}
	return nil
}

// RenderIsolatedContainerdConfig produces a standalone containerd TOML config strictly
// scoped to Encrypt Platform's root, state, and gRPC socket.
func RenderIsolatedContainerdConfig(cfg *config.Config) string {
	return fmt.Sprintf(`# Isolated containerd configuration for Encrypt Platform.
# NEVER touches /var/lib/containerd or /run/containerd/containerd.sock.
version = 2

root = %q
state = %q

[grpc]
  address = %q
  uid = 0
  gid = 0
  max_recv_message_size = 16777216
  max_send_message_size = 16777216

[debug]
  address = ""
  level = "info"

[metrics]
  address = ""

[plugins."io.containerd.grpc.v1.cri"]
  disable = true
`, EffectiveContainerdRoot(cfg), EffectiveContainerdState(cfg), EffectiveContainerdSocket(cfg))
}

// RenderIsolatedDockerdConfig produces dockerd.json containing only non-flag directives
// so CLI flags passed by systemd (--host, --data-root, --exec-root, --pidfile, --containerd)
// never collide with daemon config keys.
func RenderIsolatedDockerdConfig() string {
	return `{
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  },
  "no-new-privileges": true,
  "live-restore": false,
  "default-address-pools": [
    {
      "base": "10.244.0.0/16",
      "size": 24
    }
  ],
  "default-ulimits": {
    "core": {
      "Name": "core",
      "Hard": 0,
      "Soft": 0
    }
  }
}
`
}

// RenderContainerdSystemdUnit produces a systemd unit template for the isolated containerd daemon.
func RenderContainerdSystemdUnit(cfg *config.Config, containerdBin, configPath string) string {
	root := EffectiveContainerdRoot(cfg)
	state := EffectiveContainerdState(cfg)
	return fmt.Sprintf(`[Unit]
Description=Encrypt Platform Isolated containerd
After=network-online.target local-fs.target
Wants=network-online.target

[Service]
Type=notify
Delegate=yes
KillMode=process
Restart=on-failure
RestartSec=5
LimitNPROC=infinity
LimitCORE=0
LimitNOFILE=65536
TasksMax=infinity
OOMScoreAdjust=-500
RuntimeDirectory=encrypt-platform
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
ExecStartPre=/usr/bin/mkdir -p -m 0700 %s %s
ExecStart=%s --config %s

[Install]
WantedBy=multi-user.target
`, root, state, containerdBin, configPath)
}

// RenderDockerdSystemdUnit produces a systemd unit template for the isolated dockerd daemon.
func RenderDockerdSystemdUnit(cfg *config.Config, dockerdBin, configPath string) string {
	execRoot := filepath.Join(cfg.RunRoot, "docker-exec")
	pidFile := filepath.Join(cfg.RunRoot, "dockerd.pid")
	containerdSock := EffectiveContainerdSocket(cfg)
	return fmt.Sprintf(`[Unit]
Description=Encrypt Platform Isolated Docker Engine
After=network-online.target local-fs.target encrypt-platform-containerd.service
Requires=encrypt-platform-containerd.service
Wants=network-online.target

[Service]
Type=notify
Delegate=yes
KillMode=process
Restart=on-failure
RestartSec=5
TimeoutStartSec=60
TimeoutStopSec=60
LimitNPROC=infinity
LimitCORE=0
LimitNOFILE=65536
TasksMax=infinity
OOMScoreAdjust=-500
RuntimeDirectory=encrypt-platform
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
ExecStartPre=/usr/bin/mkdir -p -m 0700 %s %s %s
ExecStart=%s \
  --host=unix://%s \
  --data-root=%s \
  --exec-root=%s \
  --pidfile=%s \
  --containerd=%s \
  --config-file=%s

[Install]
WantedBy=multi-user.target
`, cfg.DockerDataRoot, execRoot, cfg.DockerConfigDir, dockerdBin,
		cfg.DockerSocket, cfg.DockerDataRoot, execRoot, pidFile, containerdSock, configPath)
}

// DoctorHasFailures reports whether any required readiness check failed.
func DoctorHasFailures(checks []DoctorCheck) bool {
	for _, c := range checks {
		if c.Status == "fail" {
			return true
		}
	}
	return false
}

// RunDoctor executes read-only portability and isolation checks without modifying host state.
func RunDoctor(ctx context.Context, cfg *config.Config) []DoctorCheck {
	checks := make([]DoctorCheck, 0, 11)

	if err := ValidateContainerIdentity(cfg); err != nil {
		checks = append(checks, DoctorCheck{Name: "container_identity", Status: "fail", Detail: err.Error()})
	} else {
		checks = append(checks, DoctorCheck{Name: "container_identity", Status: "pass", Detail: fmt.Sprintf("non-root %d:%d", cfg.ContainerUID, cfg.ContainerGID)})
	}

	if err := ValidateDockerIsolationPaths(cfg, false); err != nil {
		checks = append(checks, DoctorCheck{Name: "docker_isolation_paths", Status: "fail", Detail: err.Error()})
	} else {
		checks = append(checks, DoctorCheck{Name: "docker_isolation_paths", Status: "pass", Detail: fmt.Sprintf("socket=%s data_root=%s", cfg.DockerSocket, cfg.DockerDataRoot)})
	}

	if err := ValidateContainerdIsolationPaths(cfg, false); err != nil {
		checks = append(checks, DoctorCheck{Name: "containerd_isolation_paths", Status: "fail", Detail: err.Error()})
	} else {
		checks = append(checks, DoctorCheck{Name: "containerd_isolation_paths", Status: "pass", Detail: fmt.Sprintf("socket=%s root=%s", EffectiveContainerdSocket(cfg), EffectiveContainerdRoot(cfg))})
	}

	var missingBins []string
	var dockerBin string
	for _, name := range []string{"docker", "dockerd", "containerd", "mount", "umount"} {
		resolved, err := ActiveProbe.ResolveBinary(name)
		if err != nil {
			missingBins = append(missingBins, name)
		} else if name == "docker" {
			dockerBin = resolved
		}
	}
	if len(missingBins) > 0 {
		checks = append(checks, DoctorCheck{Name: "binaries", Status: "fail", Detail: "missing trusted executables: " + strings.Join(missingBins, ", ")})
	} else {
		checks = append(checks, DoctorCheck{Name: "binaries", Status: "pass", Detail: "docker, dockerd, containerd, mount, umount present"})
	}

	noSwapSupported := false
	rel, kErr := ActiveProbe.KernelRelease()
	if kErr != nil {
		checks = append(checks, DoctorCheck{Name: "kernel_noswap", Status: "warn", Detail: fmt.Sprintf("unable to read kernel release: %v", kErr)})
	} else if kernelSupportsNoSwap(rel) {
		noSwapSupported = true
		checks = append(checks, DoctorCheck{Name: "kernel_noswap", Status: "pass", Detail: fmt.Sprintf("kernel %s supports tmpfs noswap (>=6.4)", rel)})
	} else {
		checks = append(checks, DoctorCheck{Name: "kernel_noswap", Status: "warn", Detail: fmt.Sprintf("kernel %s lacks tmpfs noswap (<6.4)", rel)})
	}

	if availMB, err := CheckMemoryAvailable(cfg.MaxTmpfsMB, cfg.MinAvailableMemoryMB); err != nil {
		checks = append(checks, DoctorCheck{Name: "memory_available", Status: "fail", Detail: err.Error()})
	} else {
		checks = append(checks, DoctorCheck{Name: "memory_available", Status: "pass", Detail: fmt.Sprintf("%d MB available (>= %d MB tmpfs + %d MB floor)", availMB, cfg.MaxTmpfsMB, cfg.MinAvailableMemoryMB)})
	}

	swaps, swapErr := DetectActiveSwap()
	if swapErr != nil {
		checks = append(checks, DoctorCheck{Name: "swap_status", Status: "warn", Detail: fmt.Sprintf("unable to inspect /proc/swaps: %v", swapErr)})
	} else if len(swaps) == 0 {
		checks = append(checks, DoctorCheck{Name: "swap_status", Status: "pass", Detail: "no active swap detected"})
	} else if noSwapSupported {
		checks = append(checks, DoctorCheck{Name: "swap_status", Status: "pass", Detail: fmt.Sprintf("active swap (%s) mitigated by tmpfs noswap", strings.Join(swaps, ", "))})
	} else if cfg.RequireNoSwap {
		checks = append(checks, DoctorCheck{Name: "swap_status", Status: "fail", Detail: fmt.Sprintf("active swap (%s) without noswap support and require_no_swap=true", strings.Join(swaps, ", "))})
	} else {
		checks = append(checks, DoctorCheck{Name: "swap_status", Status: "warn", Detail: fmt.Sprintf("active swap (%s) without tmpfs noswap; plaintext pages could swap under pressure", strings.Join(swaps, ", "))})
	}

	if rawDump, err := ActiveProbe.ReadFile("/proc/sys/fs/suid_dumpable"); err != nil {
		checks = append(checks, DoctorCheck{Name: "suid_dumpable", Status: "warn", Detail: "unable to inspect /proc/sys/fs/suid_dumpable"})
	} else if strings.TrimSpace(string(rawDump)) == "0" {
		checks = append(checks, DoctorCheck{Name: "suid_dumpable", Status: "pass", Detail: "fs.suid_dumpable=0"})
	} else {
		checks = append(checks, DoctorCheck{Name: "suid_dumpable", Status: "warn", Detail: fmt.Sprintf("fs.suid_dumpable=%s (consider setting 0 as an explicit host hardening step)", strings.TrimSpace(string(rawDump)))})
	}

	daemonOK := false
	if err := VerifyDockerIsolation(ctx, cfg); err != nil {
		checks = append(checks, DoctorCheck{Name: "isolated_dockerd", Status: "fail", Detail: err.Error()})
	} else {
		daemonOK = true
		checks = append(checks, DoctorCheck{Name: "isolated_dockerd", Status: "pass", Detail: fmt.Sprintf("verified DockerRootDir=%s", cfg.DockerDataRoot)})
	}

	if !daemonOK || dockerBin == "" {
		checks = append(checks, DoctorCheck{Name: "docker_compose", Status: "warn", Detail: "skipped until isolated dockerd and docker binary are available"})
		checks = append(checks, DoctorCheck{Name: "runtime_image", Status: "warn", Detail: "skipped until isolated dockerd and docker binary are available"})
		return checks
	}

	cmdCtx, cancel := context.WithTimeout(ctx, DefaultDockerCmdTimeout)
	composeOut, composeErr := ActiveRunner.Run(cmdCtx, SanitizedDockerEnv(cfg), dockerBin, dockerBaseArgs(cfg, "compose", "version")...)
	cancel()
	if composeErr != nil {
		checks = append(checks, DoctorCheck{Name: "docker_compose", Status: "fail", Detail: fmt.Sprintf("docker compose plugin unavailable: %s (%v)", strings.TrimSpace(string(composeOut)), composeErr)})
	} else {
		checks = append(checks, DoctorCheck{Name: "docker_compose", Status: "pass", Detail: strings.TrimSpace(string(composeOut))})
	}

	imgCtx, imgCancel := context.WithTimeout(ctx, DefaultDockerCmdTimeout)
	imgOut, imgErr := ActiveRunner.Run(imgCtx, SanitizedDockerEnv(cfg), dockerBin, dockerBaseArgs(cfg, "image", "inspect", "--format", "{{.Id}}", cfg.RuntimeImage)...)
	imgCancel()
	if imgErr != nil {
		checks = append(checks, DoctorCheck{Name: "runtime_image", Status: "fail", Detail: fmt.Sprintf("shared runtime image %q missing on isolated daemon: %s", cfg.RuntimeImage, strings.TrimSpace(string(imgOut)))})
	} else {
		checks = append(checks, DoctorCheck{Name: "runtime_image", Status: "pass", Detail: fmt.Sprintf("%s present (%s)", cfg.RuntimeImage, strings.TrimSpace(string(imgOut)))})
	}

	return checks
}
