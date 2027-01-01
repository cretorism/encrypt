package runtime

import (
	"context"
	"errors"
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

const (
	ContainerdSystemdUnitPath = "/etc/systemd/system/encrypt-platform-containerd.service"
	DockerdSystemdUnitPath    = "/etc/systemd/system/encrypt-platform-dockerd.service"

	ReadinessReady                  = "ready"
	ReadinessPrerequisitesMissing   = "prerequisites_missing"
	ReadinessServicesNotInstalled   = "services_not_installed"
	ReadinessServicesStopped        = "services_stopped"
	ReadinessIsolationFailed        = "isolation_failed"
	ReadinessNetworkConflict        = "network_conflict"
	ReadinessNetworkPreflightFailed = "network_preflight_failed"
	ReadinessComposeUnavailable     = "compose_unavailable"
	ReadinessRuntimeImageMissing    = "runtime_image_missing"
)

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
version = 3

root = %q
state = %q

disabled_plugins = [
  "io.containerd.cri.v1.runtime",
  "io.containerd.cri.v1.images"
]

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

`, EffectiveContainerdRoot(cfg), EffectiveContainerdState(cfg), EffectiveContainerdSocket(cfg))
}

// RenderIsolatedDockerdConfig produces dockerd.json containing only non-flag directives
// so CLI flags passed by systemd (--host, --data-root, --exec-root, --pidfile, --containerd)
// never collide with daemon config keys. It sets "bridge": "none" so the isolated daemon
// never creates or reuses the host's docker0 interface, while Compose user-defined bridge
// networks allocate from the dedicated non-overlapping default-address-pools range.
func RenderIsolatedDockerdConfig(cfg *config.Config) string {
	poolBase, poolSize := EffectiveDockerAddressPool(cfg)
	return fmt.Sprintf(`{
  "bridge": "none",
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  },
  "no-new-privileges": true,
  "live-restore": false,
  "default-address-pools": [
    {
      "base": %q,
      "size": %d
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
`, poolBase, poolSize)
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

// SummarizeDoctorReadiness classifies DoctorCheck outcomes into a single distinct readiness state.
func SummarizeDoctorReadiness(checks []DoctorCheck) string {
	status := make(map[string]string, len(checks))
	for _, c := range checks {
		status[c.Name] = c.Status
	}
	switch {
	case status["binaries"] == "fail":
		return ReadinessPrerequisitesMissing
	case status["container_identity"] == "fail",
		status["listen_addr"] == "fail",
		status["php_memory_budget"] == "fail",
		status["docker_isolation_paths"] == "fail",
		status["containerd_isolation_paths"] == "fail":
		return ReadinessIsolationFailed
	case status["docker_network_preflight"] == "fail":
		return ReadinessNetworkPreflightFailed
	case status["docker_network_isolation"] == "fail":
		return ReadinessNetworkConflict
	case status["isolated_services_installed"] == "fail":
		return ReadinessServicesNotInstalled
	case status["isolated_services_running"] == "fail":
		return ReadinessServicesStopped
	case status["isolated_dockerd"] == "fail":
		return ReadinessIsolationFailed
	case status["docker_compose"] == "fail":
		return ReadinessComposeUnavailable
	case status["runtime_image"] == "fail":
		return ReadinessRuntimeImageMissing
	case DoctorHasFailures(checks):
		return ReadinessPrerequisitesMissing
	default:
		return ReadinessReady
	}
}

func pathExists(path string) bool {
	_, err := ActiveProbe.Lstat(path)
	return err == nil
}

// RunDoctor executes read-only portability and isolation checks without modifying host state.
func RunDoctor(ctx context.Context, cfg *config.Config) []DoctorCheck {
	checks := make([]DoctorCheck, 0, 16)

	if err := ValidateContainerIdentity(cfg); err != nil {
		checks = append(checks, DoctorCheck{Name: "container_identity", Status: "fail", Detail: err.Error()})
	} else {
		checks = append(checks, DoctorCheck{Name: "container_identity", Status: "pass", Detail: fmt.Sprintf("non-root %d:%d", cfg.ContainerUID, cfg.ContainerGID)})
	}

	if err := config.ValidateIPv4LoopbackAddr(cfg.ListenAddr); err != nil {
		checks = append(checks, DoctorCheck{Name: "listen_addr", Status: "fail", Detail: err.Error()})
	} else {
		checks = append(checks, DoctorCheck{Name: "listen_addr", Status: "pass", Detail: fmt.Sprintf("canonical IPv4 loopback %s", cfg.ListenAddr)})
	}

	if err := config.ValidatePHPMemoryBudget(cfg); err != nil {
		checks = append(checks, DoctorCheck{Name: "php_memory_budget", Status: "fail", Detail: err.Error()})
	} else {
		workers := cfg.PHPFpmMaxChildren
		if workers == 0 {
			workers = config.DefaultPHPFpmMaxChildren
		}
		memLimit := cfg.PHPMemoryLimitMB
		if memLimit == 0 {
			memLimit = config.DefaultPHPMemoryLimitMB
		}
		opcache := cfg.PHPOpcacheMB
		if opcache == 0 {
			opcache = config.DefaultPHPOpcacheMB
		}
		memMB := cfg.ContainerMemoryMB
		if memMB == 0 {
			memMB = config.DefaultContainerMemMB
		}
		tmpfsTotal := config.TotalContainerTmpfsMB(cfg)
		checks = append(checks, DoctorCheck{Name: "php_memory_budget", Status: "pass", Detail: fmt.Sprintf("%d workers * %dM + %dM OPcache + %dM overhead + %dM tmpfs <= %dM container limit", workers, memLimit, opcache, config.DefaultPHPRuntimeOverheadMB, tmpfsTotal, memMB)})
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

	if netSummary, err := CheckNetworkConflicts(ctx, cfg); err != nil {
		if errors.Is(err, ErrNetworkPreflightIncomplete) {
			checks = append(checks, DoctorCheck{Name: "docker_network_preflight", Status: "fail", Detail: err.Error()})
		} else {
			checks = append(checks, DoctorCheck{Name: "docker_network_isolation", Status: "fail", Detail: err.Error()})
		}
	} else {
		checks = append(checks, DoctorCheck{Name: "docker_network_isolation", Status: "pass", Detail: netSummary})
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

	ctdUnitOK := pathExists(ContainerdSystemdUnitPath)
	dockerdUnitOK := pathExists(DockerdSystemdUnitPath)
	unitsInstalled := ctdUnitOK && dockerdUnitOK
	dockerSockExists := pathExists(cfg.DockerSocket)
	ctdSockExists := pathExists(EffectiveContainerdSocket(cfg))

	daemonOK := false
	verifyErr := VerifyDockerIsolation(ctx, cfg)
	if verifyErr == nil {
		daemonOK = true
		if unitsInstalled {
			checks = append(checks, DoctorCheck{Name: "isolated_services_installed", Status: "pass", Detail: "encrypt-platform-containerd and encrypt-platform-dockerd systemd units present"})
		} else {
			checks = append(checks, DoctorCheck{Name: "isolated_services_installed", Status: "warn", Detail: "isolated daemon is reachable, but systemd unit files were not detected under /etc/systemd/system"})
		}
		checks = append(checks, DoctorCheck{Name: "isolated_services_running", Status: "pass", Detail: "isolated containerd and dockerd sockets responding"})
		checks = append(checks, DoctorCheck{Name: "isolated_dockerd", Status: "pass", Detail: fmt.Sprintf("verified DockerRootDir=%s", cfg.DockerDataRoot)})
	} else {
		if !unitsInstalled {
			var missingUnits []string
			if !ctdUnitOK {
				missingUnits = append(missingUnits, ContainerdSystemdUnitPath)
			}
			if !dockerdUnitOK {
				missingUnits = append(missingUnits, DockerdSystemdUnitPath)
			}
			checks = append(checks, DoctorCheck{Name: "isolated_services_installed", Status: "fail", Detail: "missing systemd units: " + strings.Join(missingUnits, ", ") + " (run deployment/ubuntu/install-isolated-runtime.sh --apply)"})
			checks = append(checks, DoctorCheck{Name: "isolated_services_running", Status: "warn", Detail: "skipped because isolated systemd services are not installed"})
		} else {
			checks = append(checks, DoctorCheck{Name: "isolated_services_installed", Status: "pass", Detail: "encrypt-platform-containerd and encrypt-platform-dockerd systemd units present"})
			if !dockerSockExists || !ctdSockExists {
				checks = append(checks, DoctorCheck{Name: "isolated_services_running", Status: "fail", Detail: fmt.Sprintf("isolated systemd services are installed but stopped (socket missing: docker=%t containerd=%t)", dockerSockExists, ctdSockExists)})
			} else {
				checks = append(checks, DoctorCheck{Name: "isolated_services_running", Status: "fail", Detail: fmt.Sprintf("isolated sockets exist, but daemon did not pass isolation check: %v", verifyErr)})
			}
		}
		checks = append(checks, DoctorCheck{Name: "isolated_dockerd", Status: "fail", Detail: verifyErr.Error()})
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
