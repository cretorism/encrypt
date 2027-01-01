package runtime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateContainerdIsolationPaths(t *testing.T) {
	cfg := testConfig(t)
	cfg.ContainerdSocket = filepath.Join(cfg.RunRoot, "containerd.sock")
	cfg.ContainerdRoot = filepath.Join(cfg.DataRoot, "containerd")
	cfg.ContainerdState = filepath.Join(cfg.RunRoot, "containerd-state")

	probe := baseProbeForConfig(cfg)
	probe.stats[cfg.ContainerdSocket] = fakeFileInfo{name: "containerd.sock", mode: os.ModeSocket | 0660}
	probe.stats[cfg.ContainerdRoot] = fakeFileInfo{name: "containerd", mode: os.ModeDir | 0700, isDir: true}
	setupFakes(t, &fakeRunner{}, probe)

	if err := ValidateContainerdIsolationPaths(cfg, true); err != nil {
		t.Fatalf("expected valid isolated containerd paths to pass, got: %v", err)
	}

	for _, forbidden := range []string{
		"/run/containerd/containerd.sock",
		"/var/run/containerd/containerd.sock",
		"/var/lib/docker",
		"/var/run/docker.sock",
	} {
		bad := *cfg
		bad.ContainerdSocket = forbidden
		if err := ValidateContainerdIsolationPaths(&bad, false); err == nil {
			t.Fatalf("expected forbidden path %q to be rejected as containerd_socket", forbidden)
		}
	}

	badRoot := *cfg
	badRoot.ContainerdRoot = "/var/lib/containerd"
	if err := ValidateContainerdIsolationPaths(&badRoot, false); err == nil {
		t.Fatal("expected /var/lib/containerd to be rejected")
	}

	symlinkProbe := baseProbeForConfig(cfg)
	symlinkProbe.stats[cfg.ContainerdSocket] = fakeFileInfo{name: "containerd.sock", mode: os.ModeSymlink | 0777}
	setupFakes(t, &fakeRunner{}, symlinkProbe)
	if err := ValidateContainerdIsolationPaths(cfg, true); err == nil {
		t.Fatal("expected symlink containerd socket to be rejected")
	}
}

func TestRenderIsolatedConfigsAndUnits(t *testing.T) {
	cfg := testConfig(t)
	cfg.ContainerdSocket = "/run/encrypt-platform/containerd.sock"
	cfg.ContainerdRoot = "/var/lib/encrypt-platform/containerd"
	cfg.ContainerdState = "/run/encrypt-platform/containerd-state"
	cfg.DockerSocket = "/run/encrypt-platform/docker.sock"
	cfg.DockerDataRoot = "/var/lib/encrypt-platform/dockerd"
	cfg.DockerConfigDir = "/run/encrypt-platform/docker-config"
	cfg.RunRoot = "/run/encrypt-platform"

	ctdCfg := RenderIsolatedContainerdConfig(cfg)
	for _, want := range []string{
		`root = "/var/lib/encrypt-platform/containerd"`,
		`state = "/run/encrypt-platform/containerd-state"`,
		`address = "/run/encrypt-platform/containerd.sock"`,
		`version = 3`,
		`"io.containerd.cri.v1.runtime"`,
		`"io.containerd.cri.v1.images"`,
	} {
		if !strings.Contains(ctdCfg, want) {
			t.Fatalf("containerd.toml missing %q:\n%s", want, ctdCfg)
		}
	}

	dCfg := RenderIsolatedDockerdConfig(cfg)
	// Must NOT duplicate flags passed via systemd ExecStart.
	for _, forbiddenKey := range []string{`"hosts"`, `"data-root"`, `"exec-root"`, `"pidfile"`, `"containerd"`} {
		if strings.Contains(dCfg, forbiddenKey) {
			t.Fatalf("dockerd.json must not duplicate flag key %s:\n%s", forbiddenKey, dCfg)
		}
	}
	if !strings.Contains(dCfg, `"bridge": "none"`) {
		t.Fatalf("expected bridge=none in dockerd.json to avoid host docker0:\n%s", dCfg)
	}
	for _, forbidden := range []string{`"network.host"`, `allow-insecure-entitlement`, `"network-mode"`} {
		if strings.Contains(dCfg, forbidden) {
			t.Fatalf("dockerd.json must not enable %s:\n%s", forbidden, dCfg)
		}
	}
	if !strings.Contains(dCfg, `"base": "10.244.0.0/16"`) {
		t.Fatalf("expected default-address-pools base in dockerd.json:\n%s", dCfg)
	}
	if !strings.Contains(dCfg, `"no-new-privileges": true`) {
		t.Fatalf("expected no-new-privileges in dockerd.json:\n%s", dCfg)
	}

	dUnit := RenderDockerdSystemdUnit(cfg, "/usr/bin/dockerd", "/etc/encrypt-platform/dockerd.json")
	for _, want := range []string{
		"Requires=encrypt-platform-containerd.service",
		"--host=unix:///run/encrypt-platform/docker.sock",
		"--data-root=/var/lib/encrypt-platform/dockerd",
		"--containerd=/run/encrypt-platform/containerd.sock",
		"LimitCORE=0",
	} {
		if !strings.Contains(dUnit, want) {
			t.Fatalf("dockerd unit missing %q:\n%s", want, dUnit)
		}
	}
}

func TestRunDoctorChecks(t *testing.T) {
	cfg := testConfig(t)
	cfg.ContainerdSocket = filepath.Join(cfg.RunRoot, "containerd.sock")
	cfg.ContainerdRoot = filepath.Join(cfg.DataRoot, "containerd")
	cfg.ContainerdState = filepath.Join(cfg.RunRoot, "containerd-state")

	t.Run("all checks pass on healthy host", func(t *testing.T) {
		probe := baseProbeForConfig(cfg)
		probe.files["/proc/sys/fs/suid_dumpable"] = []byte("0\n")
		probe.stats[ContainerdSystemdUnitPath] = fakeFileInfo{name: "encrypt-platform-containerd.service", mode: 0644}
		probe.stats[DockerdSystemdUnitPath] = fakeFileInfo{name: "encrypt-platform-dockerd.service", mode: 0644}
		runner := &fakeRunner{
			fn: func(_ context.Context, _ []string, name string, args ...string) ([]byte, error) {
				if strings.HasSuffix(name, "/ip") {
					return []byte("1: lo    inet 127.0.0.1/8 scope host lo\n"), nil
				}
				joined := strings.Join(args, " ")
				switch {
				case strings.Contains(joined, " info "):
					return []byte(cfg.DockerDataRoot + "\n"), nil
				case strings.Contains(joined, "compose version"):
					return []byte("Docker Compose version v2.29.0\n"), nil
				case strings.Contains(joined, "image inspect"):
					return []byte("sha256:abc123\n"), nil
				default:
					return nil, nil
				}
			},
		}
		setupFakes(t, runner, probe)

		checks := RunDoctor(context.Background(), cfg)
		if DoctorHasFailures(checks) {
			t.Fatalf("expected zero failures on healthy host, got: %+v", checks)
		}
		if got := SummarizeDoctorReadiness(checks); got != ReadinessReady {
			t.Fatalf("expected readiness=%q, got %q", ReadinessReady, got)
		}
	})

	t.Run("distinct readiness states", func(t *testing.T) {
		// Services not installed
		probeMissingUnits := baseProbeForConfig(cfg)
		delete(probeMissingUnits.stats, cfg.DockerSocket)
		setupFakes(t, validIPAddrRunner(), probeMissingUnits)
		if got := SummarizeDoctorReadiness(RunDoctor(context.Background(), cfg)); got != ReadinessServicesNotInstalled {
			t.Fatalf("expected %q, got %q", ReadinessServicesNotInstalled, got)
		}

		// Services installed but stopped
		probeStopped := baseProbeForConfig(cfg)
		probeStopped.stats[ContainerdSystemdUnitPath] = fakeFileInfo{name: "encrypt-platform-containerd.service", mode: 0644}
		probeStopped.stats[DockerdSystemdUnitPath] = fakeFileInfo{name: "encrypt-platform-dockerd.service", mode: 0644}
		delete(probeStopped.stats, cfg.DockerSocket)
		setupFakes(t, validIPAddrRunner(), probeStopped)
		if got := SummarizeDoctorReadiness(RunDoctor(context.Background(), cfg)); got != ReadinessServicesStopped {
			t.Fatalf("expected %q, got %q", ReadinessServicesStopped, got)
		}

		// Compose unavailable
		probeNoCompose := baseProbeForConfig(cfg)
		probeNoCompose.stats[ContainerdSystemdUnitPath] = fakeFileInfo{name: "encrypt-platform-containerd.service", mode: 0644}
		probeNoCompose.stats[DockerdSystemdUnitPath] = fakeFileInfo{name: "encrypt-platform-dockerd.service", mode: 0644}
		setupFakes(t, &fakeRunner{
			fn: func(_ context.Context, _ []string, name string, args ...string) ([]byte, error) {
				if strings.HasSuffix(name, "/ip") {
					return []byte("1: lo    inet 127.0.0.1/8 scope host lo\n"), nil
				}
				joined := strings.Join(args, " ")
				switch {
				case strings.Contains(joined, " info "):
					return []byte(cfg.DockerDataRoot + "\n"), nil
				case strings.Contains(joined, "compose version"):
					return []byte("unknown subcommand"), errors.New("exit status 1")
				case strings.Contains(joined, "image inspect"):
					return []byte("sha256:abc123\n"), nil
				default:
					return nil, nil
				}
			},
		}, probeNoCompose)
		if got := SummarizeDoctorReadiness(RunDoctor(context.Background(), cfg)); got != ReadinessComposeUnavailable {
			t.Fatalf("expected %q, got %q", ReadinessComposeUnavailable, got)
		}

		// Network conflict
		netCfg := *cfg
		netCfg.DockerAddressPoolBase = "172.17.0.0/16"
		setupFakes(t, validIPAddrRunner(), probeNoCompose)
		if got := SummarizeDoctorReadiness(RunDoctor(context.Background(), &netCfg)); got != ReadinessNetworkConflict {
			t.Fatalf("expected %q, got %q", ReadinessNetworkConflict, got)
		}

		// Network preflight incomplete (missing /proc/net/route)
		probeNoRoutes := baseProbeForConfig(cfg)
		delete(probeNoRoutes.files, "/proc/net/route")
		setupFakes(t, validIPAddrRunner(), probeNoRoutes)
		if got := SummarizeDoctorReadiness(RunDoctor(context.Background(), cfg)); got != ReadinessNetworkPreflightFailed {
			t.Fatalf("expected %q for missing /proc/net/route, got %q", ReadinessNetworkPreflightFailed, got)
		}

		// Network preflight incomplete (failing ip command)
		setupFakes(t, &fakeRunner{
			fn: func(_ context.Context, _ []string, name string, _ ...string) ([]byte, error) {
				if strings.HasSuffix(name, "/ip") {
					return nil, errors.New("ip failed")
				}
				return nil, nil
			},
		}, probeNoCompose)
		if got := SummarizeDoctorReadiness(RunDoctor(context.Background(), cfg)); got != ReadinessNetworkPreflightFailed {
			t.Fatalf("expected %q for failing ip command, got %q", ReadinessNetworkPreflightFailed, got)
		}
	})

	t.Run("fails when runtime image missing or require_no_swap violated", func(t *testing.T) {
		badCfg := *cfg
		badCfg.RequireNoSwap = true
		probe := baseProbeForConfig(&badCfg)
		probe.kernel = "5.15.0-112-generic"
		probe.files["/proc/swaps"] = []byte("Filename\tType\tSize\tUsed\tPriority\n/swapfile\tfile\t1024\t0\t-2\n")
		runner := &fakeRunner{
			fn: func(_ context.Context, _ []string, name string, args ...string) ([]byte, error) {
				if strings.HasSuffix(name, "/ip") {
					return []byte("1: lo    inet 127.0.0.1/8 scope host lo\n"), nil
				}
				joined := strings.Join(args, " ")
				switch {
				case strings.Contains(joined, " info "):
					return []byte(badCfg.DockerDataRoot + "\n"), nil
				case strings.Contains(joined, "compose version"):
					return []byte("Docker Compose version v2.29.0\n"), nil
				case strings.Contains(joined, "image inspect"):
					return []byte("No such image"), errors.New("exit status 1")
				default:
					return nil, nil
				}
			},
		}
		setupFakes(t, runner, probe)

		checks := RunDoctor(context.Background(), &badCfg)
		statusByName := make(map[string]string)
		for _, c := range checks {
			statusByName[c.Name] = c.Status
		}
		if statusByName["swap_status"] != "fail" {
			t.Fatalf("expected swap_status=fail, got %q", statusByName["swap_status"])
		}
		if statusByName["runtime_image"] != "fail" {
			t.Fatalf("expected runtime_image=fail, got %q", statusByName["runtime_image"])
		}
		if !DoctorHasFailures(checks) {
			t.Fatal("expected DoctorHasFailures=true")
		}
	})
}
