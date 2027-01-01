package runtime

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"encrypt-platform/client-runtime/internal/config"
)

type fakeFileInfo struct {
	name  string
	mode  fs.FileMode
	isDir bool
}

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return 0 }
func (f fakeFileInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return f.isDir }
func (f fakeFileInfo) Sys() any           { return nil }

type recordedCall struct {
	env  []string
	name string
	args []string
}

type fakeRunner struct {
	calls []recordedCall
	fn    func(ctx context.Context, env []string, name string, args ...string) ([]byte, error)
}

func (r *fakeRunner) Run(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	cp := make([]string, len(args))
	copy(cp, args)
	envCp := make([]string, len(env))
	copy(envCp, env)
	r.calls = append(r.calls, recordedCall{env: envCp, name: name, args: cp})
	if r.fn != nil {
		return r.fn(ctx, env, name, args...)
	}
	return nil, nil
}

type fakeProbe struct {
	files   map[string][]byte
	fileErr map[string]error
	stats   map[string]os.FileInfo
	statErr map[string]error
	kernel  string
	euid    int
}

func (p *fakeProbe) ReadFile(path string) ([]byte, error) {
	if err, ok := p.fileErr[path]; ok {
		return nil, err
	}
	if b, ok := p.files[path]; ok {
		return b, nil
	}
	return nil, os.ErrNotExist
}

func (p *fakeProbe) Lstat(path string) (os.FileInfo, error) {
	if err, ok := p.statErr[path]; ok {
		return nil, err
	}
	if fi, ok := p.stats[path]; ok {
		return fi, nil
	}
	return nil, os.ErrNotExist
}

func (p *fakeProbe) KernelRelease() (string, error) {
	if p.kernel == "" {
		return "6.8.0-45-generic", nil
	}
	return p.kernel, nil
}

func (p *fakeProbe) ResolveBinary(name string) (string, error) {
	return "/usr/bin/" + name, nil
}

func (p *fakeProbe) EUID() int {
	return p.euid
}

func setupFakes(t *testing.T, r *fakeRunner, p *fakeProbe) {
	t.Helper()
	origRunner := ActiveRunner
	origProbe := ActiveProbe
	ActiveRunner = r
	ActiveProbe = p
	t.Cleanup(func() {
		ActiveRunner = origRunner
		ActiveProbe = origProbe
	})
}

func testConfig(t *testing.T) *config.Config {
	t.Helper()
	base := t.TempDir()
	return &config.Config{
		ListenAddr:               "127.0.0.1:18080",
		DockerSocket:             filepath.Join(base, "run", "docker.sock"),
		DockerDataRoot:           filepath.Join(base, "data", "dockerd"),
		DockerConfigDir:          filepath.Join(base, "run", "docker-config"),
		DockerAddressPoolBase:    "10.244.0.0/16",
		DockerAddressPoolSize:    24,
		RunRoot:                  filepath.Join(base, "run"),
		DataRoot:                 filepath.Join(base, "data"),
		RuntimeImage:             "encrypt-platform/php-runtime:8.3-v1",
		MaxTmpfsMB:               512,
		MinAvailableMemoryMB:     512,
		ContainerMemoryMB:        768,
		ContainerCPUs:            "1.5",
		ContainerUID:             10001,
		ContainerGID:             10001,
		PHPFpmMaxChildren:        config.DefaultPHPFpmMaxChildren,
		PHPMemoryLimitMB:         config.DefaultPHPMemoryLimitMB,
		PHPOpcacheMB:             config.DefaultPHPOpcacheMB,
		TmpfsTmpMB:               config.DefaultTmpfsTmpMB,
		TmpfsRunMB:               config.DefaultTmpfsRunMB,
		TmpfsBootstrapCacheMB:    config.DefaultTmpfsBootstrapCacheMB,
		TmpfsFrameworkCacheMB:    config.DefaultTmpfsFrameworkCacheMB,
		TmpfsFrameworkSessionsMB: config.DefaultTmpfsFrameworkSessionsMB,
		TmpfsFrameworkViewsMB:    config.DefaultTmpfsFrameworkViewsMB,
	}
}

func baseProbeForConfig(cfg *config.Config) *fakeProbe {
	return &fakeProbe{
		files: map[string][]byte{
			"/proc/mounts":    []byte(""),
			"/proc/meminfo":   []byte("MemTotal:        6144000 kB\nMemAvailable:    4096000 kB\n"),
			"/proc/swaps":     []byte("Filename\t\t\tType\t\tSize\tUsed\tPriority\n"),
			"/proc/net/route": []byte("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\neth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"),
		},
		stats: map[string]os.FileInfo{
			cfg.DockerSocket:   fakeFileInfo{name: "docker.sock", mode: os.ModeSocket | 0660},
			cfg.DockerDataRoot: fakeFileInfo{name: "dockerd", mode: os.ModeDir | 0700, isDir: true},
		},
		kernel: "6.8.0-45-generic",
		euid:   1000,
	}
}

func TestStopContainerFailureAndStillRunning(t *testing.T) {
	cfg := testConfig(t)
	slug := "acme-app"
	composePath := ComposeFilePath(cfg, slug)
	if err := os.MkdirAll(filepath.Dir(composePath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(composePath, []byte("name: encp_acme-app\n"), 0600); err != nil {
		t.Fatal(err)
	}

	probe := baseProbeForConfig(cfg)
	probe.stats[composePath] = fakeFileInfo{name: "compose.yml", mode: 0600}

	runner := &fakeRunner{
		fn: func(_ context.Context, _ []string, _ string, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			switch {
			case strings.Contains(joined, " info "):
				return []byte(cfg.DockerDataRoot + "\n"), nil
			case strings.Contains(joined, " compose "):
				return []byte("timeout stopping"), errors.New("exit status 1")
			case strings.Contains(joined, " ps -q "):
				return []byte("deadbeef1234\n"), nil
			case strings.Contains(joined, " kill "):
				return []byte("permission denied"), errors.New("exit status 1")
			default:
				return nil, nil
			}
		},
	}
	setupFakes(t, runner, probe)

	err := ShutdownDeployment(cfg, slug)
	if err == nil {
		t.Fatal("expected shutdown error when container stop and kill fail")
	}
	if !strings.Contains(err.Error(), "force-killing") {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, statErr := os.Stat(composePath); statErr != nil {
		t.Fatalf("expected compose.yml to be preserved on failure, got: %v", statErr)
	}
}

func TestStopContainerForceKillsAfterDownLeavesContainer(t *testing.T) {
	cfg := testConfig(t)
	slug := "acme-app"
	composePath := ComposeFilePath(cfg, slug)
	if err := os.MkdirAll(filepath.Dir(composePath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(composePath, []byte("name: encp_acme-app\n"), 0600); err != nil {
		t.Fatal(err)
	}

	probe := baseProbeForConfig(cfg)
	probe.stats[composePath] = fakeFileInfo{name: "compose.yml", mode: 0600}

	psCalls := 0
	killed := false
	removed := false
	runner := &fakeRunner{
		fn: func(_ context.Context, _ []string, _ string, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			switch {
			case strings.Contains(joined, " info "):
				return []byte(cfg.DockerDataRoot + "\n"), nil
			case strings.Contains(joined, " compose "):
				return nil, nil
			case strings.Contains(joined, " ps -q "):
				psCalls++
				if psCalls == 1 {
					return []byte("abc123def456\n"), nil
				}
				return []byte(""), nil
			case strings.Contains(joined, " kill abc123def456"):
				killed = true
				return nil, nil
			case strings.Contains(joined, " rm -f abc123def456"):
				removed = true
				return nil, nil
			default:
				return nil, nil
			}
		},
	}
	setupFakes(t, runner, probe)

	if err := StopContainer(cfg, slug); err != nil {
		t.Fatalf("expected force-kill fallback to succeed, got: %v", err)
	}
	if !killed || !removed || psCalls != 2 {
		t.Fatalf("expected kill+rm and re-verification ps, got killed=%v removed=%v psCalls=%d", killed, removed, psCalls)
	}
}

func TestStopContainerReportsComposeDownErrorEvenWhenNoneRunning(t *testing.T) {
	cfg := testConfig(t)
	slug := "acme-app"
	composePath := ComposeFilePath(cfg, slug)
	if err := os.MkdirAll(filepath.Dir(composePath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(composePath, []byte("name: encp_acme-app\n"), 0600); err != nil {
		t.Fatal(err)
	}

	probe := baseProbeForConfig(cfg)
	probe.stats[composePath] = fakeFileInfo{name: "compose.yml", mode: 0600}

	runner := &fakeRunner{
		fn: func(_ context.Context, _ []string, _ string, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			switch {
			case strings.Contains(joined, " info "):
				return []byte(cfg.DockerDataRoot + "\n"), nil
			case strings.Contains(joined, " compose "):
				return []byte("compose error"), errors.New("exit status 1")
			case strings.Contains(joined, " ps -q "):
				return []byte(""), nil
			default:
				return nil, nil
			}
		},
	}
	setupFakes(t, runner, probe)

	if err := StopContainer(cfg, slug); err == nil {
		t.Fatal("expected error when compose down failed so state is preserved for retry")
	}
}

func TestUnmountAndWipeFailsClosed(t *testing.T) {
	t.Run("unmount error keeps directory intact", func(t *testing.T) {
		mountDir := filepath.Join(t.TempDir(), "app")
		if err := os.MkdirAll(mountDir, 0700); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(mountDir, "keep.txt")
		if err := os.WriteFile(marker, []byte("data"), 0600); err != nil {
			t.Fatal(err)
		}

		probe := &fakeProbe{
			files: map[string][]byte{
				"/proc/mounts": []byte("tmpfs " + mountDir + " tmpfs rw,nosuid,nodev 0 0\n"),
			},
		}
		runner := &fakeRunner{
			fn: func(_ context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
				return []byte("target is busy"), errors.New("exit status 32")
			},
		}
		setupFakes(t, runner, probe)

		if err := UnmountAndWipe(mountDir); err == nil {
			t.Fatal("expected error when unmount fails")
		}
		if _, err := os.Stat(marker); err != nil {
			t.Fatalf("marker file must NOT be removed when unmount fails: %v", err)
		}
	})

	t.Run("mount still present after unmount keeps directory intact", func(t *testing.T) {
		mountDir := filepath.Join(t.TempDir(), "app")
		if err := os.MkdirAll(mountDir, 0700); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(mountDir, "keep.txt")
		if err := os.WriteFile(marker, []byte("data"), 0600); err != nil {
			t.Fatal(err)
		}

		probe := &fakeProbe{
			files: map[string][]byte{
				"/proc/mounts": []byte("tmpfs " + mountDir + " tmpfs rw,nosuid,nodev 0 0\n"),
			},
		}
		runner := &fakeRunner{} // umount pretends success, /proc/mounts still lists mountDir
		setupFakes(t, runner, probe)

		if err := UnmountAndWipe(mountDir); err == nil {
			t.Fatal("expected error when mount remains present after unmount")
		}
		if _, err := os.Stat(marker); err != nil {
			t.Fatalf("marker file must NOT be removed while mount still listed: %v", err)
		}
	})

	t.Run("unreadable proc mounts refuses removal", func(t *testing.T) {
		mountDir := filepath.Join(t.TempDir(), "app")
		if err := os.MkdirAll(mountDir, 0700); err != nil {
			t.Fatal(err)
		}
		probe := &fakeProbe{
			fileErr: map[string]error{"/proc/mounts": errors.New("permission denied")},
		}
		setupFakes(t, &fakeRunner{}, probe)

		if err := UnmountAndWipe(mountDir); err == nil {
			t.Fatal("expected error when /proc/mounts is unreadable")
		}
		if _, err := os.Stat(mountDir); err != nil {
			t.Fatalf("directory must remain intact when mount state is unknown: %v", err)
		}
	})

	t.Run("idempotent when already unmounted", func(t *testing.T) {
		mountDir := filepath.Join(t.TempDir(), "app")
		if err := os.MkdirAll(mountDir, 0700); err != nil {
			t.Fatal(err)
		}
		probe := &fakeProbe{files: map[string][]byte{"/proc/mounts": []byte("")}}
		setupFakes(t, &fakeRunner{}, probe)

		if err := UnmountAndWipe(mountDir); err != nil {
			t.Fatalf("expected nil on already-unmounted dir, got: %v", err)
		}
		if _, err := os.Stat(mountDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected unmounted dir to be removed, got: %v", err)
		}
	})
}

func TestShutdownDeploymentPreservesComposeOnUnmountFailureAndRemovesOnSuccess(t *testing.T) {
	cfg := testConfig(t)
	slug := "billing-app"
	composePath := ComposeFilePath(cfg, slug)
	appDir := AppTmpfsPath(cfg, slug)
	if err := os.MkdirAll(appDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(composePath, []byte("name: encp_billing-app\n"), 0600); err != nil {
		t.Fatal(err)
	}

	probe := baseProbeForConfig(cfg)
	probe.stats[composePath] = fakeFileInfo{name: "compose.yml", mode: 0600}
	probe.files["/proc/mounts"] = []byte("tmpfs " + appDir + " tmpfs rw 0 0\n")

	runner := &fakeRunner{
		fn: func(_ context.Context, _ []string, name string, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			if strings.Contains(joined, " info ") {
				return []byte(cfg.DockerDataRoot + "\n"), nil
			}
			if strings.Contains(name, "umount") {
				return []byte("busy"), errors.New("exit status 32")
			}
			return []byte(""), nil
		},
	}
	setupFakes(t, runner, probe)

	if err := ShutdownDeployment(cfg, slug); err == nil {
		t.Fatal("expected error when unmount fails")
	}
	if _, err := os.Stat(composePath); err != nil {
		t.Fatalf("compose.yml must be preserved when unmount fails: %v", err)
	}

	// Now simulate successful unmount and post-unmount verification.
	runner.fn = func(_ context.Context, _ []string, name string, args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		if strings.Contains(joined, " info ") {
			return []byte(cfg.DockerDataRoot + "\n"), nil
		}
		if strings.Contains(name, "umount") {
			probe.files["/proc/mounts"] = []byte("")
			return nil, nil
		}
		return []byte(""), nil
	}

	if err := ShutdownDeployment(cfg, slug); err != nil {
		t.Fatalf("expected clean shutdown success, got: %v", err)
	}
	if _, err := os.Stat(appDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected appDir removed, got: %v", err)
	}
	if _, err := os.Stat(composePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected compose.yml removed, got: %v", err)
	}
}

func TestDockerIsolationAndSanitizedEnv(t *testing.T) {
	cfg := testConfig(t)
	t.Setenv("DOCKER_CONTEXT", "attacker-context")
	t.Setenv("DOCKER_HOST", "unix:///var/run/docker.sock")
	t.Setenv("COMPOSE_FILE", "/tmp/evil.yml")
	t.Setenv("LD_PRELOAD", "/tmp/evil.so")

	env := SanitizedDockerEnv(cfg)
	envJoined := strings.Join(env, "\n")
	for _, forbidden := range []string{"DOCKER_CONTEXT=", "COMPOSE_FILE=", "LD_PRELOAD="} {
		if strings.Contains(envJoined, forbidden) {
			t.Fatalf("sanitized env leaked %s: %s", forbidden, envJoined)
		}
	}
	if !strings.Contains(envJoined, "DOCKER_CONFIG="+cfg.DockerConfigDir) {
		t.Fatalf("expected dedicated DOCKER_CONFIG in env: %s", envJoined)
	}
	if !strings.Contains(envJoined, "DOCKER_HOST=unix://"+cfg.DockerSocket) {
		t.Fatalf("expected isolated DOCKER_HOST in env: %s", envJoined)
	}

	// Reject system Docker paths
	badSock := *cfg
	badSock.DockerSocket = "/var/run/docker.sock"
	setupFakes(t, &fakeRunner{}, baseProbeForConfig(cfg))
	if err := ValidateDockerIsolationPaths(&badSock, false); err == nil {
		t.Fatal("expected system docker socket path to be rejected")
	}

	badRoot := *cfg
	badRoot.DockerDataRoot = "/var/lib/docker"
	if err := ValidateDockerIsolationPaths(&badRoot, false); err == nil {
		t.Fatal("expected system docker data root to be rejected")
	}

	// Reject symlink socket
	symlinkProbe := baseProbeForConfig(cfg)
	symlinkProbe.stats[cfg.DockerSocket] = fakeFileInfo{name: "docker.sock", mode: os.ModeSymlink | 0777}
	setupFakes(t, &fakeRunner{}, symlinkProbe)
	if err := ValidateDockerIsolationPaths(cfg, true); err == nil {
		t.Fatal("expected symlink docker socket to be rejected")
	}

	// Reject mismatched DockerRootDir
	goodProbe := baseProbeForConfig(cfg)
	mismatchRunner := &fakeRunner{
		fn: func(_ context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
			return []byte("/var/lib/docker\n"), nil
		},
	}
	setupFakes(t, mismatchRunner, goodProbe)
	if err := VerifyDockerIsolation(context.Background(), cfg); err == nil {
		t.Fatal("expected mismatched DockerRootDir to fail isolation check")
	}

	// Pass when DockerRootDir matches
	matchRunner := &fakeRunner{
		fn: func(_ context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
			return []byte(cfg.DockerDataRoot + "\n"), nil
		},
	}
	setupFakes(t, matchRunner, goodProbe)
	if err := VerifyDockerIsolation(context.Background(), cfg); err != nil {
		t.Fatalf("expected matching DockerRootDir to pass, got: %v", err)
	}
	if len(matchRunner.calls) != 1 || matchRunner.calls[0].args[0] != "--host" || matchRunner.calls[0].args[1] != "unix://"+cfg.DockerSocket {
		t.Fatalf("expected explicit --host unix://..., got: %+v", matchRunner.calls)
	}
}

func TestWriteIsolatedComposeNonRootHardened(t *testing.T) {
	cfg := testConfig(t)
	setupFakes(t, &fakeRunner{}, baseProbeForConfig(cfg))

	// Refuse UID 0 / GID 0
	rootCfg := *cfg
	rootCfg.ContainerUID = 0
	if _, err := WriteIsolatedCompose(&rootCfg, "acme-app", "127.0.0.1:18080"); err == nil {
		t.Fatal("expected UID 0 to be rejected")
	}
	rootGid := *cfg
	rootGid.ContainerGID = 0
	if _, err := WriteIsolatedCompose(&rootGid, "acme-app", "127.0.0.1:18080"); err == nil {
		t.Fatal("expected GID 0 to be rejected")
	}

	// Refuse non-loopback, IPv6, and YAML injection listen addresses
	for _, badListen := range []string{
		"0.0.0.0:18080",
		"192.168.1.5:18080",
		"[::1]:18080",
		"127.0.0.1:18080\n    privileged: true",
		"127.0.0.1:18080\" # inject",
	} {
		if _, err := WriteIsolatedCompose(cfg, "acme-app", badListen); err == nil {
			t.Fatalf("expected listen address %q to be rejected by WriteIsolatedCompose", badListen)
		}
	}

	// Refuse oversized PHP-FPM memory budget (4*128 + 64 + 80 + 152 = 808 > 768)
	overBudget := *cfg
	overBudget.PHPFpmMaxChildren = 4
	if _, err := WriteIsolatedCompose(&overBudget, "acme-app", "127.0.0.1:18080"); err == nil {
		t.Fatal("expected over-budget 4-worker PHP-FPM + tmpfs config to be rejected by WriteIsolatedCompose")
	}

	// Refuse oversized tmpfs ceilings
	overTmpfs := *cfg
	overTmpfs.TmpfsFrameworkCacheMB = 200
	if _, err := WriteIsolatedCompose(&overTmpfs, "acme-app", "127.0.0.1:18080"); err == nil {
		t.Fatal("expected over-budget tmpfs config to be rejected by WriteIsolatedCompose")
	}

	path, err := WriteIsolatedCompose(cfg, "acme-app", "127.0.0.1:18080")
	if err != nil {
		t.Fatalf("unexpected error generating compose: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	yml := string(raw)

	for _, mustContain := range []string{
		`user: "10001:10001"`,
		`restart: "no"`,
		`read_only: true`,
		`- ALL`,
		`no-new-privileges:true`,
		`pids_limit: 256`,
		`core: 0`,
		`ENCRYPT_PHP_FPM_MAX_CHILDREN: "3"`,
		`ENCRYPT_PHP_MEMORY_LIMIT_MB: "128"`,
		`ENCRYPT_PHP_OPCACHE_MB: "64"`,
		`ENCRYPT_CONTAINER_MEMORY_MB: "768"`,
		`ENCRYPT_CONTAINER_TMPFS_TOTAL_MB: "152"`,
		`mem_limit: 768m`,
		`memswap_limit: 768m`,
		`/tmp:size=48m,mode=1770,uid=10001,gid=10001,nosuid,nodev,noexec`,
		`/run:size=8m,mode=0750,uid=10001,gid=10001,nosuid,nodev,noexec`,
		`/var/www/app/bootstrap/cache:size=16m,mode=0750,uid=10001,gid=10001,nosuid,nodev,noexec`,
		`/var/www/app/storage/framework/cache:size=32m,mode=0750,uid=10001,gid=10001,nosuid,nodev,noexec`,
		`/var/www/app/storage/framework/sessions:size=16m,mode=0750,uid=10001,gid=10001,nosuid,nodev,noexec`,
		`/var/www/app/storage/framework/views:size=32m,mode=0750,uid=10001,gid=10001,nosuid,nodev,noexec`,
		`uid=10001,gid=10001,nosuid,nodev,noexec`,
		`"127.0.0.1:18080:8080"`,
		`http://127.0.0.1:8081/healthz`,
	} {
		if !strings.Contains(yml, mustContain) {
			t.Fatalf("expected compose YAML to contain %q:\n%s", mustContain, yml)
		}
	}
	for _, forbidden := range []string{"docker.sock", "unless-stopped", "/up", "network_mode", "network.host", "allow-insecure-entitlement"} {
		if strings.Contains(yml, forbidden) {
			t.Fatalf("compose YAML contains forbidden directive %q:\n%s", forbidden, yml)
		}
	}
}

func TestCheckContainerRuntimeHealthAndCheckHealth(t *testing.T) {
	cfg := testConfig(t)
	probe := baseProbeForConfig(cfg)

	t.Run("healthy runtime passes without Laravel /up", func(t *testing.T) {
		runner := &fakeRunner{
			fn: func(_ context.Context, _ []string, _ string, args ...string) ([]byte, error) {
				joined := strings.Join(args, " ")
				switch {
				case strings.Contains(joined, " info "):
					return []byte(cfg.DockerDataRoot + "\n"), nil
				case strings.Contains(joined, " ps -q "):
					return []byte("ctr123\n"), nil
				case strings.Contains(joined, " inspect "):
					return []byte("healthy\n"), nil
				default:
					return nil, nil
				}
			},
		}
		setupFakes(t, runner, probe)
		if err := CheckContainerRuntimeHealth(context.Background(), cfg, "acme-app"); err != nil {
			t.Fatalf("expected healthy container runtime to pass, got: %v", err)
		}
	})

	t.Run("unhealthy runtime fails when PHP-FPM probe fails", func(t *testing.T) {
		runner := &fakeRunner{
			fn: func(_ context.Context, _ []string, _ string, args ...string) ([]byte, error) {
				joined := strings.Join(args, " ")
				switch {
				case strings.Contains(joined, " info "):
					return []byte(cfg.DockerDataRoot + "\n"), nil
				case strings.Contains(joined, " ps -q "):
					return []byte("ctr123\n"), nil
				case strings.Contains(joined, " inspect "):
					return []byte("unhealthy\n"), nil
				default:
					return nil, nil
				}
			},
		}
		setupFakes(t, runner, probe)
		if err := CheckContainerRuntimeHealth(context.Background(), cfg, "acme-app"); err == nil {
			t.Fatal("expected unhealthy container runtime to fail")
		}
	})

	t.Run("CheckHealth rejects non-loopback and empty healthPath", func(t *testing.T) {
		if err := CheckHealth("0.0.0.0:18080", "/up"); err == nil {
			t.Fatal("expected CheckHealth to reject 0.0.0.0:18080")
		}
		if err := CheckHealth("127.0.0.1:18080", ""); err == nil {
			t.Fatal("expected CheckHealth to reject empty healthPath")
		}
		if err := CheckHealth("127.0.0.1:18080", "/up\r\nInjected: 1"); err == nil {
			t.Fatal("expected CheckHealth to reject CRLF in healthPath")
		}
	})
}

func TestMemoryAndSwapProtection(t *testing.T) {
	cases := []struct {
		release string
		want    bool
	}{
		{"5.15.0-112-generic", false},
		{"6.3.9", false},
		{"6.4.0", true},
		{"6.8.0-45-generic", true},
		{"7.0.1-arch1-1", true},
		{"invalid", false},
	}
	for _, tc := range cases {
		if got := kernelSupportsNoSwap(tc.release); got != tc.want {
			t.Errorf("kernelSupportsNoSwap(%q) = %v, want %v", tc.release, got, tc.want)
		}
	}

	t.Run("rejects low available RAM", func(t *testing.T) {
		probe := &fakeProbe{
			files: map[string][]byte{
				"/proc/mounts":  []byte(""),
				"/proc/meminfo": []byte("MemAvailable: 700000 kB\n"), // ~683 MB < 512 + 512
				"/proc/swaps":   []byte("Filename\tType\tSize\tUsed\tPriority\n"),
			},
			kernel: "6.8.0-45-generic",
		}
		setupFakes(t, &fakeRunner{}, probe)
		mountDir := filepath.Join(t.TempDir(), "app")
		_, err := MountTmpfsWithOptions(mountDir, TmpfsMountOptions{SizeMB: 512, UID: 10001, GID: 10001, MinFreeMB: 512})
		if err == nil || !strings.Contains(err.Error(), "insufficient available RAM") {
			t.Fatalf("expected insufficient RAM error, got: %v", err)
		}
	})

	t.Run("require_no_swap fails closed on kernel < 6.4 with active swap", func(t *testing.T) {
		probe := &fakeProbe{
			files: map[string][]byte{
				"/proc/mounts":  []byte(""),
				"/proc/meminfo": []byte("MemAvailable: 4096000 kB\n"),
				"/proc/swaps":   []byte("Filename\tType\tSize\tUsed\tPriority\n/swapfile\tfile\t2097152\t0\t-2\n"),
			},
			kernel: "5.15.0-112-generic",
		}
		setupFakes(t, &fakeRunner{}, probe)
		mountDir := filepath.Join(t.TempDir(), "app")
		_, err := MountTmpfsWithOptions(mountDir, TmpfsMountOptions{
			SizeMB:        256,
			UID:           10001,
			GID:           10001,
			MinFreeMB:     512,
			RequireNoSwap: true,
		})
		if err == nil || !strings.Contains(err.Error(), "require_no_swap=true") {
			t.Fatalf("expected require_no_swap refusal, got: %v", err)
		}
	})

	t.Run("falls back with warning when noswap unsupported and not required", func(t *testing.T) {
		probe := &fakeProbe{
			files: map[string][]byte{
				"/proc/mounts":  []byte(""),
				"/proc/meminfo": []byte("MemAvailable: 4096000 kB\n"),
				"/proc/swaps":   []byte("Filename\tType\tSize\tUsed\tPriority\n/swapfile\tfile\t2097152\t0\t-2\n"),
			},
			kernel: "5.15.0-112-generic",
		}
		runner := &fakeRunner{}
		setupFakes(t, runner, probe)
		mountDir := filepath.Join(t.TempDir(), "app")
		res, err := MountTmpfsWithOptions(mountDir, TmpfsMountOptions{
			SizeMB:        256,
			UID:           10001,
			GID:           10001,
			MinFreeMB:     512,
			RequireNoSwap: false,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.NoSwapEnabled {
			t.Fatal("expected NoSwapEnabled=false on kernel 5.15")
		}
		if len(res.Warnings) == 0 || len(res.ActiveSwaps) != 1 {
			t.Fatalf("expected active swap warning, got: %+v", res)
		}
		if len(runner.calls) != 1 {
			t.Fatalf("expected exactly 1 mount call, got %d: %+v", len(runner.calls), runner.calls)
		}
		args := runner.calls[0].args
		if len(args) != 6 || args[0] != "-t" || args[1] != "tmpfs" || args[2] != "-o" || args[4] != "tmpfs" || args[5] != mountDir {
			t.Fatalf("unexpected mount command arguments: %+v", args)
		}
		for _, opt := range strings.Split(args[3], ",") {
			if opt == "noswap" {
				t.Fatalf("did not expect noswap mount option on 5.15 kernel: %q", args[3])
			}
		}
	})
}

func TestSupervisorLockPreventsConcurrentSameSlug(t *testing.T) {
	cfg := testConfig(t)
	lockA1, err := AcquireSupervisorLock(cfg, "acme-app")
	if err != nil {
		t.Fatalf("unexpected lock error: %v", err)
	}
	defer func() { _ = lockA1.Release() }()

	if _, err := AcquireSupervisorLock(cfg, "acme-app"); !errors.Is(err, ErrSupervisorAlreadyRunning) {
		t.Fatalf("expected ErrSupervisorAlreadyRunning for same slug, got: %v", err)
	}

	// Independent deployment slug must acquire cleanly concurrently.
	lockB, err := AcquireSupervisorLock(cfg, "other-app")
	if err != nil {
		t.Fatalf("expected independent slug lock to succeed, got: %v", err)
	}
	if err := lockB.Release(); err != nil {
		t.Fatalf("unexpected unlock error: %v", err)
	}

	// Releasing first lock allows re-acquisition.
	if err := lockA1.Release(); err != nil {
		t.Fatalf("unexpected unlock error: %v", err)
	}
	lockA2, err := AcquireSupervisorLock(cfg, "acme-app")
	if err != nil {
		t.Fatalf("expected re-acquire after release to succeed, got: %v", err)
	}
	_ = lockA2.Release()
}
