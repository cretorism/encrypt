package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"encrypt-platform/client-runtime/internal/artifact"
	"encrypt-platform/client-runtime/internal/config"
	"encrypt-platform/client-runtime/internal/crypto"
	"encrypt-platform/client-runtime/internal/identity"
	"encrypt-platform/client-runtime/internal/licensing"
	"encrypt-platform/client-runtime/internal/runtime"
	"encrypt-platform/client-runtime/internal/spec"
)

const runtimeVersion = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(spec.ExitUsage)
	}

	var code int
	var err error
	switch os.Args[1] {
	case "version", "-v", "--version":
		fmt.Printf("encrypt_platform %s (spec v%s)\n", runtimeVersion, spec.ManifestSpecVersion)
		return
	case "help", "-h", "--help":
		printUsage()
		return
	case "install":
		code, err = cmdInstall(os.Args[2:])
	case "doctor":
		code, err = cmdDoctor(os.Args[2:])
	case "trust":
		code, err = cmdTrust(os.Args[2:])
	case "activate":
		code, err = cmdActivate(os.Args[2:])
	case "open":
		code, err = cmdOpen(os.Args[2:])
	case "daemon":
		code, err = cmdOpen(os.Args[2:])
	case "status":
		code, err = cmdStatus(os.Args[2:])
	case "renew":
		code, err = cmdRenew(os.Args[2:])
	case "stop":
		code, err = cmdStop(os.Args[2:])
	case "uninstall":
		code, err = cmdUninstall(os.Args[2:])
	default:
		printUsage()
		os.Exit(spec.ExitUsage)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %s\n", err)
		if code == 0 {
			code = spec.ExitGeneral
		}
		os.Exit(code)
	}
}

func printUsage() {
	fmt.Println(`Encrypt Platform Client Runtime (` + runtimeVersion + `)

Usage:
  encrypt_platform install [--server <url>] [--write-runtime-assets]        Create isolated dirs, config & device identity
  encrypt_platform doctor [--config <path>]                                 Check host portability, isolation, RAM & image readiness
  encrypt_platform trust --server <url> --pin-fingerprint <sha256:...>      Fetch & verify Control Plane trust bundle
  encrypt_platform trust --server <url> --pin-key <base64>                  Verify using pinned Ed25519 public key
  encrypt_platform trust --server <url> --dev-insecure-tofu                 DEV ONLY: unauthenticated first-use trust
  encrypt_platform activate <file.secure> [--license]                       Enroll VPS & obtain initial 14-day signed lease
  encrypt_platform open <file.secure> [--listen <127.0.0.1:port>]           Verify, lease, decrypt to tmpfs, run & supervise (mandatory)
  encrypt_platform daemon --artifact <file.secure> [--listen <addr>]        Alias for supervised open (systemd ExecStart)
  encrypt_platform status [--slug <slug>] [--health-path </path>]          Show active lease, runtime health & optional app healthcheck
  encrypt_platform renew <file.secure>                                      Force immediate 14-day lease renewal
  encrypt_platform stop --slug <slug>                                       Stop container, verify & wipe RAM tmpfs (keeps data)
  encrypt_platform uninstall                                                Remove config/dirs (preserves persistent data)`)
}

func cmdInstall(args []string) (int, error) {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "Config file path")
	serverURL := fs.String("server", "", "Control Plane base URL (https://license.example.com)")
	listenAddr := fs.String("listen", config.DefaultListenAddr, "Loopback listen address")
	writeAssets := fs.Bool("write-runtime-assets", false, "Write isolated containerd.toml, dockerd.json, and systemd unit templates under the config directory (never modifies /etc/systemd/system)")
	if err := fs.Parse(args); err != nil {
		return spec.ExitUsage, err
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return spec.ExitGeneral, err
	}
	if *serverURL != "" {
		cfg.ServerURL = strings.TrimRight(*serverURL, "/")
	}
	cfg.ListenAddr = *listenAddr

	if err := config.ValidateIPv4LoopbackAddr(cfg.ListenAddr); err != nil {
		return spec.ExitUsage, err
	}
	if err := runtime.ValidateContainerIdentity(cfg); err != nil {
		return spec.ExitGeneral, err
	}
	if err := runtime.ValidateDockerIsolationPaths(cfg, false); err != nil {
		return spec.ExitGeneral, err
	}
	if err := runtime.ValidateContainerdIsolationPaths(cfg, false); err != nil {
		return spec.ExitGeneral, err
	}
	// Pre-flight check: refuse non-loopback or occupied port; never touch existing Docker.
	if err := runtime.CheckPortAvailable(cfg.ListenAddr); err != nil {
		return spec.ExitPortConflict, err
	}

	cfgDir := filepath.Dir(*cfgPath)
	for _, dir := range []string{
		cfgDir,
		cfg.IdentityDir,
		cfg.RunRoot,
		cfg.DataRoot,
		cfg.LeaseDir,
		cfg.StateDir,
		cfg.ArtifactDir,
		cfg.DockerDataRoot,
		cfg.DockerConfigDir,
		runtime.EffectiveContainerdRoot(cfg),
		runtime.EffectiveContainerdState(cfg),
	} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return spec.ExitGeneral, fmt.Errorf("failed creating %s: %w", dir, err)
		}
	}

	if *writeAssets {
		ctdBin := "/usr/bin/containerd"
		if resolved, err := runtime.ResolveTrustedBinary("containerd"); err == nil {
			ctdBin = resolved
		}
		dBin := "/usr/bin/dockerd"
		if resolved, err := runtime.ResolveTrustedBinary("dockerd"); err == nil {
			dBin = resolved
		}
		ctdCfgPath := filepath.Join(cfgDir, "containerd.toml")
		dCfgPath := filepath.Join(cfgDir, "dockerd.json")
		unitDir := filepath.Join(cfgDir, "systemd")
		if err := os.MkdirAll(unitDir, 0700); err != nil {
			return spec.ExitGeneral, fmt.Errorf("failed creating %s: %w", unitDir, err)
		}
		if err := os.WriteFile(ctdCfgPath, []byte(runtime.RenderIsolatedContainerdConfig(cfg)), 0600); err != nil {
			return spec.ExitGeneral, err
		}
		if err := os.WriteFile(dCfgPath, []byte(runtime.RenderIsolatedDockerdConfig(cfg)), 0600); err != nil {
			return spec.ExitGeneral, err
		}
		if err := os.WriteFile(filepath.Join(unitDir, "encrypt-platform-containerd.service"), []byte(runtime.RenderContainerdSystemdUnit(cfg, ctdBin, ctdCfgPath)), 0644); err != nil {
			return spec.ExitGeneral, err
		}
		if err := os.WriteFile(filepath.Join(unitDir, "encrypt-platform-dockerd.service"), []byte(runtime.RenderDockerdSystemdUnit(cfg, dBin, dCfgPath)), 0644); err != nil {
			return spec.ExitGeneral, err
		}
		fmt.Printf("Wrote isolated runtime assets under %s (did NOT modify /etc/systemd/system).\n", cfgDir)
	}

	id, created, err := identity.Ensure(cfg.IdentityDir)
	if err != nil {
		return spec.ExitGeneral, err
	}
	defer id.Zero()

	if err := config.Save(*cfgPath, cfg); err != nil {
		return spec.ExitGeneral, err
	}

	if created {
		fmt.Printf("Generated installation identity keys in %s\n", cfg.IdentityDir)
	} else {
		fmt.Printf("Reused existing installation identity keys in %s\n", cfg.IdentityDir)
	}
	fmt.Printf("Fingerprint : %s\n", id.Fingerprint())
	fmt.Printf("Config      : %s (listen %s)\n", *cfgPath, cfg.ListenAddr)
	if swaps, err := runtime.DetectActiveSwap(); err == nil && len(swaps) > 0 && !runtime.SupportsTmpfsNoSwap() {
		fmt.Fprintf(os.Stderr, "warning: active swap detected (%s) and kernel lacks tmpfs noswap (<6.4); plaintext tmpfs pages could swap under memory pressure\n", strings.Join(swaps, ", "))
	}
	fmt.Println("Directories, config, and installation identity prepared (host is NOT deployment-ready yet).")
	fmt.Println("Existing system Docker, containerd, swap, and sysctl were NOT modified.")
	fmt.Println("Note: Encrypt Platform does not directly edit firewall configuration. Docker bridge networking may create host firewall/NAT rules when the isolated daemon starts or creates networks.")
	fmt.Println("Next steps:")
	fmt.Println("  1. Review/install isolated daemon services: deployment/ubuntu/install-isolated-runtime.sh --print-only")
	fmt.Println("  2. Verify isolated runtime readiness: encrypt_platform doctor --config " + *cfgPath)
	fmt.Println("  3. Enroll Control Plane trust: encrypt_platform trust --server <url> --pin-fingerprint <sha256:...>")
	return spec.ExitOK, nil
}

func cmdDoctor(args []string) (int, error) {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "Config file path")
	if err := fs.Parse(args); err != nil {
		return spec.ExitUsage, err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return spec.ExitGeneral, err
	}
	checks := runtime.RunDoctor(context.Background(), cfg)
	for _, c := range checks {
		fmt.Printf("[%-4s] %-28s %s\n", strings.ToUpper(c.Status), c.Name, c.Detail)
	}
	readiness := runtime.SummarizeDoctorReadiness(checks)
	fmt.Printf("Readiness : %s\n", readiness)
	if runtime.DoctorHasFailures(checks) {
		return spec.ExitRuntimeMissing, fmt.Errorf("runtime readiness check failed (state: %s)", readiness)
	}
	return spec.ExitOK, nil
}

func cmdTrust(args []string) (int, error) {
	fs := flag.NewFlagSet("trust", flag.ContinueOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "Config file path")
	serverURL := fs.String("server", "", "Control Plane URL")
	pinKey := fs.String("pin-key", "", "Independently verified base64 raw 32-byte Ed25519 licensing signing public key")
	pinFP := fs.String("pin-fingerprint", "", "Independently verified SHA-256 fingerprint (sha256:<hex>) of licensing signing key")
	devTOFU := fs.Bool("dev-insecure-tofu", false, "DEVELOPMENT ONLY: allow unauthenticated trust-on-first-use without key pinning")
	allowHTTP := fs.Bool("allow-insecure-http", false, "DEVELOPMENT ONLY: allow non-loopback http:// licensing server URL")
	if err := fs.Parse(args); err != nil {
		return spec.ExitUsage, err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return spec.ExitGeneral, err
	}
	urlStr := *serverURL
	if urlStr == "" {
		urlStr = cfg.ServerURL
	}
	if urlStr == "" {
		return spec.ExitUsage, errors.New("--server is required")
	}
	if *pinKey == "" && *pinFP == "" && !*devTOFU {
		return spec.ExitUsage, errors.New("production trust enrollment requires --pin-fingerprint <sha256:...> or --pin-key <base64> (pass --dev-insecure-tofu only for local development)")
	}
	if *devTOFU && *pinKey == "" && *pinFP == "" {
		fmt.Fprintln(os.Stderr, "WARNING: --dev-insecure-tofu enabled. Trust bundle is NOT authenticated against an independent key fingerprint. Do NOT use in production.")
	}

	insecure := *allowHTTP || cfg.AllowInsecureHTTP
	client, err := licensing.NewClient(urlStr, insecure)
	if err != nil {
		return spec.ExitUsage, err
	}
	env, err := client.FetchTrustBundle(licensing.TrustPinOptions{
		PinnedKeyB64:      *pinKey,
		PinnedFingerprint: *pinFP,
		DevInsecureTOFU:   *devTOFU,
	})
	if err != nil {
		return spec.ExitSignatureInvalid, err
	}
	if err := licensing.SaveJSONAtomic(cfg.TrustPath, env, 0644); err != nil {
		return spec.ExitGeneral, err
	}
	cfg.ServerURL = strings.TrimRight(urlStr, "/")
	if *allowHTTP {
		cfg.AllowInsecureHTTP = true
	}
	_ = config.Save(*cfgPath, cfg)

	if env.TrustMode == "pinned" {
		fmt.Printf("Verified (pinned) and saved trust bundle at %s (key: %s, fingerprint: %s)\n", cfg.TrustPath, env.SigningKeyID, env.PinnedFingerprint)
	} else {
		fmt.Printf("Saved UNPINNED development trust bundle at %s (key: %s, mode: dev_tofu)\n", cfg.TrustPath, env.SigningKeyID)
	}
	return spec.ExitOK, nil
}

func cmdActivate(args []string) (int, error) {
	fs := flag.NewFlagSet("activate", flag.ContinueOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "Config file path")
	licenseKey := fs.String("license", "", "License key (or set ENCRYPT_LICENSE_KEY)")
	if err := fs.Parse(args); err != nil {
		return spec.ExitUsage, err
	}
	if fs.NArg() < 1 {
		return spec.ExitUsage, errors.New("path to .secure artifact is required")
	}
	artifactPath := fs.Arg(0)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return spec.ExitGeneral, err
	}
	trustEnv, err := licensing.LoadTrustBundle(cfg.TrustPath)
	if err != nil {
		return spec.ExitSignatureInvalid, errors.New("missing trust bundle; run `encrypt_platform trust --server <url>` first")
	}
	parsed, err := artifact.OpenAndVerify(artifactPath, &trustEnv.Bundle)
	if err != nil {
		return spec.ExitSignatureInvalid, err
	}

	key := *licenseKey
	if key == "" {
		key = os.Getenv("ENCRYPT_LICENSE_KEY")
	}
	if key == "" {
		fmt.Print("Enter license key: ")
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil {
			return spec.ExitGeneral, err
		}
		key = strings.TrimSpace(line)
	}
	if key == "" {
		return spec.ExitUsage, errors.New("license key cannot be empty")
	}

	id, err := identity.Load(cfg.IdentityDir)
	if err != nil {
		return spec.ExitGeneral, err
	}
	defer id.Zero()

	client, err := licensing.NewClient(cfg.ServerURL, cfg.AllowInsecureHTTP)
	if err != nil {
		return spec.ExitUsage, err
	}
	leaseResp, err := client.Activate(key, id, &parsed.Manifest, parsed.VerifiedCiphertextSHA256Hex, runtimeVersion)
	if err != nil {
		return spec.ExitLicenseDenied, err
	}
	if err := licensing.VerifySignedLease(leaseResp, &trustEnv.Bundle); err != nil {
		return spec.ExitSignatureInvalid, err
	}

	slug := parsed.Manifest.ProjectSlug
	leasePath := filepath.Join(cfg.LeaseDir, slug+".lease.json")
	statePath := filepath.Join(cfg.StateDir, slug+".state.json")
	if err := licensing.SaveJSONAtomic(leasePath, leaseResp, 0600); err != nil {
		return spec.ExitGeneral, err
	}
	_ = licensing.SaveJSONAtomic(statePath, &licensing.StateFile{
		InstallationID: leaseResp.InstallationID,
		ProjectSlug:    slug,
		ReleaseID:      parsed.Manifest.ReleaseID,
		SequenceNumber: parsed.Manifest.SequenceNumber,
		LastServerTime: leaseResp.ServerTime,
		HighWaterUnix:  time.Now().UTC().Unix(),
	}, 0600)

	fmt.Printf("Activated %s (installation: %s)\n", slug, leaseResp.InstallationID)
	fmt.Printf("Lease valid until: %s (grace: %ds)\n", leaseResp.Lease.ExpiresAt, leaseResp.Lease.GracePeriodSeconds)
	return spec.ExitOK, nil
}

// cmdOpen enforces mandatory licensing supervision for both `open` and `daemon`.
// It acquires an exclusive per-deployment lock, validates artifact/trust/lease,
// decrypts to bounded RAM tmpfs, starts the hardened non-root container against
// the isolated Docker daemon, and stays running to enforce heartbeats, renewals,
// expiry, revocation, and fail-closed shutdown.
func cmdOpen(args []string) (int, error) {
	fs := flag.NewFlagSet("open", flag.ContinueOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "Config file path")
	artifactFlag := fs.String("artifact", "", "Path to .secure artifact")
	licenseKey := fs.String("license", "", "Optional license key for first-time activation")
	listenOverride := fs.String("listen", "", "Optional per-deployment loopback listen address (e.g. 127.0.0.1:18081)")
	if err := fs.Parse(args); err != nil {
		return spec.ExitUsage, err
	}

	artifactPath := *artifactFlag
	if artifactPath == "" && fs.NArg() > 0 {
		artifactPath = fs.Arg(0)
	}
	if artifactPath == "" {
		return spec.ExitUsage, errors.New("path to .secure artifact is required")
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return spec.ExitGeneral, err
	}
	if *listenOverride != "" {
		cfg.ListenAddr = *listenOverride
	}
	if err := config.ValidateIPv4LoopbackAddr(cfg.ListenAddr); err != nil {
		return spec.ExitUsage, err
	}
	if err := runtime.ValidateContainerIdentity(cfg); err != nil {
		return spec.ExitGeneral, err
	}
	if err := runtime.ValidateDockerIsolationPaths(cfg, true); err != nil {
		return spec.ExitRuntimeMissing, err
	}

	trustEnv, err := licensing.LoadTrustBundle(cfg.TrustPath)
	if err != nil {
		return spec.ExitSignatureInvalid, errors.New("missing trust bundle; run `encrypt_platform trust --server <url>` first")
	}
	parsed, err := artifact.OpenAndVerify(artifactPath, &trustEnv.Bundle)
	if err != nil {
		return spec.ExitSignatureInvalid, err
	}
	slug := parsed.Manifest.ProjectSlug
	if err := runtime.ValidateSlug(slug); err != nil {
		return spec.ExitArtifactInvalid, err
	}

	// Prevent concurrent supervisors for the same deployment slug.
	supLock, err := runtime.AcquireSupervisorLock(cfg, slug)
	if err != nil {
		return spec.ExitGeneral, err
	}
	defer func() { _ = supLock.Release() }()

	id, err := identity.Load(cfg.IdentityDir)
	if err != nil {
		return spec.ExitGeneral, err
	}
	defer id.Zero()

	leasePath := filepath.Join(cfg.LeaseDir, slug+".lease.json")
	statePath := filepath.Join(cfg.StateDir, slug+".state.json")
	state, _ := licensing.LoadState(statePath)
	now := time.Now().UTC()
	if err := licensing.DetectClockRollback(state, now); err != nil {
		fmt.Fprintf(os.Stderr, "warning: %s — forcing online renewal\n", err)
	}

	client, err := licensing.NewClient(cfg.ServerURL, cfg.AllowInsecureHTTP)
	if err != nil {
		return spec.ExitUsage, err
	}

	leaseResp, err := licensing.LoadLease(leasePath)
	if err != nil || leaseResp.Lease.ReleaseID != parsed.Manifest.ReleaseID {
		key := *licenseKey
		if key == "" {
			key = os.Getenv("ENCRYPT_LICENSE_KEY")
		}
		if key == "" && state != nil && state.InstallationID != "" {
			leaseResp, err = client.Renew(state.InstallationID, id, &parsed.Manifest, parsed.VerifiedCiphertextSHA256Hex)
		} else if key != "" {
			leaseResp, err = client.Activate(key, id, &parsed.Manifest, parsed.VerifiedCiphertextSHA256Hex, runtimeVersion)
		} else {
			return spec.ExitLicenseDenied, errors.New("no active lease; run `encrypt_platform activate` or pass --license")
		}
		if err != nil {
			return spec.ExitLicenseDenied, err
		}
		if err := licensing.VerifySignedLease(leaseResp, &trustEnv.Bundle); err != nil {
			return spec.ExitSignatureInvalid, err
		}
		if err := licensing.SaveJSONAtomic(leasePath, leaseResp, 0600); err != nil {
			return spec.ExitGeneral, err
		}
	} else {
		if err := licensing.VerifySignedLease(leaseResp, &trustEnv.Bundle); err != nil {
			return spec.ExitSignatureInvalid, err
		}
		if err := licensing.CheckLeaseValidity(&leaseResp.Lease, now); err != nil {
			renewed, rErr := client.Renew(leaseResp.InstallationID, id, &parsed.Manifest, parsed.VerifiedCiphertextSHA256Hex)
			if rErr != nil {
				return spec.ExitLicenseDenied, fmt.Errorf("lease expired and renewal failed: %w", rErr)
			}
			if err := licensing.VerifySignedLease(renewed, &trustEnv.Bundle); err != nil {
				return spec.ExitSignatureInvalid, err
			}
			leaseResp = renewed
			if err := licensing.SaveJSONAtomic(leasePath, leaseResp, 0600); err != nil {
				return spec.ExitGeneral, err
			}
		}
	}

	leaseAAD := crypto.LeaseEnvelopeAAD(
		leaseResp.Lease.LeaseID,
		leaseResp.Lease.ReleaseID,
		leaseResp.Lease.InstallationID,
		leaseResp.Lease.ExpiresAt,
	)
	dek, err := crypto.OpenDEK(
		id.SealPriv,
		leaseResp.Lease.Envelope.EphemeralPubKeyB64,
		leaseResp.Lease.Envelope.WrappedDEKB64,
		leaseAAD,
	)
	if err != nil {
		return spec.ExitLicenseDenied, fmt.Errorf("failed to unwrap release DEK: %w", err)
	}

	// Recover cleanly from any stale prior container/mount before starting fresh.
	appDir := runtime.AppTmpfsPath(cfg, slug)
	if err := runtime.ShutdownDeployment(cfg, slug); err != nil {
		crypto.Zero(dek)
		return spec.ExitRuntimeMissing, fmt.Errorf("pre-start cleanup failed (refusing launch): %w", err)
	}

	if err := runtime.CheckPortAvailable(cfg.ListenAddr); err != nil {
		crypto.Zero(dek)
		return spec.ExitPortConflict, err
	}
	if err := runtime.EnsureDataDirs(cfg, slug); err != nil {
		crypto.Zero(dek)
		return spec.ExitGeneral, err
	}

	tmpfsSize := parsed.Manifest.App.RecommendedTmpfsMB
	if tmpfsSize <= 0 || tmpfsSize > cfg.MaxTmpfsMB {
		tmpfsSize = cfg.MaxTmpfsMB
	}
	mountRes, err := runtime.MountTmpfsWithOptions(appDir, runtime.TmpfsMountOptions{
		SizeMB:        tmpfsSize,
		UID:           cfg.ContainerUID,
		GID:           cfg.ContainerGID,
		MinFreeMB:     cfg.MinAvailableMemoryMB,
		RequireNoSwap: cfg.RequireNoSwap,
	})
	if err != nil {
		crypto.Zero(dek)
		return spec.ExitRuntimeMissing, err
	}
	for _, w := range mountRes.Warnings {
		fmt.Fprintf(os.Stderr, "warning: %s\n", w)
	}

	limits := artifact.DefaultExtractLimits()
	tmpfsBytes := int64(tmpfsSize) * 1024 * 1024
	if tmpfsBytes > 0 && tmpfsBytes < limits.MaxExpandedBytes {
		limits.MaxExpandedBytes = tmpfsBytes
	}
	decryptErr := artifact.DecryptAndExtractWithLimits(parsed, dek, appDir, limits)
	crypto.Zero(dek) // Zero plaintext DEK immediately after extraction!
	if decryptErr != nil {
		if cleanupErr := runtime.UnmountAndWipe(appDir); cleanupErr != nil {
			return spec.ExitArtifactInvalid, fmt.Errorf("extraction failed (%v) AND tmpfs cleanup failed (%v)", decryptErr, cleanupErr)
		}
		return spec.ExitArtifactInvalid, decryptErr
	}
	if err := runtime.ChownTreeForContainer(appDir, cfg.ContainerUID, cfg.ContainerGID); err != nil {
		_ = runtime.UnmountAndWipe(appDir)
		return spec.ExitGeneral, fmt.Errorf("failed setting non-root ownership on decrypted payload: %w", err)
	}

	if _, err := runtime.WriteIsolatedCompose(cfg, slug, cfg.ListenAddr); err != nil {
		if cleanupErr := runtime.UnmountAndWipe(appDir); cleanupErr != nil {
			return spec.ExitGeneral, fmt.Errorf("compose generation failed (%v) AND tmpfs cleanup failed (%v)", err, cleanupErr)
		}
		return spec.ExitGeneral, err
	}
	if err := runtime.StartContainer(cfg, slug); err != nil {
		if cleanupErr := runtime.ShutdownDeployment(cfg, slug); cleanupErr != nil {
			return spec.ExitRuntimeMissing, fmt.Errorf("container start failed (%v) AND cleanup failed (%v)", err, cleanupErr)
		}
		return spec.ExitRuntimeMissing, err
	}

	_ = licensing.SaveJSONAtomic(statePath, &licensing.StateFile{
		InstallationID: leaseResp.InstallationID,
		ProjectSlug:    slug,
		ReleaseID:      parsed.Manifest.ReleaseID,
		SequenceNumber: parsed.Manifest.SequenceNumber,
		LastServerTime: leaseResp.ServerTime,
		HighWaterUnix:  now.Unix(),
	}, 0600)

	fmt.Printf("Started %s (%s) on http://%s (non-root %d:%d, supervised)\n", slug, parsed.Manifest.ReleaseVersion, cfg.ListenAddr, cfg.ContainerUID, cfg.ContainerGID)
	fmt.Printf("Decrypted code is mounted read-only from RAM tmpfs (%d MB, noswap=%t).\n", tmpfsSize, mountRes.NoSwapEnabled)
	fmt.Println("Licensing supervision is active. Press Ctrl+C or send SIGTERM to stop and wipe tmpfs.")

	return superviseLoop(cfg, client, id, parsed, leaseResp, leasePath, statePath, &trustEnv.Bundle)
}

func superviseLoop(
	cfg *config.Config,
	client *licensing.Client,
	id *identity.Identity,
	parsed *artifact.ParsedArtifact,
	leaseResp *spec.SignedLeaseResponse,
	leasePath, statePath string,
	trust *spec.TrustBundle,
) (int, error) {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	startTime := time.Now()
	hbTicker := time.NewTicker(cfg.HeartbeatDuration())
	renewTicker := time.NewTicker(cfg.RenewCheckDuration())
	defer hbTicker.Stop()
	defer renewTicker.Stop()

	slug := parsed.Manifest.ProjectSlug

	// Fail-closed shutdown: never silently ignore stop/unmount errors.
	// On revocation/expiry, remove the local lease so a restart cannot reuse it,
	// while keeping compose/tracking state if cleanup fails so stop can retry.
	shutdownFailClosed := func(removeLease bool) error {
		if removeLease {
			if rmErr := os.Remove(leasePath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				fmt.Fprintf(os.Stderr, "warning: failed removing revoked/expired lease %s: %v\n", leasePath, rmErr)
			}
		}
		if err := runtime.ShutdownDeployment(cfg, slug); err != nil {
			return err
		}
		return nil
	}

	enforceShutdown := func(reason string, removeLease bool, successCode int, reasonErr error) (int, error) {
		fmt.Fprintf(os.Stderr, "%s — initiating fail-closed shutdown for %s.\n", reason, slug)
		err := shutdownFailClosed(removeLease)
		if err == nil {
			return successCode, reasonErr
		}
		// Keep supervision active on revocation/expiry cleanup failure so we retry rather than abandoning a running container.
		fmt.Fprintf(os.Stderr, "CRITICAL: fail-closed cleanup failed for %s: %v\n", slug, err)
		fmt.Fprintf(os.Stderr, "State preserved for recovery. Retry with: encrypt_platform stop --slug %s\n", slug)
		if !removeLease {
			return spec.ExitGeneral, fmt.Errorf("shutdown cleanup incomplete for %s: %w", slug, err)
		}
		retryTicker := time.NewTicker(15 * time.Second)
		defer retryTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				return spec.ExitGeneral, fmt.Errorf("supervisor terminated while cleanup for %s remained incomplete: %w", slug, err)
			case <-retryTicker.C:
				if retryErr := runtime.ShutdownDeployment(cfg, slug); retryErr == nil {
					fmt.Fprintf(os.Stderr, "Cleanup retry succeeded for %s.\n", slug)
					return successCode, reasonErr
				} else {
					err = retryErr
					fmt.Fprintf(os.Stderr, "CRITICAL: cleanup retry still failing for %s: %v\n", slug, retryErr)
				}
			}
		}
	}

	for {
		select {
		case <-ctx.Done():
			return enforceShutdown("Received termination signal", false, spec.ExitOK, nil)

		case <-hbTicker.C:
			now := time.Now().UTC()
			if vErr := licensing.CheckLeaseValidity(&leaseResp.Lease, now); vErr != nil {
				return enforceShutdown("Lease expired beyond grace period", false, spec.ExitLicenseDenied, vErr)
			}
			state := "running"
			errCode := ""
			if err := runtime.CheckContainerRuntimeHealth(ctx, cfg, slug); err != nil {
				state = "degraded"
				errCode = "HEALTHCHECK_FAILED"
			}
			hb, err := client.Heartbeat(
				leaseResp.InstallationID,
				id,
				&parsed.Manifest,
				state,
				int64(time.Since(startTime).Seconds()),
				cfg.ListenAddr,
				errCode,
			)
			if err == nil && hb.Action == "stop_revoke" {
				return enforceShutdown("License revoked by server", true, spec.ExitLicenseDenied, errors.New("revoked by licensing server"))
			}

		case <-renewTicker.C:
			now := time.Now().UTC()
			if licensing.NeedsRenewal(&leaseResp.Lease, now) {
				renewed, err := client.Renew(leaseResp.InstallationID, id, &parsed.Manifest, parsed.VerifiedCiphertextSHA256Hex)
				if err != nil {
					var apiErr *licensing.APIError
					if errors.As(err, &apiErr) && apiErr.IsRevoked() {
						return enforceShutdown("License revoked during renewal", true, spec.ExitLicenseDenied, err)
					}
					if vErr := licensing.CheckLeaseValidity(&leaseResp.Lease, now); vErr != nil {
						return enforceShutdown("Lease expired beyond grace period and renewal failed", false, spec.ExitLicenseDenied, vErr)
					}
					continue
				}
				if err := licensing.VerifySignedLease(renewed, trust); err == nil {
					leaseResp = renewed
					_ = licensing.SaveJSONAtomic(leasePath, renewed, 0600)
					_ = licensing.SaveJSONAtomic(statePath, &licensing.StateFile{
						InstallationID: renewed.InstallationID,
						ProjectSlug:    slug,
						ReleaseID:      parsed.Manifest.ReleaseID,
						SequenceNumber: parsed.Manifest.SequenceNumber,
						LastServerTime: renewed.ServerTime,
						HighWaterUnix:  now.Unix(),
					}, 0600)
				} else if vErr := licensing.CheckLeaseValidity(&leaseResp.Lease, now); vErr != nil {
					return enforceShutdown("Lease renewal signature invalid and current lease expired", false, spec.ExitSignatureInvalid, err)
				}
			}
		}
	}
}

func cmdRenew(args []string) (int, error) {
	fs := flag.NewFlagSet("renew", flag.ContinueOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "Config file path")
	if err := fs.Parse(args); err != nil {
		return spec.ExitUsage, err
	}
	if fs.NArg() < 1 {
		return spec.ExitUsage, errors.New("path to .secure artifact is required")
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return spec.ExitGeneral, err
	}
	trustEnv, err := licensing.LoadTrustBundle(cfg.TrustPath)
	if err != nil {
		return spec.ExitSignatureInvalid, err
	}
	parsed, err := artifact.OpenAndVerify(fs.Arg(0), &trustEnv.Bundle)
	if err != nil {
		return spec.ExitSignatureInvalid, err
	}
	slug := parsed.Manifest.ProjectSlug
	leasePath := filepath.Join(cfg.LeaseDir, slug+".lease.json")
	current, err := licensing.LoadLease(leasePath)
	if err != nil {
		return spec.ExitLicenseDenied, err
	}
	id, err := identity.Load(cfg.IdentityDir)
	if err != nil {
		return spec.ExitGeneral, err
	}
	defer id.Zero()

	client, err := licensing.NewClient(cfg.ServerURL, cfg.AllowInsecureHTTP)
	if err != nil {
		return spec.ExitUsage, err
	}
	renewed, err := client.Renew(current.InstallationID, id, &parsed.Manifest, parsed.VerifiedCiphertextSHA256Hex)
	if err != nil {
		return spec.ExitLicenseDenied, err
	}
	if err := licensing.VerifySignedLease(renewed, &trustEnv.Bundle); err != nil {
		return spec.ExitSignatureInvalid, err
	}
	if err := licensing.SaveJSONAtomic(leasePath, renewed, 0600); err != nil {
		return spec.ExitGeneral, err
	}
	fmt.Printf("Renewed lease for %s; expires %s\n", slug, renewed.Lease.ExpiresAt)
	return spec.ExitOK, nil
}

func cmdStatus(args []string) (int, error) {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "Config file path")
	slug := fs.String("slug", "", "Project slug")
	healthPath := fs.String("health-path", "", "Optional application-level HTTP healthcheck path (e.g. /up)")
	listenOverride := fs.String("listen", "", "Optional IPv4 loopback listen address override")
	if err := fs.Parse(args); err != nil {
		return spec.ExitUsage, err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return spec.ExitGeneral, err
	}
	if *listenOverride != "" {
		cfg.ListenAddr = *listenOverride
	}
	if err := config.ValidateIPv4LoopbackAddr(cfg.ListenAddr); err != nil {
		return spec.ExitUsage, err
	}
	if *slug != "" {
		leasePath := filepath.Join(cfg.LeaseDir, *slug+".lease.json")
		if lease, err := licensing.LoadLease(leasePath); err == nil {
			fmt.Printf("Project  : %s\n", *slug)
			fmt.Printf("Lease ID : %s\n", lease.Lease.LeaseID)
			fmt.Printf("Expires  : %s\n", lease.Lease.ExpiresAt)
		} else {
			fmt.Printf("Project  : %s (no local lease)\n", *slug)
		}
		if err := runtime.CheckContainerRuntimeHealth(context.Background(), cfg, *slug); err != nil {
			fmt.Printf("Runtime  : unhealthy (%v)\n", err)
		} else {
			fmt.Printf("Runtime  : healthy (Nginx + PHP-FPM)\n")
		}
	}
	if *healthPath != "" {
		if err := runtime.CheckHealth(cfg.ListenAddr, *healthPath); err != nil {
			fmt.Printf("App      : unreachable on http://%s%s (%v)\n", cfg.ListenAddr, *healthPath, err)
		} else {
			fmt.Printf("App      : OK on http://%s%s\n", cfg.ListenAddr, *healthPath)
		}
	} else if *slug == "" {
		fmt.Printf("Health   : pass --slug <slug> for runtime health or --health-path </path> for app-level HTTP check\n")
	}
	return spec.ExitOK, nil
}

func cmdStop(args []string) (int, error) {
	fs := flag.NewFlagSet("stop", flag.ContinueOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "Config file path")
	slug := fs.String("slug", "", "Project slug to stop")
	if err := fs.Parse(args); err != nil {
		return spec.ExitUsage, err
	}
	if *slug == "" {
		return spec.ExitUsage, errors.New("--slug is required")
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return spec.ExitGeneral, err
	}
	if err := runtime.ShutdownDeployment(cfg, *slug); err != nil {
		return spec.ExitGeneral, fmt.Errorf("failed stopping and cleaning up %s (state preserved for retry): %w", *slug, err)
	}
	fmt.Printf("Stopped %s, verified container exit, and wiped RAM tmpfs. Persistent data at %s was preserved.\n", *slug, runtime.AppDataPath(cfg, *slug))
	return spec.ExitOK, nil
}

func cmdUninstall(args []string) (int, error) {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "Config file path")
	if err := fs.Parse(args); err != nil {
		return spec.ExitUsage, err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return spec.ExitGeneral, err
	}
	appsDir := filepath.Join(cfg.RunRoot, "apps")
	if entries, readErr := os.ReadDir(appsDir); readErr == nil {
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			appDir := runtime.AppTmpfsPath(cfg, entry.Name())
			if mounted, mErr := runtime.IsMounted(appDir); mErr != nil || mounted {
				return spec.ExitGeneral, fmt.Errorf("refusing uninstall while %s may still be mounted (stop deployments first)", appDir)
			}
		}
	}
	_ = os.RemoveAll(cfg.RunRoot)
	_ = os.RemoveAll(cfg.LeaseDir)
	_ = os.RemoveAll(cfg.StateDir)
	_ = os.RemoveAll(filepath.Dir(*cfgPath))
	fmt.Println("Removed encrypt_platform config, leases, and tmpfs workspace.")
	fmt.Printf("Persistent client data preserved at: %s\n", cfg.DataRoot)
	fmt.Println("Existing system Docker daemon and services were NOT modified.")
	return spec.ExitOK, nil
}
