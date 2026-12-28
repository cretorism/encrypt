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
	case "trust":
		code, err = cmdTrust(os.Args[2:])
	case "activate":
		code, err = cmdActivate(os.Args[2:])
	case "open":
		code, err = cmdOpen(os.Args[2:], false)
	case "daemon":
		code, err = cmdOpen(os.Args[2:], true)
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
  encrypt_platform install [--server <url>]             Create isolated dirs, config & device identity
  encrypt_platform trust --server <url> --pin-fingerprint <sha256:...>  Fetch & verify Control Plane trust bundle
  encrypt_platform trust --server <url> --pin-key <base64>              Verify using pinned Ed25519 public key
  encrypt_platform trust --server <url> --dev-insecure-tofu             DEV ONLY: unauthenticated first-use trust
  encrypt_platform activate <file.secure> [--license]                   Enroll VPS & obtain initial 14-day signed lease
  encrypt_platform open <file.secure>                                   Verify, lease, decrypt to tmpfs, launch at 127.0.0.1:18080
  encrypt_platform daemon --artifact <file.secure>                      Supervise app, renew lease & send heartbeats
  encrypt_platform status [--slug <slug>] [--health-path </up>]         Show active lease & local healthcheck status
  encrypt_platform renew <file.secure>                                  Force immediate 14-day lease renewal
  encrypt_platform stop --slug <slug>                                   Stop container & wipe RAM tmpfs (keeps data)
  encrypt_platform uninstall                                            Remove config/dirs (preserves persistent data)`)
}

func cmdInstall(args []string) (int, error) {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "Config file path")
	serverURL := fs.String("server", "", "Control Plane base URL (https://license.example.com)")
	listenAddr := fs.String("listen", config.DefaultListenAddr, "Loopback listen address")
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

	// Pre-flight check: refuse non-loopback or occupied port; never touch existing Docker.
	if err := runtime.CheckPortAvailable(cfg.ListenAddr); err != nil {
		return spec.ExitPortConflict, err
	}

	for _, dir := range []string{
		filepath.Dir(*cfgPath),
		cfg.IdentityDir,
		cfg.RunRoot,
		cfg.DataRoot,
		cfg.LeaseDir,
		cfg.StateDir,
		cfg.ArtifactDir,
		cfg.DockerDataRoot,
	} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return spec.ExitGeneral, fmt.Errorf("failed creating %s: %w", dir, err)
		}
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
	fmt.Println("Pre-flight OK: existing system Docker daemon and services were NOT modified.")
	fmt.Println("Next: run `encrypt_platform trust --server <url>` and start isolated dockerd on " + cfg.DockerSocket)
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

func cmdOpen(args []string, daemonMode bool) (int, error) {
	fs := flag.NewFlagSet("open", flag.ContinueOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "Config file path")
	artifactFlag := fs.String("artifact", "", "Path to .secure artifact")
	licenseKey := fs.String("license", "", "Optional license key for first-time activation")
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
		_ = licensing.SaveJSONAtomic(leasePath, leaseResp, 0600)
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
			_ = licensing.SaveJSONAtomic(leasePath, leaseResp, 0600)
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
	appDir := runtime.AppTmpfsPath(cfg, slug)
	if err := runtime.MountTmpfs(appDir, tmpfsSize); err != nil {
		crypto.Zero(dek)
		return spec.ExitRuntimeMissing, err
	}

	decryptErr := artifact.DecryptAndExtract(parsed, dek, appDir)
	crypto.Zero(dek) // Zero plaintext DEK immediately after extraction!
	if decryptErr != nil {
		_ = runtime.UnmountAndWipe(appDir)
		return spec.ExitArtifactInvalid, decryptErr
	}

	if _, err := runtime.WriteIsolatedCompose(cfg, slug, cfg.ListenAddr); err != nil {
		_ = runtime.UnmountAndWipe(appDir)
		return spec.ExitGeneral, err
	}
	if err := runtime.StartContainer(cfg, slug); err != nil {
		_ = runtime.UnmountAndWipe(appDir)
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

	fmt.Printf("Started %s (%s) on http://%s\n", slug, parsed.Manifest.ReleaseVersion, cfg.ListenAddr)
	fmt.Printf("Decrypted code is mounted read-only from RAM tmpfs (%d MB).\n", tmpfsSize)

	if !daemonMode {
		return spec.ExitOK, nil
	}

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
	appDir := runtime.AppTmpfsPath(cfg, slug)

	shutdownWipe := func(removeLease bool) {
		_ = runtime.StopContainer(cfg, slug)
		_ = runtime.UnmountAndWipe(appDir)
		if removeLease {
			_ = os.Remove(leasePath)
		}
	}

	for {
		select {
		case <-ctx.Done():
			shutdownWipe(false)
			return spec.ExitOK, nil

		case <-hbTicker.C:
			state := "running"
			errCode := ""
			if err := runtime.CheckHealth(cfg.ListenAddr, parsed.Manifest.App.HealthcheckPath); err != nil {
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
				fmt.Fprintln(os.Stderr, "License revoked by server. Stopping and wiping tmpfs.")
				shutdownWipe(true)
				return spec.ExitLicenseDenied, errors.New("revoked by licensing server")
			}

		case <-renewTicker.C:
			now := time.Now().UTC()
			if licensing.NeedsRenewal(&leaseResp.Lease, now) {
				renewed, err := client.Renew(leaseResp.InstallationID, id, &parsed.Manifest, parsed.VerifiedCiphertextSHA256Hex)
				if err != nil {
					var apiErr *licensing.APIError
					if errors.As(err, &apiErr) && apiErr.IsRevoked() {
						shutdownWipe(true)
						return spec.ExitLicenseDenied, err
					}
					if vErr := licensing.CheckLeaseValidity(&leaseResp.Lease, now); vErr != nil {
						shutdownWipe(false)
						return spec.ExitLicenseDenied, vErr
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
	_ = licensing.SaveJSONAtomic(leasePath, renewed, 0600)
	fmt.Printf("Renewed lease for %s; expires %s\n", slug, renewed.Lease.ExpiresAt)
	return spec.ExitOK, nil
}

func cmdStatus(args []string) (int, error) {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "Config file path")
	slug := fs.String("slug", "", "Project slug")
	healthPath := fs.String("health-path", "/up", "Healthcheck path override")
	if err := fs.Parse(args); err != nil {
		return spec.ExitUsage, err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return spec.ExitGeneral, err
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
	}
	if err := runtime.CheckHealth(cfg.ListenAddr, *healthPath); err != nil {
		fmt.Printf("Health   : unreachable on http://%s (%v)\n", cfg.ListenAddr, err)
	} else {
		fmt.Printf("Health   : OK on http://%s\n", cfg.ListenAddr)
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
	if err := runtime.StopContainer(cfg, *slug); err != nil {
		fmt.Fprintf(os.Stderr, "warning: %s\n", err)
	}
	if err := runtime.UnmountAndWipe(runtime.AppTmpfsPath(cfg, *slug)); err != nil {
		return spec.ExitGeneral, err
	}
	fmt.Printf("Stopped %s and wiped RAM tmpfs. Persistent data at %s was preserved.\n", *slug, runtime.AppDataPath(cfg, *slug))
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
	_ = os.RemoveAll(cfg.RunRoot)
	_ = os.RemoveAll(cfg.LeaseDir)
	_ = os.RemoveAll(cfg.StateDir)
	_ = os.RemoveAll(filepath.Dir(*cfgPath))
	fmt.Println("Removed encrypt_platform config, leases, and tmpfs workspace.")
	fmt.Printf("Persistent client data preserved at: %s\n", cfg.DataRoot)
	fmt.Println("Existing system Docker daemon and services were NOT modified.")
	return spec.ExitOK, nil
}
