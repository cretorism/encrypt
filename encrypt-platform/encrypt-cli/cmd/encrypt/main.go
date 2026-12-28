package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"encrypt-platform/encrypt-cli/internal/api"
	"encrypt-platform/encrypt-cli/internal/archive"
	"encrypt-platform/encrypt-cli/internal/artifact"
	"encrypt-platform/encrypt-cli/internal/config"
	"encrypt-platform/encrypt-cli/internal/crypto"
	"encrypt-platform/encrypt-cli/internal/detect"
	"encrypt-platform/encrypt-cli/internal/spec"
)

const cliVersion = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(spec.ExitUsage)
	}

	sub := os.Args[1]
	var err error
	var code int

	switch sub {
	case "version", "-v", "--version":
		fmt.Printf("encrypt %s (artifact spec v%s)\n", cliVersion, spec.ManifestSpecVersion)
		return
	case "help", "-h", "--help":
		printUsage()
		return
	case "keygen":
		code, err = cmdKeygen(os.Args[2:])
	case "login":
		code, err = cmdLogin(os.Args[2:])
	case "init":
		code, err = cmdInit(os.Args[2:])
	case "verify":
		code, err = cmdVerify(os.Args[2:])
	case "publish":
		code, err = cmdPublish(os.Args[2:])
	case "build":
		code, err = cmdBuild(os.Args[2:])
	default:
		// Support primary workflow directly: `encrypt my_laravel_full_app_folder`
		if !strings.HasPrefix(sub, "-") {
			code, err = cmdBuild(os.Args[1:])
		} else {
			printUsage()
			os.Exit(spec.ExitUsage)
		}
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
	fmt.Println(`Encrypt Platform Developer CLI (` + cliVersion + `)

Usage:
  encrypt <app_folder> [flags]           Detect, package, encrypt, and sign -> <app_folder>.secure
  encrypt keygen --out <dir>             Generate Ed25519 release signing keypair
  encrypt login --server <url>           Configure Control Plane URL & scoped CLI token
  encrypt init [app_folder]              Create encrypt.json for a Laravel project
  encrypt verify <artifact.secure>       Verify header, canonical manifest, signature & digest
  encrypt publish <artifact.secure>      Register built release manifest & sealed DEK envelope
  encrypt version                        Print CLI version`)
}

func cmdKeygen(args []string) (int, error) {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	outDir := fs.String("out", ".", "Directory to write Ed25519 release signing keypair")
	if err := fs.Parse(args); err != nil {
		return spec.ExitUsage, err
	}
	if err := os.MkdirAll(*outDir, 0700); err != nil {
		return spec.ExitGeneral, err
	}
	privPath := filepath.Join(*outDir, "release_ed25519.key")
	pubPath := filepath.Join(*outDir, "release_ed25519.pub")
	if _, err := os.Stat(privPath); err == nil {
		return spec.ExitGeneral, fmt.Errorf("refusing to overwrite existing key: %s", privPath)
	}
	privB64, pubB64, err := crypto.GenerateEd25519Keypair()
	if err != nil {
		return spec.ExitGeneral, err
	}
	if err := os.WriteFile(privPath, []byte(privB64+"\n"), 0400); err != nil {
		return spec.ExitGeneral, err
	}
	if err := os.WriteFile(pubPath, []byte(pubB64+"\n"), 0644); err != nil {
		return spec.ExitGeneral, err
	}
	fmt.Printf("Private key (keep offline/0400): %s\n", privPath)
	fmt.Printf("Public key  (register in dashboard): %s\n", pubPath)
	fmt.Printf("Public key (base64): %s\n", pubB64)
	return spec.ExitOK, nil
}

func cmdLogin(args []string) (int, error) {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	serverURL := fs.String("server", "", "Control Plane base URL (e.g. https://license.example.com)")
	token := fs.String("token", "", "Scoped developer CLI Sanctum token (or pass via ENCRYPT_CLI_TOKEN)")
	keyID := fs.String("signing-key-id", "", "Default registered Ed25519 release signing key ID")
	keyPath := fs.String("signing-key", "", "Default path to release_ed25519.key")
	allowHTTP := fs.Bool("allow-insecure-http", false, "DEVELOPMENT ONLY: allow non-loopback http:// Control Plane URL")
	if err := fs.Parse(args); err != nil {
		return spec.ExitUsage, err
	}
	if *serverURL == "" {
		return spec.ExitUsage, errors.New("--server is required")
	}
	tok := *token
	if tok == "" {
		tok = os.Getenv("ENCRYPT_CLI_TOKEN")
	}
	if tok == "" {
		fmt.Print("Enter scoped developer CLI token: ")
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil {
			return spec.ExitGeneral, err
		}
		tok = strings.TrimSpace(line)
	}
	if tok == "" {
		return spec.ExitUsage, errors.New("CLI token cannot be empty")
	}

	insecure := *allowHTTP || os.Getenv("ENCRYPT_ALLOW_INSECURE_HTTP") == "1"
	if insecure && strings.HasPrefix(strings.ToLower(*serverURL), "http://") {
		fmt.Fprintln(os.Stderr, "WARNING: insecure http:// enabled for developer CLI login. Do NOT use in production.")
	}
	client, err := api.NewClient(*serverURL, tok, insecure)
	if err != nil {
		return spec.ExitUsage, err
	}
	projects, err := client.ListProjects()
	if err != nil {
		return spec.ExitNetwork, fmt.Errorf("failed to verify token against control plane: %w", err)
	}
	if err := config.SaveCLIConfig(&config.CLIConfig{
		ServerURL:         strings.TrimRight(*serverURL, "/"),
		Token:             tok,
		SigningKeyID:      *keyID,
		SigningKey:        *keyPath,
		AllowInsecureHTTP: insecure,
	}); err != nil {
		return spec.ExitGeneral, err
	}
	cfgPath, _ := config.CLIConfigPath()
	fmt.Printf("Saved credentials (0600) to %s (%d accessible project(s)).\n", cfgPath, len(projects))
	return spec.ExitOK, nil
}

func cmdInit(args []string) (int, error) {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	projectID := fs.String("project-id", "", "Project UUID from Control Plane")
	version := fs.String("version", "1.0.0", "Initial SemVer release version")
	keyID := fs.String("signing-key-id", "", "Registered Ed25519 signing key ID")
	keyPath := fs.String("signing-key", "", "Path to release_ed25519.key")
	tmpfsMB := fs.Int("tmpfs-mb", 512, "Recommended RAM tmpfs size in MB")
	if err := fs.Parse(args); err != nil {
		return spec.ExitUsage, err
	}
	dir := "."
	if fs.NArg() > 0 {
		dir = fs.Arg(0)
	}
	info, err := detect.DetectLaravel(dir)
	if err != nil {
		return spec.ExitArtifactInvalid, err
	}
	cfg := &config.ProjectConfig{
		ProjectID:      *projectID,
		ProjectSlug:    info.Slug,
		ReleaseVersion: *version,
		SigningKeyID:   *keyID,
		SigningKeyPath: *keyPath,
		TmpfsMB:        *tmpfsMB,
	}
	if err := config.SaveProjectConfig(info.RootDir, cfg); err != nil {
		return spec.ExitGeneral, err
	}
	fmt.Printf("Initialized %s (slug: %s, Laravel: %s, PHP: %s)\n",
		filepath.Join(info.RootDir, "encrypt.json"), info.Slug, info.FrameworkVersion, info.PHPVersion)
	return spec.ExitOK, nil
}

func cmdBuild(args []string) (int, error) {
	if len(args) == 0 {
		return spec.ExitUsage, errors.New("app folder path is required")
	}
	appDir := args[0]
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	outPath := fs.String("out", "", "Output .secure path (defaults to <app_folder>.secure)")
	projectID := fs.String("project-id", "", "Project UUID")
	projectSlug := fs.String("project-slug", "", "Project slug")
	version := fs.String("version", "", "Release SemVer version (e.g. 1.0.0)")
	seq := fs.Int64("sequence", 0, "Monotonic sequence number (auto-fetched from server if logged in)")
	kekID := fs.String("kek-id", "", "Server X25519 KEK ID (auto-fetched if logged in)")
	kekPub := fs.String("kek-pub", "", "Server X25519 KEK public key base64 (auto-fetched if logged in)")
	keyID := fs.String("signing-key-id", "", "Registered Ed25519 release signing key ID")
	keyPath := fs.String("signing-key", "", "Path to Ed25519 release signing private key")
	tmpfsMB := fs.Int("tmpfs-mb", 0, "Recommended RAM tmpfs size in MB")
	allowSecrets := fs.Bool("allow-secrets", false, "Bypass secret file detection (recorded as a warning in signed manifest metadata)")
	allowHTTP := fs.Bool("allow-insecure-http", false, "DEVELOPMENT ONLY: allow non-loopback http:// Control Plane URL")
	publish := fs.Bool("publish", false, "Immediately register release manifest & sealed DEK with Control Plane")
	if err := fs.Parse(args[1:]); err != nil {
		return spec.ExitUsage, err
	}

	absAppDir, err := filepath.Abs(appDir)
	if err != nil {
		return spec.ExitGeneral, err
	}

	projCfg, _ := config.LoadProjectConfig(absAppDir)
	cliCfg, _ := config.LoadCLIConfig()

	if *projectID == "" && projCfg != nil {
		*projectID = projCfg.ProjectID
	}
	if *projectSlug == "" && projCfg != nil {
		*projectSlug = projCfg.ProjectSlug
	}
	if *version == "" {
		if projCfg != nil && projCfg.ReleaseVersion != "" {
			*version = projCfg.ReleaseVersion
		} else {
			*version = "1.0.0"
		}
	}
	if *keyID == "" {
		if projCfg != nil && projCfg.SigningKeyID != "" {
			*keyID = projCfg.SigningKeyID
		} else if cliCfg != nil {
			*keyID = cliCfg.SigningKeyID
		}
	}
	if *keyPath == "" {
		if projCfg != nil && projCfg.SigningKeyPath != "" {
			*keyPath = projCfg.SigningKeyPath
		} else if cliCfg != nil {
			*keyPath = cliCfg.SigningKey
		}
	}
	if *tmpfsMB == 0 && projCfg != nil {
		*tmpfsMB = projCfg.TmpfsMB
	}

	var apiClient *api.Client
	if cliCfg != nil && cliCfg.ServerURL != "" && cliCfg.Token != "" {
		insecure := *allowHTTP || cliCfg.AllowInsecureHTTP || os.Getenv("ENCRYPT_ALLOW_INSECURE_HTTP") == "1"
		apiClient, err = api.NewClient(cliCfg.ServerURL, cliCfg.Token, insecure)
		if err != nil {
			return spec.ExitUsage, err
		}
	}

	if (*kekID == "" || *kekPub == "") && apiClient != nil {
		kekResp, err := apiClient.FetchServerKEK()
		if err != nil {
			return spec.ExitNetwork, fmt.Errorf("failed to fetch server KEK: %w", err)
		}
		*kekID = kekResp.ServerKEKID
		*kekPub = kekResp.PublicKeyB64
	}

	if *seq == 0 {
		if apiClient != nil && *projectSlug != "" {
			seqResp, err := apiClient.FetchNextSequence(*projectSlug)
			if err != nil {
				return spec.ExitNetwork, fmt.Errorf("failed to fetch next sequence number: %w", err)
			}
			*seq = seqResp.NextSequenceNumber
			if *projectID == "" {
				*projectID = seqResp.ProjectID
			}
		} else {
			return spec.ExitUsage, errors.New("--sequence <n> is required for offline builds (or run `encrypt login` to fetch the next monotonic sequence from the Control Plane)")
		}
	}
	if *seq < 1 {
		return spec.ExitUsage, errors.New("--sequence must be >= 1")
	}
	if *allowSecrets {
		fmt.Fprintln(os.Stderr, "WARNING: --allow-secrets enabled. Secret file exclusion checks are bypassed and this warning will be recorded in the signed manifest metadata.")
	}

	if *projectID == "" {
		return spec.ExitUsage, errors.New("--project-id is required (or configure encrypt.json)")
	}
	if *keyPath == "" || *keyID == "" {
		return spec.ExitUsage, errors.New("--signing-key and --signing-key-id are required (run `encrypt keygen` first)")
	}
	if *kekID == "" || *kekPub == "" {
		return spec.ExitUsage, errors.New("--kek-id and --kek-pub are required (or run `encrypt login` first)")
	}

	privKey, err := crypto.LoadEd25519PrivateKey(*keyPath)
	if err != nil {
		return spec.ExitGeneral, err
	}
	defer crypto.Zero(privKey)

	output := *outPath
	if output == "" {
		output = strings.TrimRight(absAppDir, string(filepath.Separator)) + ".secure"
	}

	res, err := artifact.Build(artifact.BuildOptions{
		AppDir:         absAppDir,
		OutputPath:     output,
		ProjectID:      *projectID,
		ProjectSlug:    *projectSlug,
		ReleaseVersion: *version,
		SequenceNumber: *seq,
		ServerKEKID:    *kekID,
		ServerKEKPub:   *kekPub,
		SigningKeyID:   *keyID,
		SigningPrivKey: privKey,
		TmpfsMB:        *tmpfsMB,
		BuilderVersion: cliVersion,
		AllowSecrets:   *allowSecrets,
	})
	if err != nil {
		var secErr *archive.SecretDetectedError
		if errors.As(err, &secErr) {
			return spec.ExitSecretDetected, err
		}
		return spec.ExitGeneral, err
	}

	fmt.Printf("Built artifact: %s\n", res.OutputPath)
	fmt.Printf("  Release ID : %s\n", res.Manifest.ReleaseID)
	fmt.Printf("  Version    : %s (seq %d)\n", res.Manifest.ReleaseVersion, res.Manifest.SequenceNumber)
	fmt.Printf("  Size       : %d bytes (%d chunk(s), %d file(s))\n",
		res.ArtifactSize, res.Manifest.Encryption.TotalChunks, res.Manifest.Payload.FileCount)
	fmt.Printf("  SHA-256    : %s\n", res.Manifest.Payload.ArchiveSHA256Hex)

	if *publish {
		if apiClient == nil {
			return spec.ExitUsage, errors.New("cannot --publish without running `encrypt login` first")
		}
		if err := apiClient.PublishRelease(res.Manifest, res.Signature); err != nil {
			return spec.ExitNetwork, fmt.Errorf("artifact built locally, but publish failed: %w", err)
		}
		fmt.Println("Published release manifest and sealed DEK envelope to Control Plane.")
	}

	return spec.ExitOK, nil
}

func cmdVerify(args []string) (int, error) {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	pubKey := fs.String("pubkey", "", "Base64 raw 32-byte Ed25519 release signing public key")
	pubKeyFile := fs.String("pubkey-file", "", "Path to release_ed25519.pub")
	if err := fs.Parse(args); err != nil {
		return spec.ExitUsage, err
	}
	if fs.NArg() < 1 {
		return spec.ExitUsage, errors.New("artifact.secure path is required")
	}

	pub := strings.TrimSpace(*pubKey)
	if pub == "" && *pubKeyFile != "" {
		raw, err := os.ReadFile(*pubKeyFile)
		if err != nil {
			return spec.ExitGeneral, err
		}
		pub = strings.TrimSpace(string(raw))
	}

	verified, err := artifact.ReadAndVerify(fs.Arg(0), pub)
	if err != nil {
		if strings.Contains(err.Error(), "signature") {
			return spec.ExitSignatureInvalid, err
		}
		return spec.ExitArtifactInvalid, err
	}

	fmt.Printf("Artifact OK: %s\n", fs.Arg(0))
	fmt.Printf("  Project    : %s (%s)\n", verified.Manifest.ProjectSlug, verified.Manifest.ProjectID)
	fmt.Printf("  Release    : %s (seq %d, id %s)\n",
		verified.Manifest.ReleaseVersion, verified.Manifest.SequenceNumber, verified.Manifest.ReleaseID)
	fmt.Printf("  SigningKey : %s\n", verified.Manifest.Signing.SigningKeyID)
	if pub != "" {
		fmt.Println("  Signature  : VERIFIED (Ed25519)")
	} else {
		fmt.Println("  Signature  : NOT CHECKED (supply --pubkey or --pubkey-file)")
	}
	return spec.ExitOK, nil
}

func cmdPublish(args []string) (int, error) {
	fs := flag.NewFlagSet("publish", flag.ContinueOnError)
	allowHTTP := fs.Bool("allow-insecure-http", false, "DEVELOPMENT ONLY: allow non-loopback http:// Control Plane URL")
	if err := fs.Parse(args); err != nil {
		return spec.ExitUsage, err
	}
	if fs.NArg() < 1 {
		return spec.ExitUsage, errors.New("artifact.secure path is required")
	}
	cliCfg, err := config.LoadCLIConfig()
	if err != nil {
		return spec.ExitUsage, errors.New("not logged in; run `encrypt login --server <url>` first")
	}
	verified, err := artifact.ReadAndVerify(fs.Arg(0), "")
	if err != nil {
		return spec.ExitArtifactInvalid, err
	}
	insecure := *allowHTTP || cliCfg.AllowInsecureHTTP || os.Getenv("ENCRYPT_ALLOW_INSECURE_HTTP") == "1"
	client, err := api.NewClient(cliCfg.ServerURL, cliCfg.Token, insecure)
	if err != nil {
		return spec.ExitUsage, err
	}
	if err := client.PublishRelease(verified.Manifest, verified.Signature); err != nil {
		return spec.ExitNetwork, err
	}
	fmt.Printf("Published release %s (%s, seq %d) to %s\n",
		verified.Manifest.ReleaseID, verified.Manifest.ReleaseVersion, verified.Manifest.SequenceNumber, cliCfg.ServerURL)
	return spec.ExitOK, nil
}
