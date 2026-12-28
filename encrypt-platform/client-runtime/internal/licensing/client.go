package licensing

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"encrypt-platform/client-runtime/internal/crypto"
	"encrypt-platform/client-runtime/internal/identity"
	"encrypt-platform/client-runtime/internal/spec"
)

const ClockRollbackTolerance = 5 * time.Minute

type APIError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Status  int    `json:"-"`
}

func (e *APIError) Error() string {
	return fmt.Sprintf("%s (%d): %s", e.Code, e.Status, e.Message)
}

func (e *APIError) IsRevoked() bool {
	return e.Code == "LICENSE_REVOKED" || e.Code == "INSTALLATION_REVOKED" || e.Code == "RELEASE_REVOKED" || e.Code == "LICENSE_SUSPENDED"
}

type SignedTrustEnvelope struct {
	Bundle       spec.TrustBundle `json:"bundle"`
	SigningKeyID string           `json:"signing_key_id"`
	SignatureB64 string           `json:"signature_b64"`
}

type ChallengeResponse struct {
	ChallengeID string `json:"challenge_id"`
	NonceB64    string `json:"nonce_b64"`
	ExpiresAt   string `json:"expires_at"`
	ServerTime  string `json:"server_time"`
}

type HeartbeatResponse struct {
	Action     string `json:"action"`
	ServerTime string `json:"server_time"`
}

type StateFile struct {
	InstallationID string `json:"installation_id"`
	ProjectSlug    string `json:"project_slug"`
	ReleaseID      string `json:"release_id"`
	SequenceNumber int64  `json:"sequence_number"`
	LastServerTime string `json:"last_server_time"`
	HighWaterUnix  int64  `json:"high_water_unix"`
}

type Client struct {
	BaseURL string
	HTTP    *http.Client
}

func NewClient(serverURL string) (*Client, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(serverURL), "/")
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid server URL: %s", serverURL)
	}
	return &Client{
		BaseURL: trimmed + "/api/v1",
		HTTP:    &http.Client{Timeout: 30 * time.Second},
	}, nil
}

func (c *Client) FetchTrustBundle() (*SignedTrustEnvelope, error) {
	var out SignedTrustEnvelope
	if err := c.doJSON(http.MethodGet, "/public/trust-bundle", nil, &out); err != nil {
		return nil, err
	}
	if err := VerifyTrustBundle(&out, ""); err != nil {
		return nil, err
	}
	return &out, nil
}

func VerifyTrustBundle(env *SignedTrustEnvelope, pinnedKeyPubB64 string) error {
	jcs, err := crypto.CanonicalJSON(env.Bundle)
	if err != nil {
		return err
	}
	pub := pinnedKeyPubB64
	if pub == "" {
		for _, k := range env.Bundle.LicensingSigningKeys {
			if k.KeyID == env.SigningKeyID && k.Status == "active" {
				pub = k.PublicKeyB64
				break
			}
		}
	}
	if pub == "" {
		return fmt.Errorf("trust bundle signing key %q not found or inactive", env.SigningKeyID)
	}
	if !crypto.VerifyCanonicalJSON(spec.TrustSignDomain, jcs, env.SignatureB64, pub) {
		return errors.New("trust bundle Ed25519 signature verification failed")
	}
	return nil
}

func VerifySignedLease(resp *spec.SignedLeaseResponse, trust *spec.TrustBundle) error {
	var pub string
	for _, k := range trust.LicensingSigningKeys {
		if k.KeyID == resp.Lease.SigningKeyID && k.Status == "active" {
			pub = k.PublicKeyB64
			break
		}
	}
	if pub == "" {
		return fmt.Errorf("unknown or inactive licensing signing key: %s", resp.Lease.SigningKeyID)
	}
	jcs, err := crypto.CanonicalJSON(resp.Lease)
	if err != nil {
		return err
	}
	if !crypto.VerifyCanonicalJSON(spec.LeaseSignDomain, jcs, resp.SignatureB64, pub) {
		return errors.New("lease Ed25519 signature verification failed")
	}
	return nil
}

func CheckLeaseValidity(lease *spec.Lease, now time.Time) error {
	exp, err := time.Parse(time.RFC3339, lease.ExpiresAt)
	if err != nil {
		return fmt.Errorf("invalid lease expires_at: %w", err)
	}
	graceEnd := exp.Add(time.Duration(lease.GracePeriodSeconds) * time.Second)
	if now.After(graceEnd) {
		return errors.New("lease expired beyond grace period")
	}
	return nil
}

func NeedsRenewal(lease *spec.Lease, now time.Time) bool {
	renewAt, err := time.Parse(time.RFC3339, lease.RenewAfter)
	if err != nil {
		return true
	}
	return !now.Before(renewAt)
}

func DetectClockRollback(state *StateFile, now time.Time) error {
	if state == nil || state.HighWaterUnix == 0 {
		return nil
	}
	high := time.Unix(state.HighWaterUnix, 0).UTC()
	if now.Add(ClockRollbackTolerance).Before(high) {
		return fmt.Errorf("clock rollback detected: now=%s high_water=%s", now.UTC().Format(time.RFC3339), high.Format(time.RFC3339))
	}
	return nil
}

func (c *Client) RequestChallenge(fingerprint, purpose string) (*ChallengeResponse, error) {
	var out ChallengeResponse
	err := c.doJSON(http.MethodPost, "/runtime/challenge", map[string]any{
		"installation_fingerprint": fingerprint,
		"purpose":                  purpose,
	}, &out)
	return &out, err
}

func (c *Client) Activate(licenseKey string, id *identity.Identity, manifest *spec.Manifest, runtimeVersion string) (*spec.SignedLeaseResponse, error) {
	ch, err := c.RequestChallenge(id.Fingerprint(), "activate")
	if err != nil {
		return nil, err
	}
	hostname, _ := os.Hostname()
	sig := id.SignChallenge(ch.ChallengeID, ch.NonceB64, manifest.ReleaseID, manifest.ProjectID)

	var out spec.SignedLeaseResponse
	err = c.doJSON(http.MethodPost, "/runtime/activate", map[string]any{
		"license_key":  licenseKey,
		"challenge_id": ch.ChallengeID,
		"nonce_b64":    ch.NonceB64,
		"installation": map[string]any{
			"hostname":               hostname,
			"os":                     runtime.GOOS,
			"arch":                   runtime.GOARCH,
			"auth_pubkey_ed25519_b64": id.AuthPubB64,
			"seal_pubkey_x25519_b64":  id.SealPubB64,
			"runtime_version":        runtimeVersion,
			"signature_b64":          sig,
		},
		"release": map[string]any{
			"project_id":      manifest.ProjectID,
			"release_id":      manifest.ReleaseID,
			"sequence_number": manifest.SequenceNumber,
		},
	}, &out)
	return &out, err
}

func (c *Client) Renew(installationID string, id *identity.Identity, manifest *spec.Manifest) (*spec.SignedLeaseResponse, error) {
	ch, err := c.RequestChallenge(id.Fingerprint(), "renew")
	if err != nil {
		return nil, err
	}
	sig := id.SignChallenge(ch.ChallengeID, ch.NonceB64, manifest.ReleaseID, manifest.ProjectID)

	var out spec.SignedLeaseResponse
	err = c.doJSON(http.MethodPost, "/runtime/leases/renew", map[string]any{
		"installation_id": installationID,
		"challenge_id":    ch.ChallengeID,
		"nonce_b64":       ch.NonceB64,
		"signature_b64":   sig,
		"release": map[string]any{
			"project_id":      manifest.ProjectID,
			"release_id":      manifest.ReleaseID,
			"sequence_number": manifest.SequenceNumber,
		},
	}, &out)
	return &out, err
}

func (c *Client) Heartbeat(installationID string, id *identity.Identity, manifest *spec.Manifest, state string, uptimeSec int64, listenAddr, errCode string) (*HeartbeatResponse, error) {
	ch, err := c.RequestChallenge(id.Fingerprint(), "heartbeat")
	if err != nil {
		return nil, err
	}
	sig := id.SignChallenge(ch.ChallengeID, ch.NonceB64, manifest.ReleaseID, manifest.ProjectID)

	var out HeartbeatResponse
	err = c.doJSON(http.MethodPost, "/runtime/heartbeat", map[string]any{
		"installation_id": installationID,
		"release_id":      manifest.ReleaseID,
		"challenge_id":    ch.ChallengeID,
		"nonce_b64":       ch.NonceB64,
		"signature_b64":   sig,
		"state":           state,
		"uptime_seconds":  uptimeSec,
		"listen_addr":     listenAddr,
		"error_code":      errCode,
	}, &out)
	return &out, err
}

func SaveJSONAtomic(path string, v any, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".encp-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, path)
}

func LoadTrustBundle(path string) (*SignedTrustEnvelope, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var env SignedTrustEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	return &env, nil
}

func LoadLease(path string) (*spec.SignedLeaseResponse, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out spec.SignedLeaseResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func LoadState(path string) (*StateFile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out StateFile
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) doJSON(method, path string, body any, out any) error {
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, c.BaseURL+path, r)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Encrypt-Platform-Client", "runtime/0.1.0")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var envelope struct {
			Error APIError `json:"error"`
		}
		if json.Unmarshal(raw, &envelope) == nil && envelope.Error.Code != "" {
			envelope.Error.Status = resp.StatusCode
			return &envelope.Error
		}
		return &APIError{Code: fmt.Sprintf("HTTP_%d", resp.StatusCode), Message: "Unexpected server response", Status: resp.StatusCode}
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}
