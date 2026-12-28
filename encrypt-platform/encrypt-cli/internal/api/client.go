package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"encrypt-platform/encrypt-cli/internal/spec"
)

type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

type ServerKEKResponse struct {
	ServerKEKID  string `json:"server_kek_id"`
	Algorithm    string `json:"algorithm"`
	PublicKeyB64 string `json:"public_key_b64"`
}

type NextSequenceResponse struct {
	ProjectID          string `json:"project_id"`
	ProjectSlug        string `json:"project_slug"`
	NextSequenceNumber int64  `json:"next_sequence_number"`
}

type DevProject struct {
	ID                string `json:"id"`
	Slug              string `json:"slug"`
	Name              string `json:"name"`
	DefaultPHPVersion string `json:"default_php_version"`
	DefaultTmpfsMB    int    `json:"default_tmpfs_mb"`
}

type apiErrorEnvelope struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func isLoopbackHost(host string) bool {
	h := host
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		h = parsedHost
	}
	h = strings.Trim(strings.ToLower(h), "[]")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func NewClient(serverURL, token string, allowInsecureHTTP bool) (*Client, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(serverURL), "/")
	parsed, err := url.Parse(trimmed)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("invalid server URL (must use http:// or https://): %s", serverURL)
	}
	if parsed.Scheme == "http" && !isLoopbackHost(parsed.Host) && !allowInsecureHTTP {
		return nil, fmt.Errorf("refusing insecure http:// URL %q for non-loopback host (use https:// or explicitly pass --allow-insecure-http for development)", serverURL)
	}
	return &Client{
		BaseURL: trimmed + "/api/v1",
		Token:   strings.TrimSpace(token),
		HTTP:    &http.Client{Timeout: 30 * time.Second},
	}, nil
}

func (c *Client) FetchServerKEK() (*ServerKEKResponse, error) {
	var out ServerKEKResponse
	if err := c.doJSON(http.MethodGet, "/dev/server-kek", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) FetchNextSequence(slug string) (*NextSequenceResponse, error) {
	var out NextSequenceResponse
	if err := c.doJSON(http.MethodGet, "/dev/projects/"+url.PathEscape(slug)+"/next-sequence", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) ListProjects() ([]DevProject, error) {
	var resp struct {
		Data []DevProject `json:"data"`
	}
	if err := c.doJSON(http.MethodGet, "/dev/projects", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Data, nil
}

func (c *Client) PublishRelease(manifest spec.Manifest, sig []byte) error {
	payload := map[string]any{
		"manifest":               manifest,
		"manifest_signature_b64": base64.StdEncoding.EncodeToString(sig),
	}
	return c.doJSON(http.MethodPost, "/dev/releases", payload, nil)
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
	req.Header.Set("X-Encrypt-Platform-Client", "cli/0.1.0")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var apiErr apiErrorEnvelope
		if json.Unmarshal(respBytes, &apiErr) == nil && apiErr.Error.Message != "" {
			return fmt.Errorf("%s (%d): %s", apiErr.Error.Code, resp.StatusCode, apiErr.Error.Message)
		}
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, path)
	}
	if out != nil {
		return json.Unmarshal(respBytes, out)
	}
	return nil
}
