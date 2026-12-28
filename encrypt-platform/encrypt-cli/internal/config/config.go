package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

type CLIConfig struct {
	ServerURL         string `json:"server_url"`
	Token             string `json:"token"`
	SigningKeyID      string `json:"signing_key_id,omitempty"`
	SigningKey        string `json:"signing_key_path,omitempty"`
	AllowInsecureHTTP bool   `json:"allow_insecure_http,omitempty"`
}

type ProjectConfig struct {
	ProjectID      string `json:"project_id"`
	ProjectSlug    string `json:"project_slug"`
	ReleaseVersion string `json:"release_version"`
	SigningKeyID   string `json:"signing_key_id,omitempty"`
	SigningKeyPath string `json:"signing_key_path,omitempty"`
	TmpfsMB        int    `json:"tmpfs_mb,omitempty"`
}

func CLIConfigPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "encrypt-platform", "cli.json"), nil
}

func LoadCLIConfig() (*CLIConfig, error) {
	p, err := CLIConfigPath()
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var cfg CLIConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func SaveCLIConfig(cfg *CLIConfig) error {
	p, err := CLIConfigPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, raw, 0600)
}

func LoadProjectConfig(appDir string) (*ProjectConfig, error) {
	p := filepath.Join(appDir, "encrypt.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var cfg ProjectConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func SaveProjectConfig(appDir string, cfg *ProjectConfig) error {
	p := filepath.Join(appDir, "encrypt.json")
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, append(raw, '\n'), 0644)
}
