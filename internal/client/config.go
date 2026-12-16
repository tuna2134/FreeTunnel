package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const DefaultServerURL = "http://127.0.0.1:4040"

// Config stores local CLI authentication and server settings.
type Config struct {
	ServerURL   string `json:"server_url"`
	Token       string `json:"token,omitempty"`
	UserID      string `json:"user_id,omitempty"`
	GitHubID    int64  `json:"github_id,omitempty"`
	GitHubLogin string `json:"github_login,omitempty"`
	Role        string `json:"role,omitempty"`
}

// ConfigPath returns the path to the CLI config file.
func ConfigPath() (string, error) {
	if custom := os.Getenv("FREETUNNEL_CONFIG"); custom != "" {
		return custom, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		home, herr := os.UserHomeDir()
		if herr != nil {
			return "", fmt.Errorf("resolve config directory: %w", err)
		}
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "free-tunnel", "config.json"), nil
}

// LoadConfig reads the CLI config from disk (returning defaults if not yet created)
// and applies FREETUNNEL_SERVER / FREETUNNEL_TOKEN environment overrides.
func LoadConfig() (*Config, error) {
	path, err := ConfigPath()
	if err != nil {
		return nil, err
	}

	cfg := &Config{ServerURL: DefaultServerURL}
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	if err == nil && len(data) > 0 {
		if err := json.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("parse config %q: %w", path, err)
		}
	}

	if cfg.ServerURL == "" {
		cfg.ServerURL = DefaultServerURL
	}
	if envServer := os.Getenv("FREETUNNEL_SERVER"); envServer != "" {
		cfg.ServerURL = envServer
	}
	if envToken := os.Getenv("FREETUNNEL_TOKEN"); envToken != "" {
		cfg.Token = envToken
	}
	return cfg, nil
}

// SaveConfig persists the CLI config to disk with 0600 permissions.
func SaveConfig(cfg *Config) error {
	path, err := ConfigPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write config %q: %w", path, err)
	}
	return nil
}
