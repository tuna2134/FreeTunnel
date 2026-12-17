package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const (
	DefaultServerURL      = "https://api.free-tunnel.tuna2134.dev"
	DefaultAdminServerURL = "http://127.0.0.1:8000"
)

// Config stores local CLI authentication and Controller settings for regular GitHub users.
type Config struct {
	ServerURL   string `json:"server_url"`
	Token       string `json:"token,omitempty"`
	UserID      string `json:"user_id,omitempty"`
	GitHubID    int64  `json:"github_id,omitempty"`
	GitHubLogin string `json:"github_login,omitempty"`
}

// AdminConfig stores local CLI authentication for independent FreeTunnel administrators
// separately from regular user sessions.
type AdminConfig struct {
	ServerURL  string `json:"server_url"`
	AdminKey   string `json:"admin_key,omitempty"`
	AdminToken string `json:"admin_token,omitempty"`
	Username   string `json:"username,omitempty"`
}

func baseConfigDir() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		home, herr := os.UserHomeDir()
		if herr != nil {
			return "", fmt.Errorf("resolve config directory: %w", err)
		}
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "free-tunnel"), nil
}

// ConfigPath returns the path to the regular user CLI config file.
func ConfigPath() (string, error) {
	if custom := os.Getenv("FREETUNNEL_CONFIG"); custom != "" {
		return custom, nil
	}
	base, err := baseConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "config.json"), nil
}

// AdminConfigPath returns the path to the independent administrator CLI config file.
func AdminConfigPath() (string, error) {
	if custom := os.Getenv("FREETUNNEL_ADMIN_CONFIG"); custom != "" {
		return custom, nil
	}
	base, err := baseConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "admin.json"), nil
}

// LoadConfig reads the regular user CLI config from disk and applies env overrides.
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

// SaveConfig persists the regular user CLI config to disk with 0600 permissions.
func SaveConfig(cfg *Config) error {
	path, err := ConfigPath()
	if err != nil {
		return err
	}
	return writeJSONFile(path, cfg)
}

// LoadAdminConfig reads the administrator CLI config from disk and applies env overrides.
func LoadAdminConfig() (*AdminConfig, error) {
	path, err := AdminConfigPath()
	if err != nil {
		return nil, err
	}

	cfg := &AdminConfig{ServerURL: DefaultAdminServerURL}
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read admin config %q: %w", path, err)
	}
	if err == nil && len(data) > 0 {
		if err := json.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("parse admin config %q: %w", path, err)
		}
	}

	if cfg.ServerURL == "" {
		cfg.ServerURL = DefaultAdminServerURL
	}
	if envServer := os.Getenv("FREETUNNEL_SERVER"); envServer != "" {
		cfg.ServerURL = envServer
	}
	if envKey := os.Getenv("FREETUNNEL_ADMIN_KEY"); envKey != "" {
		cfg.AdminKey = envKey
	}
	if envTok := os.Getenv("FREETUNNEL_ADMIN_TOKEN"); envTok != "" {
		cfg.AdminToken = envTok
	}
	return cfg, nil
}

// SaveAdminConfig persists the administrator CLI config to disk with 0600 permissions.
func SaveAdminConfig(cfg *AdminConfig) error {
	path, err := AdminConfigPath()
	if err != nil {
		return err
	}
	return writeJSONFile(path, cfg)
}

func writeJSONFile(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write config %q: %w", path, err)
	}
	return nil
}
