package client

import (
	"path/filepath"
	"testing"
)

func TestDefaultServerURLs(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("FREETUNNEL_CONFIG", filepath.Join(tmp, "config.json"))
	t.Setenv("FREETUNNEL_ADMIN_CONFIG", filepath.Join(tmp, "admin.json"))
	t.Setenv("FREETUNNEL_SERVER", "")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.ServerURL != "https://api.free-tunnel.tuna2134.dev" {
		t.Fatalf("expected default user ServerURL https://api.free-tunnel.tuna2134.dev, got %q", cfg.ServerURL)
	}

	adminCfg, err := LoadAdminConfig()
	if err != nil {
		t.Fatalf("LoadAdminConfig: %v", err)
	}
	if adminCfg.ServerURL != "http://127.0.0.1:8000" {
		t.Fatalf("expected default admin ServerURL http://127.0.0.1:8000, got %q", adminCfg.ServerURL)
	}
}
