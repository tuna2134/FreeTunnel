package tunnelfile

import "testing"

func TestParseValidTunnelFile(t *testing.T) {
	raw := []byte(`
app.example.com:
  to:
    host: 127.0.0.1
    port: 8080
API.Example.COM.:
  to:
    host: 127.0.0.1
    port: 8443
    scheme: https
    insecure_skip_verify: true
`)

	tf, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(tf) != 2 {
		t.Fatalf("expected 2 domains, got %d", len(tf))
	}

	app := tf["app.example.com"]
	if app.To.Host != "127.0.0.1" || app.To.Port != 8080 || app.To.Scheme != "http" {
		t.Fatalf("unexpected app target: %+v", app.To)
	}
	api := tf["api.example.com"]
	if api.To.Host != "127.0.0.1" || api.To.Port != 8443 || api.To.Scheme != "https" || !api.To.InsecureSkipVerify {
		t.Fatalf("unexpected api target: %+v", api.To)
	}

	domains := tf.Domains()
	if domains[0] != "api.example.com" || domains[1] != "app.example.com" {
		t.Fatalf("unexpected sorted domains: %v", domains)
	}
}

func TestParseInvalidTunnelFile(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{name: "empty", yaml: ""},
		{name: "ip-as-domain", yaml: "127.0.0.1:\n  to:\n    host: 127.0.0.1\n    port: 8080\n"},
		{name: "single-label", yaml: "localhost:\n  to:\n    host: 127.0.0.1\n    port: 8080\n"},
		{name: "missing-host", yaml: "app.example.com:\n  to:\n    port: 8080\n"},
		{name: "invalid-port", yaml: "app.example.com:\n  to:\n    host: 127.0.0.1\n    port: 70000\n"},
		{name: "invalid-scheme", yaml: "app.example.com:\n  to:\n    host: 127.0.0.1\n    port: 8080\n    scheme: ftp\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected error for case %s, got nil", tc.name)
			}
		})
	}
}
