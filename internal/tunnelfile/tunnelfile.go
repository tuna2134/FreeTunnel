package tunnelfile

import (
	"fmt"
	"net"
	"os"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// DefaultFileNames are checked in order when no explicit TunnelFile path is provided.
var DefaultFileNames = []string{
	"TunnelFile",
	"TunnelFile.yaml",
	"TunnelFile.yml",
}

// TargetConfig describes the local destination server that receives tunneled traffic.
type TargetConfig struct {
	Host               string `yaml:"host"`
	Port               int    `yaml:"port"`
	Scheme             string `yaml:"scheme,omitempty"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify,omitempty"`
}

// Address returns host:port formatted for net.Dial.
func (t TargetConfig) Address() string {
	return net.JoinHostPort(t.Host, fmt.Sprintf("%d", t.Port))
}

// NormalizedScheme returns "http" or "https" (defaults to "http").
func (t TargetConfig) NormalizedScheme() string {
	s := strings.ToLower(strings.TrimSpace(t.Scheme))
	if s == "" {
		return "http"
	}
	return s
}

// RouteConfig represents a single domain mapping in a TunnelFile.
type RouteConfig struct {
	To TargetConfig `yaml:"to"`
}

// TunnelFile maps normalized domain names to their local forwarding configuration.
type TunnelFile map[string]RouteConfig

var domainLabelRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// NormalizeDomain trims spaces, lowercases, and strips any trailing dot.
func NormalizeDomain(domain string) string {
	d := strings.TrimSpace(strings.ToLower(domain))
	d = strings.TrimSuffix(d, ".")
	return d
}

// ValidateDomain validates that a domain name is a well-formed FQDN suitable for tunneling.
func ValidateDomain(domain string) error {
	d := NormalizeDomain(domain)
	if d == "" {
		return fmt.Errorf("domain name cannot be empty")
	}
	if len(d) > 253 {
		return fmt.Errorf("domain %q exceeds maximum length of 253 characters", domain)
	}
	if strings.Contains(d, "://") || strings.ContainsAny(d, "/:@ ") {
		return fmt.Errorf("domain %q must be a hostname without scheme, port, or path", domain)
	}
	if net.ParseIP(d) != nil {
		return fmt.Errorf("domain %q cannot be an IP address", domain)
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return fmt.Errorf("domain %q must contain at least one dot (e.g. app.example.com)", domain)
	}
	for _, label := range labels {
		if !domainLabelRe.MatchString(label) {
			return fmt.Errorf("domain %q contains invalid label %q", domain, label)
		}
	}
	return nil
}

// Parse parses TunnelFile YAML bytes and validates all entries.
func Parse(data []byte) (TunnelFile, error) {
	var raw map[string]RouteConfig
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse TunnelFile YAML: %w", err)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("TunnelFile contains no domain entries")
	}

	tf := make(TunnelFile, len(raw))
	for rawDomain, route := range raw {
		domain := NormalizeDomain(rawDomain)
		if err := ValidateDomain(domain); err != nil {
			return nil, err
		}
		if _, exists := tf[domain]; exists {
			return nil, fmt.Errorf("duplicate domain %q in TunnelFile", domain)
		}

		host := strings.TrimSpace(route.To.Host)
		if host == "" {
			return nil, fmt.Errorf("domain %q: to.host is required", domain)
		}
		if route.To.Port < 1 || route.To.Port > 65535 {
			return nil, fmt.Errorf("domain %q: to.port must be between 1 and 65535 (got %d)", domain, route.To.Port)
		}
		scheme := route.To.NormalizedScheme()
		if scheme != "http" && scheme != "https" {
			return nil, fmt.Errorf("domain %q: to.scheme must be \"http\" or \"https\" (got %q)", domain, route.To.Scheme)
		}

		route.To.Host = host
		route.To.Scheme = scheme
		tf[domain] = route
	}

	return tf, nil
}

// LoadFile reads and parses a TunnelFile from disk.
func LoadFile(path string) (TunnelFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read TunnelFile %q: %w", path, err)
	}
	return Parse(data)
}

// ResolvePath finds an explicit path or falls back to DefaultFileNames in the current directory.
func ResolvePath(explicit string) (string, error) {
	if explicit != "" {
		if _, err := os.Stat(explicit); err != nil {
			return "", fmt.Errorf("TunnelFile %q not found: %w", explicit, err)
		}
		return explicit, nil
	}
	for _, candidate := range DefaultFileNames {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("no TunnelFile found (looked for %s)", strings.Join(DefaultFileNames, ", "))
}

// Domains returns all domain names in deterministic sorted order.
func (tf TunnelFile) Domains() []string {
	domains := make([]string, 0, len(tf))
	for d := range tf {
		domains = append(domains, d)
	}
	sort.Strings(domains)
	return domains
}
