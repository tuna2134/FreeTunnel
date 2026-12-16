package dns

import (
	"context"
	"net"
	"strings"
	"time"
)

// Resolver abstracts DNS TXT lookups so production uses net.Resolver and tests can mock DNS.
type Resolver interface {
	LookupTXT(ctx context.Context, host string) ([]string, error)
}

// NetResolver wraps Go's standard net.Resolver.
type NetResolver struct {
	Resolver *net.Resolver
}

// NewNetResolver returns a NetResolver using Go's default DNS resolver.
func NewNetResolver() *NetResolver {
	return &NetResolver{Resolver: net.DefaultResolver}
}

// LookupTXT resolves the TXT records for host.
func (r *NetResolver) LookupTXT(ctx context.Context, host string) ([]string, error) {
	res := r.Resolver
	if res == nil {
		res = net.DefaultResolver
	}
	return res.LookupTXT(ctx, host)
}

// VerifyResult contains the outcome of a TXT verification check.
type VerifyResult struct {
	Verified    bool     `json:"verified"`
	CheckedHost string   `json:"checked_host"`
	Observed    []string `json:"observed,omitempty"`
	Expected    string   `json:"expected"`
	Message     string   `json:"message,omitempty"`
}

// Verifier verifies domain ownership by checking DNS TXT records.
type Verifier struct {
	Resolver Resolver
	Timeout  time.Duration
}

// NewVerifier creates a Verifier with the given resolver (defaults to NetResolver).
func NewVerifier(resolver Resolver) *Verifier {
	if resolver == nil {
		resolver = NewNetResolver()
	}
	return &Verifier{
		Resolver: resolver,
		Timeout:  5 * time.Second,
	}
}

// NormalizeHost lowercases and trims spaces and any trailing DNS root dot.
func NormalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// CheckTXT verifies whether either txtHost (e.g. "_freetunnel.app.example.com")
// or domain itself ("app.example.com") publishes a TXT record matching expectedValue.
func (v *Verifier) CheckTXT(ctx context.Context, domain, txtHost, expectedValue string) VerifyResult {
	timeout := v.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	lookupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	expected := strings.TrimSpace(expectedValue)
	primaryHost := NormalizeHost(txtHost)
	fallbackHost := NormalizeHost(domain)

	candidates := []string{primaryHost}
	if fallbackHost != "" && fallbackHost != primaryHost {
		candidates = append(candidates, fallbackHost)
	}

	var allObserved []string
	var lastErr error

	for _, host := range candidates {
		records, err := v.Resolver.LookupTXT(lookupCtx, host)
		if err != nil {
			lastErr = err
			continue
		}
		for _, raw := range records {
			val := strings.TrimSpace(raw)
			if val == "" {
				continue
			}
			allObserved = append(allObserved, val)
			if val == expected {
				return VerifyResult{
					Verified:    true,
					CheckedHost: host,
					Observed:    allObserved,
					Expected:    expected,
					Message:     "TXT record matched",
				}
			}
		}
	}

	msg := "TXT record not found"
	if len(allObserved) > 0 {
		msg = "TXT record did not match expected verification value"
	} else if lastErr != nil {
		msg = lastErr.Error()
	}

	return VerifyResult{
		Verified:    false,
		CheckedHost: primaryHost,
		Observed:    allObserved,
		Expected:    expected,
		Message:     msg,
	}
}
