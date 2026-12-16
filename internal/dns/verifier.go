package dns

import (
	"context"
	"net"
	"strings"
	"time"
)

// Resolver abstracts DNS CNAME lookups so production uses net.Resolver and tests can mock DNS.
type Resolver interface {
	LookupCNAME(ctx context.Context, host string) (string, error)
}

// NetResolver wraps Go's standard net.Resolver.
type NetResolver struct {
	Resolver *net.Resolver
}

// NewNetResolver returns a NetResolver using Go's default DNS resolver.
func NewNetResolver() *NetResolver {
	return &NetResolver{Resolver: net.DefaultResolver}
}

// LookupCNAME resolves the CNAME record for host.
func (r *NetResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	res := r.Resolver
	if res == nil {
		res = net.DefaultResolver
	}
	return res.LookupCNAME(ctx, host)
}

// VerifyResult contains the outcome of a CNAME verification check.
type VerifyResult struct {
	Verified    bool   `json:"verified"`
	CheckedHost string `json:"checked_host"`
	Observed    string `json:"observed,omitempty"`
	Expected    string `json:"expected"`
	Message     string `json:"message,omitempty"`
}

// Verifier verifies domain ownership by checking DNS CNAME records.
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

// CheckCNAME verifies whether either cnameHost (e.g. "_freetunnel.app.example.com")
// or domain itself ("app.example.com") resolves via CNAME to expectedTarget.
func (v *Verifier) CheckCNAME(ctx context.Context, domain, cnameHost, expectedTarget string) VerifyResult {
	timeout := v.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	lookupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	expected := NormalizeHost(expectedTarget)
	primaryHost := NormalizeHost(cnameHost)
	fallbackHost := NormalizeHost(domain)

	candidates := []string{primaryHost}
	if fallbackHost != "" && fallbackHost != primaryHost {
		candidates = append(candidates, fallbackHost)
	}

	var lastObserved string
	var lastErr error

	for _, host := range candidates {
		observedRaw, err := v.Resolver.LookupCNAME(lookupCtx, host)
		if err != nil {
			lastErr = err
			continue
		}
		observed := NormalizeHost(observedRaw)
		// Go's LookupCNAME returns the queried host itself when no CNAME exists (only A/AAAA).
		if observed == "" || observed == host {
			continue
		}
		lastObserved = observed
		if observed == expected {
			return VerifyResult{
				Verified:    true,
				CheckedHost: host,
				Observed:    observed,
				Expected:    expected,
				Message:     "CNAME record matched",
			}
		}
	}

	msg := "CNAME record not found"
	if lastObserved != "" {
		msg = "CNAME record did not match expected target"
	} else if lastErr != nil {
		msg = lastErr.Error()
	}

	return VerifyResult{
		Verified:    false,
		CheckedHost: primaryHost,
		Observed:    lastObserved,
		Expected:    expected,
		Message:     msg,
	}
}
