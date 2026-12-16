package tlsutil

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"github.com/tuna2134/FreeTunnel/internal/tunnelfile"
)

// DomainCheckFunc decides whether autocert is allowed to issue a TLS certificate for domain.
type DomainCheckFunc func(ctx context.Context, domain string) (bool, error)

// Options configures HTTPS termination (Let's Encrypt autocert, custom certs, or dynamic self-signed).
type Options struct {
	AutoCert     bool
	AutoCertDir  string
	AutoCertMail string
	CertFile     string
	KeyFile      string
	SelfSigned   bool
}

// BuildConfig builds a *tls.Config and an optional ACME HTTP-01 challenge handler.
func BuildConfig(opts Options, checkDomain DomainCheckFunc) (*tls.Config, http.Handler, error) {
	if opts.CertFile != "" || opts.KeyFile != "" {
		if opts.CertFile == "" || opts.KeyFile == "" {
			return nil, nil, fmt.Errorf("both tls-cert and tls-key must be provided")
		}
		cert, err := tls.LoadX509KeyPair(opts.CertFile, opts.KeyFile)
		if err != nil {
			return nil, nil, fmt.Errorf("load TLS keypair: %w", err)
		}
		return &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
		}, nil, nil
	}

	if opts.AutoCert {
		if checkDomain == nil {
			return nil, nil, fmt.Errorf("autocert requires a domain verification checker")
		}
		cacheDir := opts.AutoCertDir
		if cacheDir == "" {
			cacheDir = "./freetunnel-certs"
		}
		m := &autocert.Manager{
			Prompt: autocert.AcceptTOS,
			Cache:  autocert.DirCache(cacheDir),
			Email:  opts.AutoCertMail,
			HostPolicy: func(ctx context.Context, host string) error {
				domain := tunnelfile.NormalizeDomain(host)
				allowed, err := checkDomain(ctx, domain)
				if err != nil {
					return err
				}
				if !allowed {
					return errors.New("autocert: domain is not allowed by FreeTunnel policy")
				}
				return nil
			},
		}
		tlsCfg := m.TLSConfig()
		tlsCfg.MinVersion = tls.VersionTLS12
		return tlsCfg, m.HTTPHandler(nil), nil
	}

	if opts.SelfSigned {
		gen := newSelfSignedCertCache()
		return &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: gen.GetCertificate,
		}, nil, nil
	}

	return nil, nil, fmt.Errorf("HTTPS enabled without TLS configuration (specify --autocert, --self-signed, or --tls-cert/--tls-key)")
}

type selfSignedCertCache struct {
	mu    sync.RWMutex
	certs map[string]*tls.Certificate
}

func newSelfSignedCertCache() *selfSignedCertCache {
	return &selfSignedCertCache{
		certs: make(map[string]*tls.Certificate),
	}
}

func (c *selfSignedCertCache) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	host := tunnelfile.NormalizeDomain(hello.ServerName)
	if host == "" {
		host = "localhost"
	}

	c.mu.RLock()
	if cert, ok := c.certs[host]; ok {
		c.mu.RUnlock()
		return cert, nil
	}
	c.mu.RUnlock()

	cert, err := generateSelfSignedCert(host)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	c.certs[host] = cert
	c.mu.Unlock()
	return cert, nil
}

func generateSelfSignedCert(host string) (*tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   host,
			Organization: []string{"FreeTunnel Self-Signed"},
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{host},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
		tmpl.DNSNames = nil
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}

	return &tls.Certificate{
		Certificate: [][]byte{derBytes},
		PrivateKey:  priv,
	}, nil
}
