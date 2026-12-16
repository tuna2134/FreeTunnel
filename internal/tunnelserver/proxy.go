package tunnelserver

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
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme/autocert"

	controlv1 "github.com/tuna2134/FreeTunnel/gen/control/v1"
	"github.com/tuna2134/FreeTunnel/internal/tunnelfile"
)

// DomainCheckFunc checks whether a domain is verified (backed by Controller gRPC CheckDomainVerified).
type DomainCheckFunc func(ctx context.Context, domain string) (bool, error)

// RouteLookupFunc resolves a domain to its owning Tunnel Server route across the cluster.
type RouteLookupFunc func(ctx context.Context, domain string) (*controlv1.RouteEntry, bool)

// ProxyHandler routes incoming public HTTP/HTTPS traffic to either a local yamux tunnel
// or a peer Tunnel Server node over gRPC EdgeService.ProxyStream.
type ProxyHandler struct {
	NodeID       string
	Registry     *Registry
	Peers        *PeerPool
	ResolveRoute RouteLookupFunc
	Logger       *log.Logger
}

// ServeHTTP forwards incoming public HTTP/HTTPS requests over the matching domain's tunnel session,
// transparently forwarding across Tunnel Server nodes over gRPC when the tunnel lives on a peer node.
func (p *ProxyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	domain := extractHost(r.Host)
	if domain == "" {
		http.Error(w, "FreeTunnel: missing Host header", http.StatusBadRequest)
		return
	}

	var transport *http.Transport
	if at, ok := p.Registry.Lookup(domain); ok {
		transport = at.Transport
	} else if p.Peers != nil && p.ResolveRoute != nil {
		if route, found := p.ResolveRoute(r.Context(), domain); found &&
			route.GetNodeId() != "" &&
			route.GetNodeId() != p.NodeID &&
			route.GetNodeGrpcAddr() != "" {
			peerAddr := route.GetNodeGrpcAddr()
			transport = &http.Transport{
				DisableKeepAlives: true,
				ForceAttemptHTTP2: false,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return p.Peers.DialDomain(ctx, peerAddr, domain)
				},
			}
		}
	}

	if transport == nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = fmt.Fprintf(w, "FreeTunnel: no active tunnel for %s\n", domain)
		return
	}

	proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))
	if proto == "" {
		if r.TLS != nil {
			proto = "https"
		} else {
			proto = "http"
		}
	}

	rp := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = domain + ":80"
			pr.Out.Host = pr.In.Host
			pr.SetXForwarded()
			pr.Out.Header.Set("X-Forwarded-Proto", proto)
			pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, err error) {
			if p.Logger != nil {
				p.Logger.Printf("proxy error for %s (%s %s): %v", domain, req.Method, req.URL.Path, err)
			}
			rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
			rw.WriteHeader(http.StatusBadGateway)
			_, _ = fmt.Fprintf(rw, "FreeTunnel: upstream tunnel error for %s\n", domain)
		},
	}

	rp.ServeHTTP(w, r)
}

func extractHost(hostport string) string {
	h := strings.TrimSpace(hostport)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return tunnelfile.NormalizeDomain(h)
}

// TLSOptions configures HTTPS termination for the Tunnel Server's public HTTPS listener (port 443).
type TLSOptions struct {
	AutoCert     bool
	AutoCertDir  string
	AutoCertMail string
	CertFile     string
	KeyFile      string
	SelfSigned   bool
}

// BuildTLSConfig builds a *tls.Config and an optional ACME HTTP-01 challenge handler.
// When AutoCert is enabled, checkDomain verifies domain ownership via the Controller over gRPC.
func BuildTLSConfig(opts TLSOptions, checkDomain DomainCheckFunc) (*tls.Config, http.Handler, error) {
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
				verified, err := checkDomain(ctx, domain)
				if err != nil {
					return err
				}
				if !verified {
					return errors.New("autocert: domain is not verified in FreeTunnel")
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
