package tunnelserver

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"

	controlv1 "github.com/tuna2134/FreeTunnel/gen/control/v1"
	"github.com/tuna2134/FreeTunnel/internal/tlsutil"
	"github.com/tuna2134/FreeTunnel/internal/tunnelfile"
)

// DomainCheckFunc checks whether a domain is allowed for TLS certificate issuance.
type DomainCheckFunc = tlsutil.DomainCheckFunc

// TLSOptions configures HTTPS termination for the Tunnel Server's public HTTPS listener (port 443).
type TLSOptions = tlsutil.Options

// BuildTLSConfig builds a *tls.Config and an optional ACME HTTP-01 challenge handler.
func BuildTLSConfig(opts TLSOptions, checkDomain DomainCheckFunc) (*tls.Config, http.Handler, error) {
	return tlsutil.BuildConfig(opts, checkDomain)
}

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
