package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/tuna2134/FreeTunnel/internal/tunnel"
)

// ActiveTunnel represents a live multiplexed tunnel session serving one or more verified domains.
type ActiveTunnel struct {
	ID          string
	UserID      string
	GitHubLogin string
	Domains     []string
	Session     *yamux.Session
	Transport   *http.Transport
	ConnectedAt time.Time
}

// Close closes idle pooled connections and the underlying yamux session.
func (t *ActiveTunnel) Close() {
	if t.Transport != nil {
		t.Transport.CloseIdleConnections()
	}
	if t.Session != nil {
		_ = t.Session.Close()
	}
}

// Registry maps normalized domain names to their currently active tunnel session.
type Registry struct {
	mu      sync.RWMutex
	byHost  map[string]*ActiveTunnel
	counter uint64
}

// NewRegistry creates an empty active tunnel registry.
func NewRegistry() *Registry {
	return &Registry{
		byHost: make(map[string]*ActiveTunnel),
	}
}

// Register binds domains to a newly established yamux session and returns the ActiveTunnel.
func (r *Registry) Register(userID, githubLogin string, domains []string, session *yamux.Session) *ActiveTunnel {
	r.mu.Lock()
	r.counter++
	id := fmt.Sprintf("tun_%d", r.counter)

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				host = addr
			}
			stream, err := session.OpenStream()
			if err != nil {
				return nil, fmt.Errorf("open tunnel stream for %s: %w", host, err)
			}
			if err := tunnel.WriteStreamHeader(stream, host); err != nil {
				_ = stream.Close()
				return nil, fmt.Errorf("write tunnel stream header for %s: %w", host, err)
			}
			return stream, nil
		},
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	at := &ActiveTunnel{
		ID:          id,
		UserID:      userID,
		GitHubLogin: githubLogin,
		Domains:     append([]string(nil), domains...),
		Session:     session,
		Transport:   transport,
		ConnectedAt: time.Now().UTC(),
	}

	for _, d := range domains {
		r.byHost[d] = at
	}
	r.mu.Unlock()
	return at
}

// Unregister removes domains owned by at (without disturbing newer sessions that replaced it).
func (r *Registry) Unregister(at *ActiveTunnel) {
	if at == nil {
		return
	}
	r.mu.Lock()
	for _, d := range at.Domains {
		if current, ok := r.byHost[d]; ok && current == at {
			delete(r.byHost, d)
		}
	}
	r.mu.Unlock()
	at.Close()
}

// RemoveDomain detaches a single domain from the registry (e.g. when the user deletes a domain).
func (r *Registry) RemoveDomain(domain string) {
	r.mu.Lock()
	delete(r.byHost, domain)
	r.mu.Unlock()
}

// Lookup returns the active tunnel serving the given normalized domain.
func (r *Registry) Lookup(domain string) (*ActiveTunnel, bool) {
	r.mu.RLock()
	at, ok := r.byHost[domain]
	r.mu.RUnlock()
	if !ok || at == nil || at.Session.IsClosed() {
		return nil, false
	}
	return at, true
}
