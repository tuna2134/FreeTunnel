package tunnelserver

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/tuna2134/FreeTunnel/internal/api"
	"github.com/tuna2134/FreeTunnel/internal/tunnel"
)

// ActiveTunnel represents a live multiplexed yamux tunnel session hosted on this Tunnel Server node.
type ActiveTunnel struct {
	ID             string
	NodeID         string
	UserID         string
	GitHubLogin    string
	TokenID        string
	TokenExpiresAt time.Time
	Domains        []string
	Session        *yamux.Session
	Transport      *http.Transport
	ConnectedAt    time.Time
}

// Info returns a snapshot of this tunnel's metadata.
func (t *ActiveTunnel) Info() api.TunnelInfo {
	return api.TunnelInfo{
		ID:          t.ID,
		NodeID:      t.NodeID,
		UserID:      t.UserID,
		GitHubLogin: t.GitHubLogin,
		TokenID:     t.TokenID,
		Domains:     append([]string(nil), t.Domains...),
		ConnectedAt: t.ConnectedAt,
	}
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

// Registry maps normalized domains and tunnel IDs to active yamux sessions on this Tunnel Server node.
type Registry struct {
	nodeID  string
	mu      sync.RWMutex
	byHost  map[string]*ActiveTunnel
	byID    map[string]*ActiveTunnel
	counter uint64
}

// NewRegistry creates an empty node-local tunnel registry.
func NewRegistry(nodeID string) *Registry {
	if nodeID == "" {
		nodeID = "edge-1"
	}
	return &Registry{
		nodeID: nodeID,
		byHost: make(map[string]*ActiveTunnel),
		byID:   make(map[string]*ActiveTunnel),
	}
}

// Register binds domains to a newly established yamux session.
func (r *Registry) Register(userID, githubLogin, tokenID string, tokenExpiresAt time.Time, domains []string, session *yamux.Session) *ActiveTunnel {
	r.mu.Lock()
	r.counter++
	id := fmt.Sprintf("%s-tun_%d", r.nodeID, r.counter)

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
		ID:             id,
		NodeID:         r.nodeID,
		UserID:         userID,
		GitHubLogin:    githubLogin,
		TokenID:        tokenID,
		TokenExpiresAt: tokenExpiresAt,
		Domains:        append([]string(nil), domains...),
		Session:        session,
		Transport:      transport,
		ConnectedAt:    time.Now().UTC(),
	}

	r.byID[id] = at
	for _, d := range domains {
		r.byHost[d] = at
	}
	r.mu.Unlock()
	return at
}

// Unregister removes domains and ID owned by at.
func (r *Registry) Unregister(at *ActiveTunnel) {
	if at == nil {
		return
	}
	r.mu.Lock()
	delete(r.byID, at.ID)
	for _, d := range at.Domains {
		if current, ok := r.byHost[d]; ok && current == at {
			delete(r.byHost, d)
		}
	}
	r.mu.Unlock()
	at.Close()
}

// Lookup returns the active tunnel serving the given normalized domain on this node.
func (r *Registry) Lookup(domain string) (*ActiveTunnel, bool) {
	r.mu.RLock()
	at, ok := r.byHost[domain]
	r.mu.RUnlock()
	if !ok || at == nil || at.Session.IsClosed() {
		return nil, false
	}
	return at, true
}

// ActiveCount returns the number of live tunnels currently hosted on this node.
func (r *Registry) ActiveCount() int {
	r.mu.RLock()
	n := 0
	for _, at := range r.byID {
		if at != nil && !at.Session.IsClosed() {
			n++
		}
	}
	r.mu.RUnlock()
	return n
}

// Snapshot returns all currently active tunnels on this node.
func (r *Registry) Snapshot() []api.TunnelInfo {
	r.mu.RLock()
	out := make([]api.TunnelInfo, 0, len(r.byID))
	for _, at := range r.byID {
		if at != nil && !at.Session.IsClosed() {
			out = append(out, at.Info())
		}
	}
	r.mu.RUnlock()
	return out
}

// DisconnectTunnel closes and unregisters a specific tunnel ID.
func (r *Registry) DisconnectTunnel(tunnelID string) bool {
	r.mu.RLock()
	at, ok := r.byID[tunnelID]
	r.mu.RUnlock()
	if !ok || at == nil {
		return false
	}
	r.Unregister(at)
	return true
}

// DisconnectUser closes and unregisters all active tunnels belonging to userID.
func (r *Registry) DisconnectUser(userID string) int {
	r.mu.RLock()
	var targets []*ActiveTunnel
	for _, at := range r.byID {
		if at != nil && at.UserID == userID {
			targets = append(targets, at)
		}
	}
	r.mu.RUnlock()
	for _, at := range targets {
		r.Unregister(at)
	}
	return len(targets)
}

// DisconnectToken closes and unregisters all active tunnels authenticated with tokenID.
func (r *Registry) DisconnectToken(tokenID string) int {
	if tokenID == "" {
		return 0
	}
	r.mu.RLock()
	var targets []*ActiveTunnel
	for _, at := range r.byID {
		if at != nil && at.TokenID == tokenID {
			targets = append(targets, at)
		}
	}
	r.mu.RUnlock()
	for _, at := range targets {
		r.Unregister(at)
	}
	return len(targets)
}

// RemoveDomain detaches a single domain from active routing on this node.
func (r *Registry) RemoveDomain(domain string) {
	r.mu.Lock()
	delete(r.byHost, domain)
	r.mu.Unlock()
}
