package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/tuna2134/FreeTunnel/internal/tunnel"
)

var (
	ErrTunnelNotFound  = errors.New("tunnel not found")
	ErrTunnelForbidden = errors.New("tunnel belongs to another user")
)

// TunnelInfo is a public-safe snapshot of an active tunnel session.
type TunnelInfo struct {
	ID          string    `json:"id"`
	UserID      string    `json:"user_id"`
	GitHubLogin string    `json:"github_login"`
	Domains     []string  `json:"domains"`
	ConnectedAt time.Time `json:"connected_at"`
}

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

// Info returns a snapshot of this tunnel's metadata.
func (t *ActiveTunnel) Info() TunnelInfo {
	return TunnelInfo{
		ID:          t.ID,
		UserID:      t.UserID,
		GitHubLogin: t.GitHubLogin,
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

// Registry maps normalized domain names and tunnel IDs to their currently active tunnel sessions.
type Registry struct {
	mu      sync.RWMutex
	byHost  map[string]*ActiveTunnel
	byID    map[string]*ActiveTunnel
	counter uint64
}

// NewRegistry creates an empty active tunnel registry.
func NewRegistry() *Registry {
	return &Registry{
		byHost: make(map[string]*ActiveTunnel),
		byID:   make(map[string]*ActiveTunnel),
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

	r.byID[id] = at
	for _, d := range domains {
		r.byHost[d] = at
	}
	r.mu.Unlock()
	return at
}

// Unregister removes domains and ID owned by at (without disturbing newer sessions that replaced a host).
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

// RemoveDomain detaches a single domain from the registry (e.g. when a domain is deleted).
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

// ListByUser returns active tunnels owned strictly by userID.
func (r *Registry) ListByUser(userID string) []TunnelInfo {
	r.mu.RLock()
	out := make([]TunnelInfo, 0)
	for _, at := range r.byID {
		if at != nil && !at.Session.IsClosed() && at.UserID == userID {
			out = append(out, at.Info())
		}
	}
	r.mu.RUnlock()
	sortTunnels(out)
	return out
}

// ListAll returns all active tunnels across all users (admin operation).
func (r *Registry) ListAll() []TunnelInfo {
	r.mu.RLock()
	out := make([]TunnelInfo, 0, len(r.byID))
	for _, at := range r.byID {
		if at != nil && !at.Session.IsClosed() {
			out = append(out, at.Info())
		}
	}
	r.mu.RUnlock()
	sortTunnels(out)
	return out
}

// DisconnectByUser disconnects a tunnel only if it is owned by userID.
func (r *Registry) DisconnectByUser(userID, tunnelID string) error {
	r.mu.RLock()
	at, ok := r.byID[tunnelID]
	r.mu.RUnlock()
	if !ok || at == nil {
		return ErrTunnelNotFound
	}
	if at.UserID != userID {
		return ErrTunnelForbidden
	}
	r.Unregister(at)
	return nil
}

// DisconnectAdmin forcibly disconnects any tunnel by ID (admin operation).
func (r *Registry) DisconnectAdmin(tunnelID string) error {
	r.mu.RLock()
	at, ok := r.byID[tunnelID]
	r.mu.RUnlock()
	if !ok || at == nil {
		return ErrTunnelNotFound
	}
	r.Unregister(at)
	return nil
}

// DisconnectAllForUser disconnects all active tunnels belonging to userID (e.g. when disabled by admin).
func (r *Registry) DisconnectAllForUser(userID string) {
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
}

func sortTunnels(list []TunnelInfo) {
	sort.Slice(list, func(i, j int) bool {
		if list[i].ConnectedAt.Equal(list[j].ConnectedAt) {
			return list[i].ID < list[j].ID
		}
		return list[i].ConnectedAt.Before(list[j].ConnectedAt)
	})
}
