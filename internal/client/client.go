package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/tuna2134/FreeTunnel/internal/api"
	"github.com/tuna2134/FreeTunnel/internal/controller"
	"github.com/tuna2134/FreeTunnel/internal/store"
	"github.com/tuna2134/FreeTunnel/internal/tunnel"
	"github.com/tuna2134/FreeTunnel/internal/tunnelfile"
)

// Client communicates with the FreeTunnel Controller HTTP API and opens multiplexed tunnels
// to a FreeTunnel Tunnel Server node.
type Client struct {
	// ServerURL is the Controller HTTP API base URL (e.g. http://127.0.0.1:4040).
	ServerURL string
	// TunnelServerURL optionally overrides the Tunnel Server URL used for yamux connections.
	TunnelServerURL string
	// Token is a bearer token (ft_... for regular users, or fta_... for admin password sessions).
	Token string
	// AdminKey is an optional static administrator key sent via X-Admin-Key header.
	AdminKey   string
	HTTPClient *http.Client
	TLSConfig  *tls.Config
	Logf       func(format string, args ...any)
}

// New creates a new FreeTunnel Client targeting the Controller at serverURL.
func New(serverURL, token string) *Client {
	return &Client{
		ServerURL:  strings.TrimRight(strings.TrimSpace(serverURL), "/"),
		Token:      strings.TrimSpace(token),
		HTTPClient: &http.Client{Timeout: 30 * time.Second},
	}
}

// NewAdmin creates a Client configured with either a static AdminKey or an Admin session token.
func NewAdmin(serverURL, adminKey, adminToken string) *Client {
	cl := New(serverURL, adminToken)
	cl.AdminKey = strings.TrimSpace(adminKey)
	return cl
}

// LoginSessionStart represents the response of POST /api/v1/auth/login.
type LoginSessionStart struct {
	SessionID string    `json:"session_id"`
	AuthURL   string    `json:"auth_url"`
	ExpiresAt time.Time `json:"expires_at"`
}

// AuthResult holds the issued user API token and linked GitHub user.
type AuthResult struct {
	Token     string         `json:"token"`
	TokenID   string         `json:"token_id,omitempty"`
	ExpiresAt *time.Time     `json:"expires_at,omitempty"`
	TokenInfo *api.TokenInfo `json:"token_info,omitempty"`
	User      *store.User    `json:"user"`
}

// AdminAuthResult holds the issued administrator session token and principal info.
type AdminAuthResult struct {
	Token     string              `json:"token"`
	ExpiresAt time.Time           `json:"expires_at"`
	Admin     *api.AdminPrincipal `json:"admin"`
}

// ControllerInfo holds discovery metadata returned by GET /api/v1/info.
type ControllerInfo struct {
	TunnelServerURL        string                     `json:"tunnel_server_url"`
	TunnelServers          []api.TunnelServerEndpoint `json:"tunnel_servers,omitempty"`
	CNAMEDomain            string                     `json:"cname_domain,omitempty"`
	DefaultTokenTTLSeconds int64                      `json:"default_token_ttl_seconds"`
}

// VerifyResponse mirrors POST /api/v1/domains/verify response.
type VerifyResponse struct {
	AllVerified     bool                           `json:"all_verified"`
	TunnelServerURL string                         `json:"tunnel_server_url,omitempty"`
	TunnelServers   []api.TunnelServerEndpoint     `json:"tunnel_servers,omitempty"`
	CNAMEDomain     string                         `json:"cname_domain,omitempty"`
	Results         []api.DomainVerificationStatus `json:"results"`
}

// UnverifiedDomainsError is returned when the Tunnel Server rejects a tunnel due to unverified domains.
type UnverifiedDomainsError struct {
	Domains []api.DomainVerificationStatus
}

func (e *UnverifiedDomainsError) Error() string {
	names := make([]string, 0, len(e.Domains))
	for _, d := range e.Domains {
		names = append(names, d.Domain)
	}
	return fmt.Sprintf("domain ownership not verified: %s", strings.Join(names, ", "))
}

// Info queries GET /api/v1/info on the Controller.
func (c *Client) Info(ctx context.Context) (*ControllerInfo, error) {
	var resp ControllerInfo
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/info", nil, &resp, false); err != nil {
		return nil, err
	}
	return &resp, nil
}

// =============================================================================
// Regular User Auth & Multi-Token Management
// =============================================================================

// StartGitHubOAuth initiates a server-side CLI OAuth session.
func (c *Client) StartGitHubOAuth(ctx context.Context) (*LoginSessionStart, error) {
	var resp LoginSessionStart
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/auth/login", nil, &resp, false); err != nil {
		return nil, err
	}
	return &resp, nil
}

// PollGitHubOAuth polls until the browser GitHub OAuth flow completes or ctx is cancelled.
func (c *Client) PollGitHubOAuth(ctx context.Context, sessionID string, interval time.Duration) (*AuthResult, error) {
	if interval <= 0 {
		interval = 2 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		var poll struct {
			Status    string      `json:"status"`
			Token     string      `json:"token"`
			TokenID   string      `json:"token_id"`
			ExpiresAt *time.Time  `json:"expires_at"`
			User      *store.User `json:"user"`
		}
		err := c.doJSON(ctx, http.MethodGet, "/api/v1/auth/login/"+url.PathEscape(sessionID), nil, &poll, false)
		if err != nil {
			return nil, err
		}
		if poll.Status == "completed" {
			return &AuthResult{
				Token:     poll.Token,
				TokenID:   poll.TokenID,
				ExpiresAt: poll.ExpiresAt,
				User:      poll.User,
			}, nil
		}

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}

// LoginWithGitHubToken authenticates via a GitHub Personal Access Token with optional token TTL.
func (c *Client) LoginWithGitHubToken(ctx context.Context, githubToken, label string, ttl time.Duration, noExpiry bool) (*AuthResult, error) {
	var resp AuthResult
	payload := map[string]any{
		"github_token": githubToken,
		"label":        label,
		"no_expiry":    noExpiry,
	}
	if ttl > 0 {
		payload["ttl_seconds"] = int64(ttl.Seconds())
	}
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/auth/github-token", payload, &resp, false); err != nil {
		return nil, err
	}
	return &resp, nil
}

// WhoAmI fetches the authenticated GitHub user profile from the Controller.
func (c *Client) WhoAmI(ctx context.Context) (*store.User, error) {
	u, _, err := c.WhoAmIDetail(ctx)
	return u, err
}

// WhoAmIDetail fetches both the authenticated GitHub user and current token metadata.
func (c *Client) WhoAmIDetail(ctx context.Context) (*store.User, *api.TokenInfo, error) {
	var resp struct {
		User  *store.User    `json:"user"`
		Token *api.TokenInfo `json:"token"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/auth/me", nil, &resp, true); err != nil {
		return nil, nil, err
	}
	return resp.User, resp.Token, nil
}

// Logout revokes the current user token on the Controller.
func (c *Client) Logout(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPost, "/api/v1/auth/logout", nil, nil, true)
}

// ListTokens lists all API tokens belonging to the authenticated user.
func (c *Client) ListTokens(ctx context.Context) ([]api.TokenInfo, error) {
	var resp struct {
		Tokens []api.TokenInfo `json:"tokens"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/tokens", nil, &resp, true); err != nil {
		return nil, err
	}
	return resp.Tokens, nil
}

// CreateToken issues an additional API token for the authenticated user.
// Pass noExpiry=true for a non-expiring token, or ttl > 0 for an explicit TTL (ttl==0 uses server default).
func (c *Client) CreateToken(ctx context.Context, label string, ttl time.Duration, noExpiry bool) (string, *api.TokenInfo, error) {
	payload := map[string]any{
		"label":     label,
		"no_expiry": noExpiry,
	}
	if ttl > 0 {
		payload["ttl_seconds"] = int64(ttl.Seconds())
	}
	var resp struct {
		Token     string         `json:"token"`
		TokenInfo *api.TokenInfo `json:"token_info"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/tokens", payload, &resp, true); err != nil {
		return "", nil, err
	}
	return resp.Token, resp.TokenInfo, nil
}

// RevokeTokenByID revokes one of the authenticated user's tokens by ID.
func (c *Client) RevokeTokenByID(ctx context.Context, tokenID string) error {
	return c.doJSON(ctx, http.MethodDelete, "/api/v1/tokens/"+url.PathEscape(tokenID), nil, nil, true)
}

// =============================================================================
// User Domains & Tunnels
// =============================================================================

// ListDomains returns all verified domains owned by the authenticated user.
func (c *Client) ListDomains(ctx context.Context) ([]store.DomainRecord, error) {
	var resp struct {
		Domains []store.DomainRecord `json:"domains"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/domains", nil, &resp, true); err != nil {
		return nil, err
	}
	return resp.Domains, nil
}

// VerifyDomains triggers CNAME verification checks (or fetches challenges) for the specified domains.
func (c *Client) VerifyDomains(ctx context.Context, domains []string) (*VerifyResponse, error) {
	var resp VerifyResponse
	reqBody := map[string]any{"domains": domains}
	rawBody, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.ServerURL+"/api/v1/domains/verify", bytes.NewReader(rawBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}

	httpResp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer httpResp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(httpResp.Body, 2<<20))
	if err != nil {
		return nil, err
	}

	if httpResp.StatusCode == http.StatusOK || httpResp.StatusCode == http.StatusConflict {
		if err := json.Unmarshal(body, &resp); err != nil {
			return nil, fmt.Errorf("decode verify response: %w", err)
		}
		return &resp, nil
	}

	return nil, parseAPIError(httpResp.StatusCode, body)
}

// DeleteDomain removes a verified domain owned by the user.
func (c *Client) DeleteDomain(ctx context.Context, domain string) error {
	return c.doJSON(ctx, http.MethodDelete, "/api/v1/domains/"+url.PathEscape(domain), nil, nil, true)
}

// ListMyTunnels returns active tunnels owned strictly by the authenticated user.
func (c *Client) ListMyTunnels(ctx context.Context) ([]api.TunnelInfo, error) {
	var resp struct {
		Tunnels []api.TunnelInfo `json:"tunnels"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/tunnels", nil, &resp, true); err != nil {
		return nil, err
	}
	return resp.Tunnels, nil
}

// DisconnectMyTunnel disconnects an active tunnel owned by the authenticated user.
func (c *Client) DisconnectMyTunnel(ctx context.Context, tunnelID string) error {
	return c.doJSON(ctx, http.MethodDelete, "/api/v1/tunnels/"+url.PathEscape(tunnelID), nil, nil, true)
}

// =============================================================================
// Independent Admin Auth & Cluster Management
// =============================================================================

// AdminLogin authenticates an independent admin using username + password and returns a session token.
func (c *Client) AdminLogin(ctx context.Context, username, password string, ttl time.Duration) (*AdminAuthResult, error) {
	payload := map[string]any{
		"username": username,
		"password": password,
	}
	if ttl > 0 {
		payload["ttl_seconds"] = int64(ttl.Seconds())
	}
	var resp AdminAuthResult
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/admin/auth/login", payload, &resp, false); err != nil {
		return nil, err
	}
	return &resp, nil
}

// AdminLogout revokes the current admin password session token.
func (c *Client) AdminLogout(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPost, "/api/v1/admin/auth/logout", nil, nil, true)
}

// AdminWhoAmI verifies administrator credentials and returns the active AdminPrincipal.
func (c *Client) AdminWhoAmI(ctx context.Context) (*api.AdminPrincipal, error) {
	var resp struct {
		Admin *api.AdminPrincipal `json:"admin"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/admin/auth/me", nil, &resp, true); err != nil {
		return nil, err
	}
	return resp.Admin, nil
}

// AdminListAdmins lists all independent administrator accounts.
func (c *Client) AdminListAdmins(ctx context.Context) ([]store.Admin, error) {
	var resp struct {
		Admins []store.Admin `json:"admins"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/admin/admins", nil, &resp, true); err != nil {
		return nil, err
	}
	return resp.Admins, nil
}

// AdminCreateAdmin creates a new independent administrator account with username + password.
func (c *Client) AdminCreateAdmin(ctx context.Context, username, password string) (*store.Admin, error) {
	var resp struct {
		Admin *store.Admin `json:"admin"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/admin/admins", map[string]string{
		"username": username,
		"password": password,
	}, &resp, true)
	if err != nil {
		return nil, err
	}
	return resp.Admin, nil
}

// AdminUpdatePassword updates an administrator's password.
func (c *Client) AdminUpdatePassword(ctx context.Context, username, password string) error {
	return c.doJSON(ctx, http.MethodPut, "/api/v1/admin/admins/"+url.PathEscape(username)+"/password", map[string]string{
		"password": password,
	}, nil, true)
}

// AdminDeleteAdmin removes an administrator account.
func (c *Client) AdminDeleteAdmin(ctx context.Context, username string) error {
	return c.doJSON(ctx, http.MethodDelete, "/api/v1/admin/admins/"+url.PathEscape(username), nil, nil, true)
}

// AdminListUsers returns all registered GitHub users.
func (c *Client) AdminListUsers(ctx context.Context) ([]store.User, error) {
	var resp struct {
		Users []store.User `json:"users"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/admin/users", nil, &resp, true); err != nil {
		return nil, err
	}
	return resp.Users, nil
}

// AdminSetUserDisabled enables or disables a GitHub user account.
func (c *Client) AdminSetUserDisabled(ctx context.Context, userID string, disabled bool) (*store.User, error) {
	var resp struct {
		User *store.User `json:"user"`
	}
	err := c.doJSON(ctx, http.MethodPut, "/api/v1/admin/users/"+url.PathEscape(userID)+"/disabled", map[string]bool{
		"disabled": disabled,
	}, &resp, true)
	if err != nil {
		return nil, err
	}
	return resp.User, nil
}

// AdminListDomains returns all verified domains across all users.
func (c *Client) AdminListDomains(ctx context.Context) ([]store.DomainRecord, error) {
	var resp struct {
		Domains []store.DomainRecord `json:"domains"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/admin/domains", nil, &resp, true); err != nil {
		return nil, err
	}
	return resp.Domains, nil
}

// AdminDeleteDomain force-removes any domain regardless of owner.
func (c *Client) AdminDeleteDomain(ctx context.Context, domain string) error {
	return c.doJSON(ctx, http.MethodDelete, "/api/v1/admin/domains/"+url.PathEscape(domain), nil, nil, true)
}

// AdminListTunnels returns all active tunnels across all users.
func (c *Client) AdminListTunnels(ctx context.Context) ([]api.TunnelInfo, error) {
	var resp struct {
		Tunnels []api.TunnelInfo `json:"tunnels"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/admin/tunnels", nil, &resp, true); err != nil {
		return nil, err
	}
	return resp.Tunnels, nil
}

// AdminDisconnectTunnel forcibly disconnects any active tunnel.
func (c *Client) AdminDisconnectTunnel(ctx context.Context, tunnelID string) error {
	return c.doJSON(ctx, http.MethodDelete, "/api/v1/admin/tunnels/"+url.PathEscape(tunnelID), nil, nil, true)
}

// AdminListNodes returns all Tunnel Server nodes currently connected to the Controller over gRPC.
func (c *Client) AdminListNodes(ctx context.Context) ([]api.NodeInfo, error) {
	var resp struct {
		Nodes []api.NodeInfo `json:"nodes"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/admin/nodes", nil, &resp, true); err != nil {
		return nil, err
	}
	return resp.Nodes, nil
}

// =============================================================================
// Tunnel Data Plane Connection
// =============================================================================

// ConnectAndServe resolves candidate Tunnel Server URLs (least-loaded first), opens a multiplexed
// yamux tunnel for all domains in tf (automatically failing over across Tunnel Server nodes),
// and forwards incoming streams to their configured local targets until ctx is cancelled or the tunnel drops.
func (c *Client) ConnectAndServe(ctx context.Context, tf tunnelfile.TunnelFile, onConnected func()) error {
	domains := tf.Domains()
	if len(domains) == 0 {
		return fmt.Errorf("TunnelFile has no domains")
	}

	candidates, err := c.resolveTunnelServerURLs(ctx)
	if err != nil {
		return err
	}

	var (
		conn net.Conn
		br   *bufio.Reader
	)
	var lastErr error
	for _, targetServerURL := range candidates {
		conn, br, lastErr = c.dialAndUpgrade(ctx, targetServerURL, domains)
		if lastErr == nil {
			break
		}
		// Do not fail over on auth/verification rejections from Controller (401/403/400).
		var unverifiedErr *UnverifiedDomainsError
		if errors.As(lastErr, &unverifiedErr) || strings.Contains(lastErr.Error(), "server error (4") {
			return lastErr
		}
		c.logf("failed to connect to tunnel server %s (%v); trying next candidate...", targetServerURL, lastErr)
	}
	if lastErr != nil {
		return lastErr
	}

	bconn := tunnel.NewBufferedConn(conn, br)
	ymCfg := yamux.DefaultConfig()
	ymCfg.EnableKeepAlive = true
	ymCfg.KeepAliveInterval = 20 * time.Second
	ymCfg.LogOutput = io.Discard

	session, err := yamux.Server(bconn, ymCfg)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("start yamux session: %w", err)
	}

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = session.Close()
		case <-done:
		}
	}()
	defer func() {
		close(done)
		_ = session.Close()
	}()

	if onConnected != nil {
		onConnected()
	}

	var wg sync.WaitGroup
	for {
		stream, err := session.AcceptStream()
		if err != nil {
			wg.Wait()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("tunnel session closed: %w", err)
		}

		wg.Add(1)
		go func(st *yamux.Stream) {
			defer wg.Done()
			c.handleStream(ctx, st, tf)
		}(stream)
	}
}

func (c *Client) resolveTunnelServerURLs(ctx context.Context) ([]string, error) {
	if u := strings.TrimRight(strings.TrimSpace(c.TunnelServerURL), "/"); u != "" {
		return []string{u}, nil
	}
	info, err := c.Info(ctx)
	if err != nil {
		return nil, fmt.Errorf("discover tunnel servers from controller: %w", err)
	}
	seen := make(map[string]struct{})
	var urls []string
	add := func(raw string) {
		u := strings.TrimRight(strings.TrimSpace(raw), "/")
		if u == "" {
			return
		}
		if _, ok := seen[u]; !ok {
			seen[u] = struct{}{}
			urls = append(urls, u)
		}
	}
	add(info.TunnelServerURL)
	for _, ep := range info.TunnelServers {
		add(ep.URL)
	}
	if len(urls) == 0 {
		return nil, errors.New("no tunnel server URL configured or connected to controller (pass --tunnel-server or start a free-tunnel-server node)")
	}
	return urls, nil
}

func (c *Client) dialAndUpgrade(ctx context.Context, tunnelServerURL string, domains []string) (net.Conn, *bufio.Reader, error) {
	u, err := url.Parse(tunnelServerURL)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid tunnel server URL %q: %w", tunnelServerURL, err)
	}

	host := u.Host
	if _, _, err := net.SplitHostPort(host); err != nil {
		if u.Scheme == "https" {
			host = net.JoinHostPort(host, "443")
		} else {
			host = net.JoinHostPort(host, "80")
		}
	}

	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	var conn net.Conn
	if u.Scheme == "https" {
		tlsCfg := c.TLSConfig
		if tlsCfg == nil {
			tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
		} else {
			tlsCfg = tlsCfg.Clone()
		}
		if tlsCfg.ServerName == "" {
			h, _, _ := net.SplitHostPort(host)
			tlsCfg.ServerName = h
		}
		rawConn, err := dialer.DialContext(ctx, "tcp", host)
		if err != nil {
			return nil, nil, fmt.Errorf("dial tunnel server %s: %w", host, err)
		}
		tconn := tls.Client(rawConn, tlsCfg)
		if err := tconn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, nil, fmt.Errorf("TLS handshake with %s: %w", host, err)
		}
		conn = tconn
	} else {
		rawConn, err := dialer.DialContext(ctx, "tcp", host)
		if err != nil {
			return nil, nil, fmt.Errorf("dial tunnel server %s: %w", host, err)
		}
		conn = rawConn
	}

	reqPath := strings.TrimRight(u.Path, "/") + "/api/v1/tunnel/connect"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.Scheme+"://"+u.Host+reqPath, nil)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	req.Host = u.Host
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", tunnel.UpgradeProtocol)
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set(tunnel.HeaderDomains, strings.Join(domains, ","))

	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("write tunnel upgrade request: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("read tunnel upgrade response: %w", err)
	}

	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		_ = conn.Close()

		if resp.StatusCode == http.StatusForbidden {
			var forbidden struct {
				Error             string                         `json:"error"`
				UnverifiedDomains []api.DomainVerificationStatus `json:"unverified_domains"`
			}
			if json.Unmarshal(body, &forbidden) == nil && len(forbidden.UnverifiedDomains) > 0 {
				return nil, nil, &UnverifiedDomainsError{Domains: forbidden.UnverifiedDomains}
			}
		}
		return nil, nil, parseAPIError(resp.StatusCode, body)
	}

	return conn, br, nil
}

func (c *Client) handleStream(ctx context.Context, stream *yamux.Stream, tf tunnelfile.TunnelFile) {
	defer stream.Close()

	domain, err := tunnel.ReadStreamHeader(stream)
	if err != nil {
		c.logf("stream header error: %v", err)
		return
	}

	route, ok := tf[domain]
	if !ok {
		c.logf("received stream for unknown domain %q", domain)
		return
	}

	targetAddr := route.To.Address()
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var localConn net.Conn
	if route.To.NormalizedScheme() == "https" {
		raw, err := dialer.DialContext(ctx, "tcp", targetAddr)
		if err != nil {
			c.logf("%s -> %s (https) dial failed: %v", domain, targetAddr, err)
			return
		}
		tlsCfg := &tls.Config{
			InsecureSkipVerify: route.To.InsecureSkipVerify,
			ServerName:         route.To.Host,
		}
		tconn := tls.Client(raw, tlsCfg)
		if err := tconn.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			c.logf("%s -> %s (https) TLS handshake failed: %v", domain, targetAddr, err)
			return
		}
		localConn = tconn
	} else {
		raw, err := dialer.DialContext(ctx, "tcp", targetAddr)
		if err != nil {
			c.logf("%s -> %s dial failed: %v", domain, targetAddr, err)
			return
		}
		localConn = raw
	}
	defer localConn.Close()

	c.logf("forwarding %s -> %s://%s", domain, route.To.NormalizedScheme(), targetAddr)
	bridgeConns(stream, localConn)
}

type closeWriter interface {
	CloseWrite() error
}

func bridgeConns(stream net.Conn, local net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		_, _ = io.Copy(local, stream)
		if cw, ok := local.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
	}()

	go func() {
		defer wg.Done()
		_, _ = io.Copy(stream, local)
		_ = stream.Close()
	}()

	wg.Wait()
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody any, respBody any, withAuth bool) error {
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.ServerURL+path, bodyReader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if withAuth {
		if c.AdminKey != "" {
			req.Header.Set(controller.HeaderAdminKey, c.AdminKey)
		} else if c.Token != "" {
			req.Header.Set("Authorization", "Bearer "+c.Token)
		} else {
			return errors.New("not authenticated: run `login` first (or pass --admin-key for admin commands)")
		}
	}

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return parseAPIError(resp.StatusCode, raw)
	}
	if respBody != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, respBody); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (c *Client) logf(format string, args ...any) {
	if c.Logf != nil {
		c.Logf(format, args...)
	}
}

func parseAPIError(status int, body []byte) error {
	var apiErr struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &apiErr) == nil && apiErr.Error != "" {
		return fmt.Errorf("server error (%d): %s", status, apiErr.Error)
	}
	msg := strings.TrimSpace(string(body))
	if msg == "" {
		msg = http.StatusText(status)
	}
	return fmt.Errorf("server error (%d): %s", status, msg)
}
