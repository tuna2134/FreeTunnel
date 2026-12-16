package controller

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/tuna2134/FreeTunnel/internal/api"
	"github.com/tuna2134/FreeTunnel/internal/auth"
	"github.com/tuna2134/FreeTunnel/internal/dns"
	"github.com/tuna2134/FreeTunnel/internal/store"
	"github.com/tuna2134/FreeTunnel/internal/tunnelfile"
)

const (
	DefaultUserTokenTTL  = 30 * 24 * time.Hour // 30 days
	DefaultAdminTokenTTL = 24 * time.Hour      // 24 hours
	HeaderAdminKey       = "X-Admin-Key"
)

// Config configures the FreeTunnel Controller (Control Plane).
type Config struct {
	// ControlBaseURL is the externally reachable base URL of the Controller HTTP API (for GitHub OAuth callbacks).
	ControlBaseURL string
	// TunnelServerURL is the default externally reachable URL of the Tunnel Server where `free-tunnel up` connects.
	// If empty, the Controller advertises the public URL reported by a connected Tunnel Server node over gRPC.
	TunnelServerURL string
	// VerifyBaseDomain is the base domain used in CNAME verification targets (<token>.verify.<VerifyBaseDomain>).
	VerifyBaseDomain string
	// AdminKey is an optional static master administrator API key (independent of GitHub).
	AdminKey string
	// DefaultTokenTTL is the default expiration for user API tokens issued on login or token creation (default 30d).
	DefaultTokenTTL time.Duration
	// AdminSessionTTL is the expiration for admin login session tokens (default 24h).
	AdminSessionTTL time.Duration
	// InternalToken is an optional shared secret required from Tunnel Servers connecting over gRPC.
	InternalToken string
	Logger        *log.Logger
}

// Controller is the FreeTunnel Control Plane.
// It owns bbolt persistence, independent Admin auth, GitHub user auth, multi-token lifecycle,
// TXT domain verification, the HTTP API, and the internal gRPC server.
type Controller struct {
	cfg      Config
	store    *store.Store
	github   *auth.GitHubClient
	verifier *dns.Verifier
	cluster  *ClusterState
	logger   *log.Logger
	mux      *http.ServeMux // Full API (User + Admin) — served on internal/management port 8000
	userMux  *http.ServeMux // General User API only — safe to expose publicly on ports 80/443
}

// New constructs a Controller instance.
func New(cfg Config, st *store.Store, gh *auth.GitHubClient, verifier *dns.Verifier) *Controller {
	if cfg.VerifyBaseDomain == "" {
		cfg.VerifyBaseDomain = "freetunnel.local"
	}
	if cfg.DefaultTokenTTL <= 0 {
		cfg.DefaultTokenTTL = DefaultUserTokenTTL
	}
	if cfg.AdminSessionTTL <= 0 {
		cfg.AdminSessionTTL = DefaultAdminTokenTTL
	}
	if cfg.Logger == nil {
		cfg.Logger = log.Default()
	}
	if verifier == nil {
		verifier = dns.NewVerifier(nil)
	}

	c := &Controller{
		cfg:      cfg,
		store:    st,
		github:   gh,
		verifier: verifier,
		cluster:  newClusterState(),
		logger:   cfg.Logger,
		mux:      http.NewServeMux(),
		userMux:  http.NewServeMux(),
	}
	c.registerRoutes()
	return c
}

// HTTPHandler returns the full HTTP handler (User API + Admin API), served on port 8000.
func (c *Controller) HTTPHandler() http.Handler {
	return c.mux
}

// PublicUserHTTPHandler returns an HTTP handler restricted strictly to general user endpoints
// (GitHub OAuth, user tokens, user domains, user tunnels, info, healthz) without /api/v1/admin/*.
// Safe to expose on standard public ports 80/443 so end users behind restrictive firewalls can connect.
func (c *Controller) PublicUserHTTPHandler() http.Handler {
	return c.userMux
}

// Cluster returns the live gRPC-synchronized cluster state (nodes & tunnels).
func (c *Controller) Cluster() *ClusterState {
	return c.cluster
}

func (c *Controller) tunnelServerURL() string {
	if u := strings.TrimRight(strings.TrimSpace(c.cfg.TunnelServerURL), "/"); u != "" {
		return u
	}
	return c.cluster.PickLeastLoadedTunnelServerURL()
}

func (c *Controller) tunnelServerEndpoints() []api.TunnelServerEndpoint {
	endpoints := c.cluster.ListTunnelServerEndpoints()
	if explicit := strings.TrimRight(strings.TrimSpace(c.cfg.TunnelServerURL), "/"); explicit != "" && len(endpoints) == 0 {
		return []api.TunnelServerEndpoint{{NodeID: "default", URL: explicit}}
	}
	return endpoints
}

func (c *Controller) registerRoutes() {
	c.registerUserRoutes(c.mux)
	c.registerAdminRoutes(c.mux)
	c.registerUserRoutes(c.userMux)
}

func (c *Controller) registerUserRoutes(m *http.ServeMux) {
	m.HandleFunc("/healthz", c.handleHealthz)
	m.HandleFunc("/api/v1/info", c.handleInfo)

	// Regular GitHub User authentication endpoints
	m.HandleFunc("/api/v1/auth/login", c.handleAuthLoginStart)
	m.HandleFunc("/api/v1/auth/login/", c.handleAuthLoginPoll)
	m.HandleFunc("/api/v1/auth/github-token", c.handleAuthGitHubToken)
	m.HandleFunc("/api/v1/auth/me", c.handleAuthMe)
	m.HandleFunc("/api/v1/auth/logout", c.handleAuthLogout)
	m.HandleFunc("/auth/github/start", c.handleGitHubOAuthStart)
	m.HandleFunc("/auth/github/callback", c.handleGitHubOAuthCallback)

	// User-scoped endpoints (strictly limited to the authenticated GitHub user's own tokens, domains, and tunnels)
	m.HandleFunc("/api/v1/tokens", c.handleUserTokens)
	m.HandleFunc("/api/v1/tokens/", c.handleUserTokenItem)
	m.HandleFunc("/api/v1/domains", c.handleDomains)
	m.HandleFunc("/api/v1/domains/verify", c.handleDomainsVerify)
	m.HandleFunc("/api/v1/domains/", c.handleDomainItem)
	m.HandleFunc("/api/v1/tunnels", c.handleUserTunnels)
	m.HandleFunc("/api/v1/tunnels/", c.handleUserTunnelItem)
}

func (c *Controller) registerAdminRoutes(m *http.ServeMux) {
	// Independent Admin authentication & management endpoints (never accepts GitHub user tokens)
	m.HandleFunc("/api/v1/admin/auth/login", c.handleAdminAuthLogin)
	m.HandleFunc("/api/v1/admin/auth/logout", c.handleAdminAuthLogout)
	m.HandleFunc("/api/v1/admin/auth/me", c.handleAdminAuthMe)
	m.HandleFunc("/api/v1/admin/admins", c.handleAdminAccounts)
	m.HandleFunc("/api/v1/admin/admins/", c.handleAdminAccountItem)
	m.HandleFunc("/api/v1/admin/users", c.handleAdminUsers)
	m.HandleFunc("/api/v1/admin/users/", c.handleAdminUserItem)
	m.HandleFunc("/api/v1/admin/domains", c.handleAdminDomains)
	m.HandleFunc("/api/v1/admin/domains/", c.handleAdminDomainItem)
	m.HandleFunc("/api/v1/admin/tunnels", c.handleAdminTunnels)
	m.HandleFunc("/api/v1/admin/tunnels/", c.handleAdminTunnelItem)
	m.HandleFunc("/api/v1/admin/nodes", c.handleAdminNodes)
}

func (c *Controller) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "component": "controller"})
}

func (c *Controller) cnameDomain() string {
	return c.cluster.PickCNAMEDomain()
}

func (c *Controller) handleInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tunnel_server_url":         c.tunnelServerURL(),
		"tunnel_servers":            c.tunnelServerEndpoints(),
		"cname_domain":              c.cnameDomain(),
		"default_token_ttl_seconds": int64(c.cfg.DefaultTokenTTL.Seconds()),
	})
}

// =============================================================================
// Regular GitHub User Auth
// =============================================================================

func (c *Controller) handleAuthLoginStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !c.github.OAuthConfigured() {
		writeError(w, http.StatusServiceUnavailable, "GitHub OAuth is not configured on this controller (set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET, or use --github-token)")
		return
	}

	sess, err := c.store.CreateLoginSession(10 * time.Minute)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create login session")
		return
	}

	baseURL := c.resolveControlBaseURL(r)
	authURL := fmt.Sprintf("%s/auth/github/start?session=%s", baseURL, sess.ID)

	writeJSON(w, http.StatusOK, map[string]any{
		"session_id": sess.ID,
		"auth_url":   authURL,
		"expires_at": sess.ExpiresAt,
	})
}

func (c *Controller) handleAuthLoginPoll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	sessionID := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/v1/auth/login/"))
	if sessionID == "" {
		writeError(w, http.StatusBadRequest, "missing session_id")
		return
	}

	sess, err := c.store.GetLoginSession(sessionID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "login session not found")
		return
	}
	if errors.Is(err, store.ErrSessionExpired) {
		writeError(w, http.StatusGone, "login session expired")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load login session")
		return
	}

	if sess.Status != "completed" {
		writeJSON(w, http.StatusOK, map[string]any{"status": "pending"})
		return
	}

	user, err := c.store.GetUser(sess.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load user")
		return
	}
	_ = c.store.ConsumeLoginSession(sess.ID)

	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "completed",
		"token":      sess.RawToken,
		"token_id":   sess.TokenID,
		"expires_at": sess.TokenExpiry,
		"user":       user,
	})
}

func (c *Controller) handleGitHubOAuthStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	sessionID := strings.TrimSpace(r.URL.Query().Get("session"))
	if sessionID == "" {
		http.Error(w, "missing session query parameter", http.StatusBadRequest)
		return
	}

	sess, err := c.store.GetLoginSession(sessionID)
	if err != nil {
		http.Error(w, "invalid or expired login session", http.StatusBadRequest)
		return
	}

	redirectURI := c.resolveControlBaseURL(r) + "/auth/github/callback"
	authorizeURL, err := c.github.BuildAuthorizeURL(sess.State, redirectURI)
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, authorizeURL, http.StatusFound)
}

func (c *Controller) handleGitHubOAuthCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if errParam := r.URL.Query().Get("error"); errParam != "" {
		desc := r.URL.Query().Get("error_description")
		http.Error(w, fmt.Sprintf("GitHub authorization failed: %s (%s)", errParam, desc), http.StatusBadRequest)
		return
	}

	code := strings.TrimSpace(r.URL.Query().Get("code"))
	state := strings.TrimSpace(r.URL.Query().Get("state"))
	if code == "" || state == "" {
		http.Error(w, "missing code or state parameter", http.StatusBadRequest)
		return
	}

	sess, err := c.store.FindLoginSessionByState(state)
	if err != nil {
		http.Error(w, "invalid or expired OAuth state", http.StatusBadRequest)
		return
	}

	redirectURI := c.resolveControlBaseURL(r) + "/auth/github/callback"
	accessToken, err := c.github.ExchangeCode(r.Context(), code, redirectURI)
	if err != nil {
		c.logger.Printf("GitHub OAuth code exchange failed: %v", err)
		http.Error(w, "failed to exchange GitHub authorization code", http.StatusBadGateway)
		return
	}

	ghUser, err := c.github.FetchUser(r.Context(), accessToken)
	if err != nil {
		c.logger.Printf("GitHub FetchUser failed: %v", err)
		http.Error(w, "failed to fetch GitHub user profile", http.StatusBadGateway)
		return
	}

	user, err := c.store.UpsertGitHubUser(ghUser.ID, ghUser.Login, ghUser.Name, ghUser.Email, ghUser.AvatarURL)
	if err != nil {
		http.Error(w, "failed to save user", http.StatusInternalServerError)
		return
	}
	if user.Disabled {
		http.Error(w, "this account has been disabled by an administrator", http.StatusForbidden)
		return
	}

	apiToken, tokMeta, err := c.store.CreateAPIToken(user.ID, "github-oauth", c.cfg.DefaultTokenTTL)
	if err != nil {
		http.Error(w, "failed to issue API token", http.StatusInternalServerError)
		return
	}

	if err := c.store.CompleteLoginSession(sess.ID, user.ID, user.GitHubLogin, apiToken, tokMeta); err != nil {
		http.Error(w, "failed to complete login session", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<!doctype html>
<html>
<head><meta charset="utf-8"><title>FreeTunnel Login Complete</title></head>
<body style="font-family: system-ui, sans-serif; max-width: 520px; margin: 4rem auto; text-align: center;">
  <h1>FreeTunnel</h1>
  <p>GitHub account <strong>@%s</strong> is now linked.</p>
  <p>You can close this tab and return to your terminal.</p>
</body>
</html>`, html.EscapeString(user.GitHubLogin))
}

func (c *Controller) handleAuthGitHubToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		GitHubToken string `json:"github_token"`
		Label       string `json:"label"`
		TTLSeconds  int64  `json:"ttl_seconds,omitempty"`
		NoExpiry    bool   `json:"no_expiry,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.GitHubToken) == "" {
		writeError(w, http.StatusBadRequest, "github_token is required")
		return
	}

	ghUser, err := c.github.FetchUser(r.Context(), req.GitHubToken)
	if err != nil {
		writeError(w, http.StatusUnauthorized, fmt.Sprintf("GitHub authentication failed: %v", err))
		return
	}

	user, err := c.store.UpsertGitHubUser(ghUser.ID, ghUser.Login, ghUser.Name, ghUser.Email, ghUser.AvatarURL)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save user")
		return
	}
	if user.Disabled {
		writeError(w, http.StatusForbidden, "this account has been disabled by an administrator")
		return
	}

	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = "github-token"
	}
	ttl := c.resolveUserTokenTTL(req.TTLSeconds, req.NoExpiry)
	apiToken, tokMeta, err := c.store.CreateAPIToken(user.ID, label, ttl)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to issue API token")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"token":      apiToken,
		"token_id":   tokMeta.ID,
		"expires_at": tokMeta.ExpiresAt,
		"token_info": toTokenInfo(*tokMeta, tokMeta.ID, time.Now().UTC()),
		"user":       user,
	})
}

func (c *Controller) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	user, tok, _, ok := c.authenticateUser(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user":  user,
		"token": toTokenInfo(*tok, tok.ID, time.Now().UTC()),
	})
}

func (c *Controller) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	_, tok, rawToken, ok := c.authenticateUser(w, r)
	if !ok {
		return
	}
	if err := c.store.RevokeToken(rawToken); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to revoke token")
		return
	}
	if tok != nil && tok.ID != "" {
		c.cluster.BroadcastDisconnectToken(tok.ID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "logged_out"})
}

// =============================================================================
// User Multi-Token Management (/api/v1/tokens)
// =============================================================================

func (c *Controller) handleUserTokens(w http.ResponseWriter, r *http.Request) {
	user, currentTok, _, ok := c.authenticateUser(w, r)
	if !ok {
		return
	}

	switch r.Method {
	case http.MethodGet:
		list, err := c.store.ListUserTokens(user.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to list tokens")
			return
		}
		now := time.Now().UTC()
		out := make([]api.TokenInfo, 0, len(list))
		for _, tok := range list {
			out = append(out, toTokenInfo(tok, currentTok.ID, now))
		}
		writeJSON(w, http.StatusOK, map[string]any{"tokens": out})

	case http.MethodPost:
		var req struct {
			Label      string `json:"label"`
			TTLSeconds int64  `json:"ttl_seconds,omitempty"`
			NoExpiry   bool   `json:"no_expiry,omitempty"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.TTLSeconds < 0 {
			writeError(w, http.StatusBadRequest, "ttl_seconds cannot be negative")
			return
		}
		ttl := c.resolveUserTokenTTL(req.TTLSeconds, req.NoExpiry)
		rawToken, tokMeta, err := c.store.CreateAPIToken(user.ID, req.Label, ttl)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to create token")
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"token":      rawToken,
			"token_info": toTokenInfo(*tokMeta, currentTok.ID, time.Now().UTC()),
		})

	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (c *Controller) handleUserTokenItem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	user, _, _, ok := c.authenticateUser(w, r)
	if !ok {
		return
	}
	tokenID := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/v1/tokens/"))
	if tokenID == "" {
		writeError(w, http.StatusBadRequest, "missing token id")
		return
	}
	err := c.store.RevokeUserTokenByID(user.ID, tokenID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "token not found")
		return
	}
	if errors.Is(err, store.ErrForbidden) {
		writeError(w, http.StatusForbidden, "token belongs to another user")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to revoke token")
		return
	}
	c.cluster.BroadcastDisconnectToken(tokenID)
	writeJSON(w, http.StatusOK, map[string]any{"revoked": tokenID})
}

// =============================================================================
// User Domains & Tunnels
// =============================================================================

func (c *Controller) handleDomains(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	user, _, _, ok := c.authenticateUser(w, r)
	if !ok {
		return
	}
	domains, err := c.store.ListUserDomains(user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list domains")
		return
	}
	if domains == nil {
		domains = []store.DomainRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"domains": domains})
}

func (c *Controller) handleDomainsVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	user, _, _, ok := c.authenticateUser(w, r)
	if !ok {
		return
	}

	var req struct {
		Domain  string   `json:"domain"`
		Domains []string `json:"domains"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	targets := req.Domains
	if req.Domain != "" {
		targets = append(targets, req.Domain)
	}
	if len(targets) == 0 {
		writeError(w, http.StatusBadRequest, "domain or domains is required")
		return
	}

	results := make([]api.DomainVerificationStatus, 0, len(targets))
	allVerified := true
	hasConflict := false

	for _, rawDomain := range targets {
		domain := tunnelfile.NormalizeDomain(rawDomain)
		if err := tunnelfile.ValidateDomain(domain); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		st, err := c.verifyOrChallengeDomain(r.Context(), user.ID, domain)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !st.Verified {
			allVerified = false
		}
		if st.Conflict {
			hasConflict = true
		}
		results = append(results, st)
	}

	statusCode := http.StatusOK
	if hasConflict {
		statusCode = http.StatusConflict
	}
	writeJSON(w, statusCode, map[string]any{
		"all_verified":      allVerified,
		"tunnel_server_url": c.tunnelServerURL(),
		"tunnel_servers":    c.tunnelServerEndpoints(),
		"cname_domain":      c.cnameDomain(),
		"results":           results,
	})
}

func (c *Controller) handleDomainItem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	user, _, _, ok := c.authenticateUser(w, r)
	if !ok {
		return
	}
	domain := tunnelfile.NormalizeDomain(strings.TrimPrefix(r.URL.Path, "/api/v1/domains/"))
	if err := tunnelfile.ValidateDomain(domain); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	err := c.store.DeleteDomain(user.ID, domain)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}
	if errors.Is(err, store.ErrDomainOwnedByOthers) {
		writeError(w, http.StatusForbidden, "domain belongs to another user")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete domain")
		return
	}
	c.cluster.BroadcastRemoveDomain(domain)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": domain})
}

func (c *Controller) handleUserTunnels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	user, _, _, ok := c.authenticateUser(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tunnels": c.cluster.ListTunnelsByUser(user.ID),
	})
}

func (c *Controller) handleUserTunnelItem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	user, _, _, ok := c.authenticateUser(w, r)
	if !ok {
		return
	}
	tunnelID := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/v1/tunnels/"))
	if tunnelID == "" {
		writeError(w, http.StatusBadRequest, "missing tunnel id")
		return
	}
	err := c.cluster.DisconnectTunnelByUser(user.ID, tunnelID)
	if errors.Is(err, ErrTunnelNotFound) {
		writeError(w, http.StatusNotFound, "tunnel not found")
		return
	}
	if errors.Is(err, ErrTunnelForbidden) {
		writeError(w, http.StatusForbidden, "cannot manage another user's tunnel")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"disconnected": tunnelID})
}

// =============================================================================
// Independent Admin Auth & Management (/api/v1/admin/*)
// =============================================================================

func (c *Controller) handleAdminAuthLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Username   string `json:"username"`
		Password   string `json:"password"`
		TTLSeconds int64  `json:"ttl_seconds,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	admin, err := c.store.AuthenticateAdminPassword(req.Username, req.Password)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid admin username or password")
		return
	}

	ttl := c.cfg.AdminSessionTTL
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	rawToken, tokMeta, err := c.store.CreateAdminToken(admin.Username, "admin-cli", ttl)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to issue admin session token")
		return
	}

	exp := tokMeta.ExpiresAt
	writeJSON(w, http.StatusOK, map[string]any{
		"token":      rawToken,
		"expires_at": exp,
		"admin": api.AdminPrincipal{
			Username:   admin.Username,
			AuthMethod: "password_session",
			ExpiresAt:  &exp,
		},
	})
}

func (c *Controller) handleAdminAuthLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	principal, rawToken, ok := c.requireAdmin(w, r)
	if !ok {
		return
	}
	if principal.AuthMethod == "password_session" && rawToken != "" {
		_ = c.store.RevokeAdminToken(rawToken)
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "logged_out"})
}

func (c *Controller) handleAdminAuthMe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	principal, _, ok := c.requireAdmin(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"admin": principal})
}

func (c *Controller) handleAdminAccounts(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := c.requireAdmin(w, r); !ok {
		return
	}

	switch r.Method {
	case http.MethodGet:
		admins, err := c.store.ListAdmins()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to list admins")
			return
		}
		if admins == nil {
			admins = []store.Admin{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"admins": admins})

	case http.MethodPost:
		var req struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		admin, err := c.store.CreateAdmin(req.Username, req.Password)
		if errors.Is(err, store.ErrAlreadyExists) {
			writeError(w, http.StatusConflict, "admin username already exists")
			return
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"admin": admin})

	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (c *Controller) handleAdminAccountItem(w http.ResponseWriter, r *http.Request) {
	principal, _, ok := c.requireAdmin(w, r)
	if !ok {
		return
	}

	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/admin/admins/"), "/")
	parts := strings.Split(rest, "/")

	switch {
	case r.Method == http.MethodPut && len(parts) == 2 && parts[1] == "password":
		var req struct {
			Password string `json:"password"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		err := c.store.UpdateAdminPassword(parts[0], req.Password)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "admin not found")
			return
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"updated": parts[0]})

	case r.Method == http.MethodDelete && len(parts) == 1 && parts[0] != "":
		target := strings.ToLower(strings.TrimSpace(parts[0]))
		if principal.AuthMethod == "password_session" && target == principal.Username {
			writeError(w, http.StatusBadRequest, "administrators cannot delete their own active account")
			return
		}
		err := c.store.DeleteAdmin(target)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "admin not found")
			return
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": target})

	default:
		writeError(w, http.StatusNotFound, "unknown admin account action")
	}
}

func (c *Controller) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if _, _, ok := c.requireAdmin(w, r); !ok {
		return
	}
	users, err := c.store.ListUsers()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list users")
		return
	}
	if users == nil {
		users = []store.User{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (c *Controller) handleAdminUserItem(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := c.requireAdmin(w, r); !ok {
		return
	}
	if r.Method != http.MethodPut {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/admin/users/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] != "disabled" {
		writeError(w, http.StatusNotFound, "unknown admin user action")
		return
	}
	targetUserID := parts[0]

	var req struct {
		Disabled bool `json:"disabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	updated, err := c.store.SetUserDisabled(targetUserID, req.Disabled)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update user status")
		return
	}
	if req.Disabled {
		c.cluster.BroadcastDisconnectUser(targetUserID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": updated})
}

func (c *Controller) handleAdminDomains(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if _, _, ok := c.requireAdmin(w, r); !ok {
		return
	}
	domains, err := c.store.ListAllDomains()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list domains")
		return
	}
	if domains == nil {
		domains = []store.DomainRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"domains": domains})
}

func (c *Controller) handleAdminDomainItem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if _, _, ok := c.requireAdmin(w, r); !ok {
		return
	}
	domain := tunnelfile.NormalizeDomain(strings.TrimPrefix(r.URL.Path, "/api/v1/admin/domains/"))
	if err := tunnelfile.ValidateDomain(domain); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	err := c.store.AdminDeleteDomain(domain)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete domain")
		return
	}
	c.cluster.BroadcastRemoveDomain(domain)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": domain})
}

func (c *Controller) handleAdminTunnels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if _, _, ok := c.requireAdmin(w, r); !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tunnels": c.cluster.ListAllTunnels(),
	})
}

func (c *Controller) handleAdminTunnelItem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if _, _, ok := c.requireAdmin(w, r); !ok {
		return
	}
	tunnelID := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/v1/admin/tunnels/"))
	if tunnelID == "" {
		writeError(w, http.StatusBadRequest, "missing tunnel id")
		return
	}
	if err := c.cluster.DisconnectTunnelAdmin(tunnelID); errors.Is(err, ErrTunnelNotFound) {
		writeError(w, http.StatusNotFound, "tunnel not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"disconnected": tunnelID})
}

func (c *Controller) handleAdminNodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if _, _, ok := c.requireAdmin(w, r); !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes": c.cluster.ListNodes(),
	})
}

// =============================================================================
// Helpers & Auth Middlewares
// =============================================================================

func (c *Controller) verifyOrChallengeDomain(ctx context.Context, userID, domain string) (api.DomainVerificationStatus, error) {
	cnameDomain := c.cnameDomain()

	existing, err := c.store.GetDomain(domain)
	if err == nil {
		if existing.Verified {
			if existing.UserID == userID {
				return api.DomainVerificationStatus{
					Domain:          domain,
					Verified:        true,
					AlreadyVerified: true,
					TXTHost:         existing.TXTHost,
					TXTValue:        existing.TXTValue,
					CNAMEDomain:     cnameDomain,
					Message:         "domain already verified",
				}, nil
			}
			return api.DomainVerificationStatus{
				Domain:   domain,
				Verified: false,
				Conflict: true,
				Message:  "domain is already verified by another account",
			}, nil
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return api.DomainVerificationStatus{}, err
	}

	ch, err := c.store.GetOrCreateDomainChallenge(userID, domain)
	if errors.Is(err, store.ErrDomainOwnedByOthers) {
		return api.DomainVerificationStatus{
			Domain:   domain,
			Verified: false,
			Conflict: true,
			Message:  "domain is already verified by another account",
		}, nil
	}
	if err != nil {
		return api.DomainVerificationStatus{}, err
	}

	res := c.verifier.CheckTXT(ctx, domain, ch.TXTHost, ch.TXTValue)
	if res.Verified {
		if _, err := c.store.MarkDomainVerified(userID, domain, ch.TXTHost, ch.TXTValue); err != nil {
			if errors.Is(err, store.ErrDomainOwnedByOthers) {
				return api.DomainVerificationStatus{
					Domain:   domain,
					Verified: false,
					Conflict: true,
					Message:  "domain is already verified by another account",
				}, nil
			}
			return api.DomainVerificationStatus{}, err
		}
		return api.DomainVerificationStatus{
			Domain:      domain,
			Verified:    true,
			TXTHost:     ch.TXTHost,
			TXTValue:    ch.TXTValue,
			ObservedTXT: res.Observed,
			CNAMEDomain: cnameDomain,
			Message:     "domain ownership verified via TXT record",
		}, nil
	}

	return api.DomainVerificationStatus{
		Domain:      domain,
		Verified:    false,
		TXTHost:     ch.TXTHost,
		TXTValue:    ch.TXTValue,
		ObservedTXT: res.Observed,
		CNAMEDomain: cnameDomain,
		Message:     res.Message,
	}, nil
}

func (c *Controller) authenticateUser(w http.ResponseWriter, r *http.Request) (*store.User, *store.APIToken, string, bool) {
	rawToken := extractBearer(r.Header.Get("Authorization"))
	if rawToken == "" {
		writeError(w, http.StatusUnauthorized, "missing or invalid Authorization bearer token")
		return nil, nil, "", false
	}
	user, tok, err := c.store.AuthenticateToken(rawToken)
	if errors.Is(err, store.ErrTokenExpired) {
		writeError(w, http.StatusUnauthorized, "token expired")
		return nil, nil, "", false
	}
	if errors.Is(err, store.ErrUserDisabled) {
		writeError(w, http.StatusForbidden, "account is disabled by an administrator")
		return nil, nil, "", false
	}
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid or revoked token")
		return nil, nil, "", false
	}
	return user, tok, rawToken, true
}

func (c *Controller) requireAdmin(w http.ResponseWriter, r *http.Request) (*api.AdminPrincipal, string, bool) {
	adminKeyHeader := strings.TrimSpace(r.Header.Get(HeaderAdminKey))
	bearer := extractBearer(r.Header.Get("Authorization"))

	// 1. Check static master Admin Key (via X-Admin-Key or Authorization: Bearer <admin-key>).
	if c.cfg.AdminKey != "" {
		if adminKeyHeader != "" && subtle.ConstantTimeCompare([]byte(adminKeyHeader), []byte(c.cfg.AdminKey)) == 1 {
			return &api.AdminPrincipal{Username: "admin-key", AuthMethod: "admin_key"}, adminKeyHeader, true
		}
		if bearer != "" && subtle.ConstantTimeCompare([]byte(bearer), []byte(c.cfg.AdminKey)) == 1 {
			return &api.AdminPrincipal{Username: "admin-key", AuthMethod: "admin_key"}, bearer, true
		}
	}

	// 2. Check independent Admin password session token (fta_...).
	if strings.HasPrefix(bearer, "fta_") {
		admin, tok, err := c.store.AuthenticateAdminToken(bearer)
		if errors.Is(err, store.ErrTokenExpired) {
			writeError(w, http.StatusUnauthorized, "admin session token expired")
			return nil, "", false
		}
		if err != nil {
			writeError(w, http.StatusUnauthorized, "invalid or revoked admin session token")
			return nil, "", false
		}
		exp := tok.ExpiresAt
		return &api.AdminPrincipal{
			Username:   admin.Username,
			AuthMethod: "password_session",
			ExpiresAt:  &exp,
		}, bearer, true
	}

	// 3. Explicitly reject GitHub user tokens (ft_...) with 403 Forbidden.
	if strings.HasPrefix(bearer, "ft_") {
		writeError(w, http.StatusForbidden, "administrator credentials required (GitHub user tokens cannot access admin APIs)")
		return nil, "", false
	}

	writeError(w, http.StatusUnauthorized, "missing or invalid administrator credentials")
	return nil, "", false
}

func (c *Controller) resolveUserTokenTTL(ttlSeconds int64, noExpiry bool) time.Duration {
	if noExpiry {
		return 0
	}
	if ttlSeconds > 0 {
		return time.Duration(ttlSeconds) * time.Second
	}
	return c.cfg.DefaultTokenTTL
}

func (c *Controller) resolveControlBaseURL(r *http.Request) string {
	if c.cfg.ControlBaseURL != "" {
		return strings.TrimRight(c.cfg.ControlBaseURL, "/")
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s", scheme, r.Host)
}

func toTokenInfo(tok store.APIToken, currentTokenID string, now time.Time) api.TokenInfo {
	return api.TokenInfo{
		ID:         tok.ID,
		Label:      tok.Label,
		TokenHint:  tok.TokenHint,
		CreatedAt:  tok.CreatedAt,
		ExpiresAt:  tok.ExpiresAt,
		LastUsedAt: tok.LastUsedAt,
		Expired:    tok.IsExpired(now),
		Current:    currentTokenID != "" && tok.ID == currentTokenID,
	}
}

func extractBearer(header string) string {
	h := strings.TrimSpace(header)
	if !strings.HasPrefix(strings.ToLower(h), "bearer ") {
		return ""
	}
	return strings.TrimSpace(h[len("bearer "):])
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{"error": message})
}
