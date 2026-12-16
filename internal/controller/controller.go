package controller

import (
	"context"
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

// Config configures the FreeTunnel Controller (Control Plane).
type Config struct {
	// ControlBaseURL is the externally reachable base URL of the Controller HTTP API (for GitHub OAuth callbacks).
	ControlBaseURL string
	// TunnelServerURL is the default externally reachable URL of the Tunnel Server where `free-tunnel up` connects.
	// If empty, the Controller advertises the public URL reported by a connected Tunnel Server node over gRPC.
	TunnelServerURL string
	// VerifyBaseDomain is the base domain used in CNAME verification targets (<token>.verify.<VerifyBaseDomain>).
	VerifyBaseDomain string
	// AdminGitHubUsers is the list of GitHub usernames automatically granted the "admin" role.
	AdminGitHubUsers []string
	// InternalToken is an optional shared secret required from Tunnel Servers connecting over gRPC.
	InternalToken string
	Logger        *log.Logger
}

// Controller is the FreeTunnel Control Plane.
// It owns bbolt persistence, GitHub auth, RBAC, CNAME verification, the HTTP API, and the internal gRPC server.
type Controller struct {
	cfg         Config
	adminLogins map[string]struct{}
	store       *store.Store
	github      *auth.GitHubClient
	verifier    *dns.Verifier
	cluster     *ClusterState
	logger      *log.Logger
	mux         *http.ServeMux
}

// New constructs a Controller instance.
func New(cfg Config, st *store.Store, gh *auth.GitHubClient, verifier *dns.Verifier) *Controller {
	if cfg.VerifyBaseDomain == "" {
		cfg.VerifyBaseDomain = "freetunnel.local"
	}
	if cfg.Logger == nil {
		cfg.Logger = log.Default()
	}
	if verifier == nil {
		verifier = dns.NewVerifier(nil)
	}

	adminLogins := make(map[string]struct{}, len(cfg.AdminGitHubUsers))
	for _, login := range cfg.AdminGitHubUsers {
		l := strings.ToLower(strings.TrimSpace(login))
		if l != "" {
			adminLogins[l] = struct{}{}
		}
	}

	c := &Controller{
		cfg:         cfg,
		adminLogins: adminLogins,
		store:       st,
		github:      gh,
		verifier:    verifier,
		cluster:     newClusterState(),
		logger:      cfg.Logger,
		mux:         http.NewServeMux(),
	}
	c.registerRoutes()
	return c
}

// HTTPHandler returns the HTTP handler for the Control API and GitHub OAuth endpoints.
func (c *Controller) HTTPHandler() http.Handler {
	return c.mux
}

// Cluster returns the live gRPC-synchronized cluster state (nodes & tunnels).
func (c *Controller) Cluster() *ClusterState {
	return c.cluster
}

func (c *Controller) isBootstrapAdmin(githubLogin string) bool {
	_, ok := c.adminLogins[strings.ToLower(strings.TrimSpace(githubLogin))]
	return ok
}

func (c *Controller) tunnelServerURL() string {
	if u := strings.TrimRight(strings.TrimSpace(c.cfg.TunnelServerURL), "/"); u != "" {
		return u
	}
	return c.cluster.DefaultTunnelServerURL()
}

func (c *Controller) registerRoutes() {
	c.mux.HandleFunc("/healthz", c.handleHealthz)
	c.mux.HandleFunc("/api/v1/info", c.handleInfo)

	// Authentication endpoints
	c.mux.HandleFunc("/api/v1/auth/login", c.handleAuthLoginStart)
	c.mux.HandleFunc("/api/v1/auth/login/", c.handleAuthLoginPoll)
	c.mux.HandleFunc("/api/v1/auth/github-token", c.handleAuthGitHubToken)
	c.mux.HandleFunc("/api/v1/auth/me", c.handleAuthMe)
	c.mux.HandleFunc("/api/v1/auth/logout", c.handleAuthLogout)
	c.mux.HandleFunc("/auth/github/start", c.handleGitHubOAuthStart)
	c.mux.HandleFunc("/auth/github/callback", c.handleGitHubOAuthCallback)

	// User-scoped endpoints (strictly limited to the authenticated user's own domains & tunnels)
	c.mux.HandleFunc("/api/v1/domains", c.handleDomains)
	c.mux.HandleFunc("/api/v1/domains/verify", c.handleDomainsVerify)
	c.mux.HandleFunc("/api/v1/domains/", c.handleDomainItem)
	c.mux.HandleFunc("/api/v1/tunnels", c.handleUserTunnels)
	c.mux.HandleFunc("/api/v1/tunnels/", c.handleUserTunnelItem)

	// Admin-only endpoints (strictly require role == "admin")
	c.mux.HandleFunc("/api/v1/admin/users", c.handleAdminUsers)
	c.mux.HandleFunc("/api/v1/admin/users/", c.handleAdminUserItem)
	c.mux.HandleFunc("/api/v1/admin/domains", c.handleAdminDomains)
	c.mux.HandleFunc("/api/v1/admin/domains/", c.handleAdminDomainItem)
	c.mux.HandleFunc("/api/v1/admin/tunnels", c.handleAdminTunnels)
	c.mux.HandleFunc("/api/v1/admin/tunnels/", c.handleAdminTunnelItem)
	c.mux.HandleFunc("/api/v1/admin/nodes", c.handleAdminNodes)
}

func (c *Controller) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "component": "controller"})
}

func (c *Controller) handleInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tunnel_server_url":  c.tunnelServerURL(),
		"verify_base_domain": c.cfg.VerifyBaseDomain,
	})
}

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
		"status": "completed",
		"token":  sess.RawToken,
		"user":   user,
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

	user, err := c.store.UpsertGitHubUser(
		ghUser.ID, ghUser.Login, ghUser.Name, ghUser.Email, ghUser.AvatarURL,
		c.isBootstrapAdmin(ghUser.Login),
	)
	if err != nil {
		http.Error(w, "failed to save user", http.StatusInternalServerError)
		return
	}
	if user.Disabled {
		http.Error(w, "this account has been disabled by an administrator", http.StatusForbidden)
		return
	}

	apiToken, err := c.store.CreateAPIToken(user.ID, "github-oauth")
	if err != nil {
		http.Error(w, "failed to issue API token", http.StatusInternalServerError)
		return
	}

	if err := c.store.CompleteLoginSession(sess.ID, user.ID, user.GitHubLogin, apiToken); err != nil {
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
  <p>GitHub account <strong>@%s</strong> (%s) is now linked.</p>
  <p>You can close this tab and return to your terminal.</p>
</body>
</html>`, html.EscapeString(user.GitHubLogin), html.EscapeString(user.Role))
}

func (c *Controller) handleAuthGitHubToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		GitHubToken string `json:"github_token"`
		Label       string `json:"label"`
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

	user, err := c.store.UpsertGitHubUser(
		ghUser.ID, ghUser.Login, ghUser.Name, ghUser.Email, ghUser.AvatarURL,
		c.isBootstrapAdmin(ghUser.Login),
	)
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
	apiToken, err := c.store.CreateAPIToken(user.ID, label)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to issue API token")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"token": apiToken,
		"user":  user,
	})
}

func (c *Controller) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	user, _, ok := c.authenticate(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": user})
}

func (c *Controller) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	_, rawToken, ok := c.authenticate(w, r)
	if !ok {
		return
	}
	if err := c.store.RevokeToken(rawToken); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to revoke token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "logged_out"})
}

func (c *Controller) handleDomains(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	user, _, ok := c.authenticate(w, r)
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
	user, _, ok := c.authenticate(w, r)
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
		"results":           results,
	})
}

func (c *Controller) handleDomainItem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	user, _, ok := c.authenticate(w, r)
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
	user, _, ok := c.authenticate(w, r)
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
	user, _, ok := c.authenticate(w, r)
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
// Admin-only handlers (strictly require RoleAdmin)
// =============================================================================

func (c *Controller) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if _, ok := c.requireAdmin(w, r); !ok {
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
	adminUser, ok := c.requireAdmin(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPut {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/admin/users/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) != 2 || parts[0] == "" {
		writeError(w, http.StatusNotFound, "unknown admin user action")
		return
	}
	targetUserID, action := parts[0], parts[1]

	switch action {
	case "role":
		var req struct {
			Role string `json:"role"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if targetUserID == adminUser.ID && strings.EqualFold(strings.TrimSpace(req.Role), store.RoleUser) {
			writeError(w, http.StatusBadRequest, "administrators cannot demote themselves")
			return
		}
		updated, err := c.store.SetUserRole(targetUserID, req.Role)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		if errors.Is(err, store.ErrInvalidRole) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to update user role")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"user": updated})

	case "disabled":
		var req struct {
			Disabled bool `json:"disabled"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if targetUserID == adminUser.ID && req.Disabled {
			writeError(w, http.StatusBadRequest, "administrators cannot disable themselves")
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

	default:
		writeError(w, http.StatusNotFound, "unknown admin user action")
	}
}

func (c *Controller) handleAdminDomains(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if _, ok := c.requireAdmin(w, r); !ok {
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
	if _, ok := c.requireAdmin(w, r); !ok {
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
	if _, ok := c.requireAdmin(w, r); !ok {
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
	if _, ok := c.requireAdmin(w, r); !ok {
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
	if _, ok := c.requireAdmin(w, r); !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes": c.cluster.ListNodes(),
	})
}

func (c *Controller) verifyOrChallengeDomain(ctx context.Context, userID, domain string) (api.DomainVerificationStatus, error) {
	existing, err := c.store.GetDomain(domain)
	if err == nil {
		if existing.Verified {
			if existing.UserID == userID {
				return api.DomainVerificationStatus{
					Domain:          domain,
					Verified:        true,
					AlreadyVerified: true,
					CNAMEHost:       existing.CNAMEHost,
					CNAMETarget:     existing.CNAMETarget,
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

	ch, err := c.store.GetOrCreateDomainChallenge(userID, domain, c.cfg.VerifyBaseDomain)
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

	res := c.verifier.CheckCNAME(ctx, domain, ch.CNAMEHost, ch.CNAMETarget)
	if res.Verified {
		if _, err := c.store.MarkDomainVerified(userID, domain, ch.CNAMEHost, ch.CNAMETarget); err != nil {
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
			Domain:        domain,
			Verified:      true,
			CNAMEHost:     ch.CNAMEHost,
			CNAMETarget:   ch.CNAMETarget,
			ObservedCNAME: res.Observed,
			Message:       "domain ownership verified via CNAME record",
		}, nil
	}

	return api.DomainVerificationStatus{
		Domain:        domain,
		Verified:      false,
		CNAMEHost:     ch.CNAMEHost,
		CNAMETarget:   ch.CNAMETarget,
		ObservedCNAME: res.Observed,
		Message:       res.Message,
	}, nil
}

func (c *Controller) authenticate(w http.ResponseWriter, r *http.Request) (*store.User, string, bool) {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(strings.ToLower(header), "bearer ") {
		writeError(w, http.StatusUnauthorized, "missing or invalid Authorization bearer token")
		return nil, "", false
	}
	rawToken := strings.TrimSpace(header[len("bearer "):])
	if rawToken == "" {
		writeError(w, http.StatusUnauthorized, "empty bearer token")
		return nil, "", false
	}
	user, err := c.store.AuthenticateToken(rawToken)
	if errors.Is(err, store.ErrUserDisabled) {
		writeError(w, http.StatusForbidden, "account is disabled by an administrator")
		return nil, "", false
	}
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid or revoked token")
		return nil, "", false
	}
	return user, rawToken, true
}

func (c *Controller) requireAdmin(w http.ResponseWriter, r *http.Request) (*store.User, bool) {
	user, _, ok := c.authenticate(w, r)
	if !ok {
		return nil, false
	}
	if !user.IsAdmin() {
		writeError(w, http.StatusForbidden, "administrator privileges required")
		return nil, false
	}
	return user, true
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
