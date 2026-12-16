package server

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

	"github.com/hashicorp/yamux"

	"github.com/tuna2134/FreeTunnel/internal/auth"
	"github.com/tuna2134/FreeTunnel/internal/dns"
	"github.com/tuna2134/FreeTunnel/internal/store"
	"github.com/tuna2134/FreeTunnel/internal/tunnel"
	"github.com/tuna2134/FreeTunnel/internal/tunnelfile"
)

// Config holds configuration for the FreeTunnel control and proxy server.
type Config struct {
	// ControlBaseURL is the externally reachable base URL of the control API (used for GitHub OAuth callbacks).
	ControlBaseURL string
	// VerifyBaseDomain is the base domain used in CNAME verification targets:
	// <token>.verify.<VerifyBaseDomain>
	VerifyBaseDomain string
	// PublicHTTPPort / PublicHTTPSPort are informational values returned in tunnel status.
	PublicBaseURL string
	Logger        *log.Logger
}

// Server combines the FreeTunnel control plane (GitHub auth, domain verification, tunnel upgrade)
// with the public HTTP/HTTPS proxy handler.
type Server struct {
	cfg      Config
	store    *store.Store
	github   *auth.GitHubClient
	verifier *dns.Verifier
	registry *Registry
	logger   *log.Logger
	mux      *http.ServeMux
	proxy    *ProxyHandler
}

// New constructs a FreeTunnel Server instance.
func New(cfg Config, st *store.Store, gh *auth.GitHubClient, verifier *dns.Verifier) *Server {
	if cfg.VerifyBaseDomain == "" {
		cfg.VerifyBaseDomain = "freetunnel.local"
	}
	if cfg.Logger == nil {
		cfg.Logger = log.Default()
	}
	if verifier == nil {
		verifier = dns.NewVerifier(nil)
	}
	reg := NewRegistry()
	s := &Server{
		cfg:      cfg,
		store:    st,
		github:   gh,
		verifier: verifier,
		registry: reg,
		logger:   cfg.Logger,
		mux:      http.NewServeMux(),
		proxy: &ProxyHandler{
			Registry: reg,
			Logger:   cfg.Logger,
		},
	}
	s.registerRoutes()
	return s
}

// ControlHandler returns the HTTP handler for the control API, GitHub OAuth, and tunnel connect endpoints.
func (s *Server) ControlHandler() http.Handler {
	return s.mux
}

// ProxyHandler returns the HTTP handler for public incoming traffic.
func (s *Server) ProxyHandler() http.Handler {
	return s.proxy
}

// Registry returns the active tunnel registry.
func (s *Server) Registry() *Registry {
	return s.registry
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("/healthz", s.handleHealthz)
	s.mux.HandleFunc("/api/v1/auth/login", s.handleAuthLoginStart)
	s.mux.HandleFunc("/api/v1/auth/login/", s.handleAuthLoginPoll)
	s.mux.HandleFunc("/api/v1/auth/github-token", s.handleAuthGitHubToken)
	s.mux.HandleFunc("/api/v1/auth/me", s.handleAuthMe)
	s.mux.HandleFunc("/api/v1/auth/logout", s.handleAuthLogout)

	s.mux.HandleFunc("/auth/github/start", s.handleGitHubOAuthStart)
	s.mux.HandleFunc("/auth/github/callback", s.handleGitHubOAuthCallback)

	s.mux.HandleFunc("/api/v1/domains", s.handleDomains)
	s.mux.HandleFunc("/api/v1/domains/verify", s.handleDomainsVerify)
	s.mux.HandleFunc("/api/v1/domains/", s.handleDomainItem)

	s.mux.HandleFunc("/api/v1/tunnel/connect", s.handleTunnelConnect)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

// POST /api/v1/auth/login
func (s *Server) handleAuthLoginStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.github.OAuthConfigured() {
		writeError(w, http.StatusServiceUnavailable, "GitHub OAuth is not configured on this server (set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET, or use --github-token)")
		return
	}

	sess, err := s.store.CreateLoginSession(10 * time.Minute)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create login session")
		return
	}

	baseURL := s.resolveControlBaseURL(r)
	authURL := fmt.Sprintf("%s/auth/github/start?session=%s", baseURL, sess.ID)

	writeJSON(w, http.StatusOK, map[string]any{
		"session_id": sess.ID,
		"auth_url":   authURL,
		"expires_at": sess.ExpiresAt,
	})
}

// GET /api/v1/auth/login/{session_id}
func (s *Server) handleAuthLoginPoll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	sessionID := strings.TrimPrefix(r.URL.Path, "/api/v1/auth/login/")
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		writeError(w, http.StatusBadRequest, "missing session_id")
		return
	}

	sess, err := s.store.GetLoginSession(sessionID)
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
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "pending",
		})
		return
	}

	user, err := s.store.GetUser(sess.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load user")
		return
	}
	_ = s.store.ConsumeLoginSession(sess.ID)

	writeJSON(w, http.StatusOK, map[string]any{
		"status": "completed",
		"token":  sess.RawToken,
		"user":   user,
	})
}

// GET /auth/github/start?session=<id>
func (s *Server) handleGitHubOAuthStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	sessionID := strings.TrimSpace(r.URL.Query().Get("session"))
	if sessionID == "" {
		http.Error(w, "missing session query parameter", http.StatusBadRequest)
		return
	}

	sess, err := s.store.GetLoginSession(sessionID)
	if err != nil {
		http.Error(w, "invalid or expired login session", http.StatusBadRequest)
		return
	}

	redirectURI := s.resolveControlBaseURL(r) + "/auth/github/callback"
	authorizeURL, err := s.github.BuildAuthorizeURL(sess.State, redirectURI)
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, authorizeURL, http.StatusFound)
}

// GET /auth/github/callback?code=...&state=...
func (s *Server) handleGitHubOAuthCallback(w http.ResponseWriter, r *http.Request) {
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

	sess, err := s.store.FindLoginSessionByState(state)
	if err != nil {
		http.Error(w, "invalid or expired OAuth state", http.StatusBadRequest)
		return
	}

	redirectURI := s.resolveControlBaseURL(r) + "/auth/github/callback"
	accessToken, err := s.github.ExchangeCode(r.Context(), code, redirectURI)
	if err != nil {
		s.logger.Printf("GitHub OAuth code exchange failed: %v", err)
		http.Error(w, "failed to exchange GitHub authorization code", http.StatusBadGateway)
		return
	}

	ghUser, err := s.github.FetchUser(r.Context(), accessToken)
	if err != nil {
		s.logger.Printf("GitHub FetchUser failed: %v", err)
		http.Error(w, "failed to fetch GitHub user profile", http.StatusBadGateway)
		return
	}

	user, err := s.store.UpsertGitHubUser(ghUser.ID, ghUser.Login, ghUser.Name, ghUser.Email, ghUser.AvatarURL)
	if err != nil {
		http.Error(w, "failed to save user", http.StatusInternalServerError)
		return
	}

	apiToken, err := s.store.CreateAPIToken(user.ID, "github-oauth")
	if err != nil {
		http.Error(w, "failed to issue API token", http.StatusInternalServerError)
		return
	}

	if err := s.store.CompleteLoginSession(sess.ID, user.ID, user.GitHubLogin, apiToken); err != nil {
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

// POST /api/v1/auth/github-token
// Links a GitHub account directly using a GitHub Personal Access Token verified against GitHub's /user API.
func (s *Server) handleAuthGitHubToken(w http.ResponseWriter, r *http.Request) {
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

	ghUser, err := s.github.FetchUser(r.Context(), req.GitHubToken)
	if err != nil {
		writeError(w, http.StatusUnauthorized, fmt.Sprintf("GitHub authentication failed: %v", err))
		return
	}

	user, err := s.store.UpsertGitHubUser(ghUser.ID, ghUser.Login, ghUser.Name, ghUser.Email, ghUser.AvatarURL)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save user")
		return
	}

	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = "github-token"
	}
	apiToken, err := s.store.CreateAPIToken(user.ID, label)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to issue API token")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"token": apiToken,
		"user":  user,
	})
}

// GET /api/v1/auth/me
func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	user, _, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": user})
}

// POST /api/v1/auth/logout
func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	_, rawToken, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	if err := s.store.RevokeToken(rawToken); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to revoke token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "logged_out"})
}

// DomainVerificationStatus describes verification state and required CNAME instructions for a domain.
type DomainVerificationStatus struct {
	Domain          string `json:"domain"`
	Verified        bool   `json:"verified"`
	AlreadyVerified bool   `json:"already_verified,omitempty"`
	Conflict        bool   `json:"conflict,omitempty"`
	CNAMEHost       string `json:"cname_host,omitempty"`
	CNAMETarget     string `json:"cname_target,omitempty"`
	ObservedCNAME   string `json:"observed_cname,omitempty"`
	Message         string `json:"message,omitempty"`
}

// GET /api/v1/domains
func (s *Server) handleDomains(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	user, _, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	domains, err := s.store.ListUserDomains(user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list domains")
		return
	}
	if domains == nil {
		domains = []store.DomainRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"domains": domains})
}

// POST /api/v1/domains/verify
func (s *Server) handleDomainsVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	user, _, ok := s.authenticate(w, r)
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

	results := make([]DomainVerificationStatus, 0, len(targets))
	allVerified := true
	hasConflict := false

	for _, rawDomain := range targets {
		domain := tunnelfile.NormalizeDomain(rawDomain)
		if err := tunnelfile.ValidateDomain(domain); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		st, err := s.verifyOrChallengeDomain(r.Context(), user.ID, domain)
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
		"all_verified": allVerified,
		"results":      results,
	})
}

// DELETE /api/v1/domains/{domain}
func (s *Server) handleDomainItem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	user, _, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	domain := tunnelfile.NormalizeDomain(strings.TrimPrefix(r.URL.Path, "/api/v1/domains/"))
	if err := tunnelfile.ValidateDomain(domain); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	err := s.store.DeleteDomain(user.ID, domain)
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
	s.registry.RemoveDomain(domain)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": domain})
}

// verifyOrChallengeDomain checks bbolt first; if not yet verified, it checks DNS CNAME and persists verification on match.
func (s *Server) verifyOrChallengeDomain(ctx context.Context, userID, domain string) (DomainVerificationStatus, error) {
	existing, err := s.store.GetDomain(domain)
	if err == nil {
		if existing.Verified {
			if existing.UserID == userID {
				return DomainVerificationStatus{
					Domain:          domain,
					Verified:        true,
					AlreadyVerified: true,
					CNAMEHost:       existing.CNAMEHost,
					CNAMETarget:     existing.CNAMETarget,
					Message:         "domain already verified",
				}, nil
			}
			return DomainVerificationStatus{
				Domain:   domain,
				Verified: false,
				Conflict: true,
				Message:  "domain is already verified by another account",
			}, nil
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return DomainVerificationStatus{}, err
	}

	ch, err := s.store.GetOrCreateDomainChallenge(userID, domain, s.cfg.VerifyBaseDomain)
	if errors.Is(err, store.ErrDomainOwnedByOthers) {
		return DomainVerificationStatus{
			Domain:   domain,
			Verified: false,
			Conflict: true,
			Message:  "domain is already verified by another account",
		}, nil
	}
	if err != nil {
		return DomainVerificationStatus{}, err
	}

	res := s.verifier.CheckCNAME(ctx, domain, ch.CNAMEHost, ch.CNAMETarget)
	if res.Verified {
		if _, err := s.store.MarkDomainVerified(userID, domain, ch.CNAMEHost, ch.CNAMETarget); err != nil {
			if errors.Is(err, store.ErrDomainOwnedByOthers) {
				return DomainVerificationStatus{
					Domain:   domain,
					Verified: false,
					Conflict: true,
					Message:  "domain is already verified by another account",
				}, nil
			}
			return DomainVerificationStatus{}, err
		}
		return DomainVerificationStatus{
			Domain:        domain,
			Verified:      true,
			CNAMEHost:     ch.CNAMEHost,
			CNAMETarget:   ch.CNAMETarget,
			ObservedCNAME: res.Observed,
			Message:       "domain ownership verified via CNAME record",
		}, nil
	}

	return DomainVerificationStatus{
		Domain:        domain,
		Verified:      false,
		CNAMEHost:     ch.CNAMEHost,
		CNAMETarget:   ch.CNAMETarget,
		ObservedCNAME: res.Observed,
		Message:       res.Message,
	}, nil
}

// GET /api/v1/tunnel/connect
// Authenticates the user, enforces verified ownership (checking CNAME if needed), and upgrades the HTTP connection into a yamux session.
func (s *Server) handleTunnelConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	user, _, ok := s.authenticate(w, r)
	if !ok {
		return
	}

	rawDomains := strings.Split(r.Header.Get(tunnel.HeaderDomains), ",")
	domains := make([]string, 0, len(rawDomains))
	seen := make(map[string]struct{})
	for _, raw := range rawDomains {
		d := tunnelfile.NormalizeDomain(raw)
		if d == "" {
			continue
		}
		if err := tunnelfile.ValidateDomain(d); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		domains = append(domains, d)
	}
	if len(domains) == 0 {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("missing %s header", tunnel.HeaderDomains))
		return
	}

	var unverified []DomainVerificationStatus
	for _, d := range domains {
		st, err := s.verifyOrChallengeDomain(r.Context(), user.ID, d)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !st.Verified {
			unverified = append(unverified, st)
		}
	}
	if len(unverified) > 0 {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":              "domain ownership verification required",
			"unverified_domains": unverified,
		})
		return
	}

	if !strings.EqualFold(r.Header.Get("Upgrade"), tunnel.UpgradeProtocol) {
		writeError(w, http.StatusUpgradeRequired, fmt.Sprintf("expected Upgrade: %s", tunnel.UpgradeProtocol))
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		writeError(w, http.StatusInternalServerError, "server does not support connection hijacking")
		return
	}

	conn, rw, err := hijacker.Hijack()
	if err != nil {
		s.logger.Printf("hijack failed: %v", err)
		return
	}

	// Send HTTP 101 Switching Protocols before starting yamux framing.
	resp := fmt.Sprintf("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", tunnel.UpgradeProtocol)
	if _, err := rw.WriteString(resp); err != nil {
		_ = conn.Close()
		return
	}
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		return
	}

	bconn := tunnel.NewBufferedConn(conn, rw.Reader)
	ymCfg := yamux.DefaultConfig()
	ymCfg.EnableKeepAlive = true
	ymCfg.KeepAliveInterval = 20 * time.Second
	ymCfg.LogOutput = io.Discard

	// Server acts as yamux Client so it can OpenStream() toward the tunnel client when public HTTP requests arrive.
	session, err := yamux.Client(bconn, ymCfg)
	if err != nil {
		s.logger.Printf("yamux init failed: %v", err)
		_ = conn.Close()
		return
	}

	active := s.registry.Register(user.ID, user.GitHubLogin, domains, session)
	s.logger.Printf("tunnel connected: user=@%s domains=%v id=%s", user.GitHubLogin, domains, active.ID)

	<-session.CloseChan()
	s.registry.Unregister(active)
	s.logger.Printf("tunnel disconnected: user=@%s domains=%v id=%s", user.GitHubLogin, domains, active.ID)
}

func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) (*store.User, string, bool) {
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
	user, err := s.store.AuthenticateToken(rawToken)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid or revoked token")
		return nil, "", false
	}
	return user, rawToken, true
}

func (s *Server) resolveControlBaseURL(r *http.Request) string {
	if s.cfg.ControlBaseURL != "" {
		return strings.TrimRight(s.cfg.ControlBaseURL, "/")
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
