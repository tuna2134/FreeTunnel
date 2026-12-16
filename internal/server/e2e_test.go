package server_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tuna2134/FreeTunnel/internal/auth"
	"github.com/tuna2134/FreeTunnel/internal/client"
	"github.com/tuna2134/FreeTunnel/internal/dns"
	"github.com/tuna2134/FreeTunnel/internal/server"
	"github.com/tuna2134/FreeTunnel/internal/store"
	"github.com/tuna2134/FreeTunnel/internal/tunnelfile"
)

type mockResolver struct {
	mu      sync.RWMutex
	records map[string]string
}

func newMockResolver() *mockResolver {
	return &mockResolver{records: make(map[string]string)}
}

func (m *mockResolver) Set(host, target string) {
	m.mu.Lock()
	m.records[dns.NormalizeHost(host)] = target
	m.mu.Unlock()
}

func (m *mockResolver) LookupCNAME(_ context.Context, host string) (string, error) {
	m.mu.RLock()
	target, ok := m.records[dns.NormalizeHost(host)]
	m.mu.RUnlock()
	if !ok {
		return "", &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return target, nil
}

func newMockGitHubServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		code := r.FormValue("code")
		if code == "valid-code-alice" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "gho_alice_token"})
			return
		}
		http.Error(w, `{"error":"bad_verification_code"}`, http.StatusBadRequest)
	})
	mux.HandleFunc("/user", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Header.Get("Authorization") {
		case "Bearer gho_alice_token":
			_ = json.NewEncoder(w).Encode(auth.GitHubUser{
				ID:    101,
				Login: "alice",
				Name:  "Alice Admin",
				Email: "alice@example.com",
			})
		case "Bearer ghp_bob_pat":
			_ = json.NewEncoder(w).Encode(auth.GitHubUser{
				ID:    202,
				Login: "bob",
				Name:  "Bob User",
				Email: "bob@example.com",
			})
		default:
			http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
		}
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts
}

func TestEndToEndAdminUserRBACCNAMEAndHTTPSTunnel(t *testing.T) {
	// 1. Setup bbolt store, mock GitHub, mock DNS, and FreeTunnel server with alice as bootstrap admin.
	dbPath := filepath.Join(t.TempDir(), "test.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	mockGH := newMockGitHubServer(t)
	ghClient := auth.NewGitHubClient("client-id", "client-secret")
	ghClient.AuthorizeURL = mockGH.URL + "/login/oauth/authorize"
	ghClient.TokenURL = mockGH.URL + "/login/oauth/access_token"
	ghClient.APIBaseURL = mockGH.URL

	mockDNS := newMockResolver()
	verifier := dns.NewVerifier(mockDNS)

	srv := server.New(server.Config{
		VerifyBaseDomain: "freetunnel.test",
		AdminGitHubUsers: []string{"alice"},
		Logger:           log.New(io.Discard, "", 0),
	}, st, ghClient, verifier)

	controlTS := httptest.NewServer(srv.ControlHandler())
	t.Cleanup(controlTS.Close)

	publicHTTPTS := httptest.NewServer(srv.ProxyHandler())
	t.Cleanup(publicHTTPTS.Close)

	tlsCfg, _, err := server.BuildTLSConfig(server.TLSOptions{SelfSigned: true}, st)
	if err != nil {
		t.Fatalf("BuildTLSConfig: %v", err)
	}
	publicHTTPSTS := httptest.NewUnstartedServer(srv.ProxyHandler())
	publicHTTPSTS.TLS = tlsCfg
	publicHTTPSTS.StartTLS()
	t.Cleanup(publicHTTPSTS.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 2. Authenticate Alice (admin) using the GitHub OAuth web flow + CLI session polling.
	aliceClient := client.New(controlTS.URL, "")
	loginStart, err := aliceClient.StartGitHubOAuth(ctx)
	if err != nil {
		t.Fatalf("StartGitHubOAuth: %v", err)
	}

	noRedirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	startResp, err := noRedirectClient.Get(loginStart.AuthURL)
	if err != nil {
		t.Fatalf("GET auth_url: %v", err)
	}
	_ = startResp.Body.Close()
	if startResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 from /auth/github/start, got %d", startResp.StatusCode)
	}
	loc, err := url.Parse(startResp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect Location: %v", err)
	}
	state := loc.Query().Get("state")

	cbURL := fmt.Sprintf("%s/auth/github/callback?code=valid-code-alice&state=%s", controlTS.URL, url.QueryEscape(state))
	cbResp, err := http.Get(cbURL)
	if err != nil {
		t.Fatalf("GET callback: %v", err)
	}
	cbBody, _ := io.ReadAll(cbResp.Body)
	_ = cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusOK || !strings.Contains(string(cbBody), "@alice") {
		t.Fatalf("unexpected callback response (%d): %s", cbResp.StatusCode, string(cbBody))
	}

	authRes, err := aliceClient.PollGitHubOAuth(ctx, loginStart.SessionID, 50*time.Millisecond)
	if err != nil {
		t.Fatalf("PollGitHubOAuth: %v", err)
	}
	if authRes.User == nil || authRes.User.GitHubLogin != "alice" || authRes.User.Role != store.RoleAdmin {
		t.Fatalf("expected alice to be admin, got: %+v", authRes.User)
	}
	aliceClient.Token = authRes.Token

	// 3. Authenticate Bob (regular user) via GitHub PAT.
	bobClient := client.New(controlTS.URL, "")
	bobAuth, err := bobClient.LoginWithGitHubToken(ctx, "ghp_bob_pat", "bob-cli")
	if err != nil {
		t.Fatalf("Bob LoginWithGitHubToken: %v", err)
	}
	if bobAuth.User.Role != store.RoleUser {
		t.Fatalf("expected bob to have role user, got %q", bobAuth.User.Role)
	}
	bobClient.Token = bobAuth.Token

	// 4. Start a local backend HTTP server and create a TunnelFile for Bob (regular user).
	localBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Local-Backend", "ok")
		_, _ = fmt.Fprintf(w, "hello from local! host=%s proto=%s path=%s",
			r.Host, r.Header.Get("X-Forwarded-Proto"), r.URL.Path)
	}))
	t.Cleanup(localBackend.Close)

	backendURL, _ := url.Parse(localBackend.URL)
	bHost, bPortStr, _ := net.SplitHostPort(backendURL.Host)
	bPort, _ := strconv.Atoi(bPortStr)

	bobTFYAML := fmt.Sprintf("bob-app.example.com:\n  to:\n    host: %s\n    port: %d\n", bHost, bPort)
	bobTF, err := tunnelfile.Parse([]byte(bobTFYAML))
	if err != nil {
		t.Fatalf("tunnelfile.Parse: %v", err)
	}

	// 5. Bob cannot connect before CNAME verification.
	err = bobClient.ConnectAndServe(ctx, bobTF, nil)
	var unverifiedErr *client.UnverifiedDomainsError
	if !errors.As(err, &unverifiedErr) {
		t.Fatalf("expected UnverifiedDomainsError before CNAME setup, got: %v", err)
	}
	expectedTarget := unverifiedErr.Domains[0].CNAMETarget

	// 6. Add CNAME record and verify Bob's domain.
	mockDNS.Set("_freetunnel.bob-app.example.com", expectedTarget+".")
	verifyRes, err := bobClient.VerifyDomains(ctx, []string{"bob-app.example.com"})
	if err != nil || !verifyRes.AllVerified {
		t.Fatalf("expected Bob domain verified, got res=%+v err=%v", verifyRes, err)
	}

	// 7. Bring Bob's tunnel UP and verify HTTP & HTTPS proxying.
	bobTunnelCtx, bobTunnelCancel := context.WithCancel(ctx)
	defer bobTunnelCancel()

	connectedCh := make(chan struct{})
	bobErrCh := make(chan error, 1)
	go func() {
		bobErrCh <- bobClient.ConnectAndServe(bobTunnelCtx, bobTF, func() {
			close(connectedCh)
		})
	}()

	select {
	case <-connectedCh:
	case err := <-bobErrCh:
		t.Fatalf("Bob ConnectAndServe failed: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for Bob tunnel")
	}

	// Verify HTTP proxy reaches Bob's local backend.
	httpReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, publicHTTPTS.URL+"/hello-http", nil)
	httpReq.Host = "bob-app.example.com"
	httpResp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatalf("HTTP proxy request failed: %v", err)
	}
	httpBody, _ := io.ReadAll(httpResp.Body)
	_ = httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK || string(httpBody) != "hello from local! host=bob-app.example.com proto=http path=/hello-http" {
		t.Fatalf("unexpected HTTP proxy response: status=%d body=%q", httpResp.StatusCode, string(httpBody))
	}

	// Verify HTTPS proxy reaches Bob's local backend.
	httpsURL, _ := url.Parse(publicHTTPSTS.URL)
	httpsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "bob-app.example.com"},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, httpsURL.Host)
			},
		},
	}
	httpsReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://bob-app.example.com/hello-https", nil)
	httpsResp, err := httpsClient.Do(httpsReq)
	if err != nil {
		t.Fatalf("HTTPS proxy request failed: %v", err)
	}
	httpsBody, _ := io.ReadAll(httpsResp.Body)
	_ = httpsResp.Body.Close()
	if httpsResp.StatusCode != http.StatusOK || string(httpsBody) != "hello from local! host=bob-app.example.com proto=https path=/hello-https" {
		t.Fatalf("unexpected HTTPS proxy response: status=%d body=%q", httpsResp.StatusCode, string(httpsBody))
	}

	// 8. Verify RBAC isolation:
	// - Bob sees ONLY his own tunnel via /api/v1/tunnels
	bobTunnels, err := bobClient.ListMyTunnels(ctx)
	if err != nil || len(bobTunnels) != 1 || bobTunnels[0].Domains[0] != "bob-app.example.com" {
		t.Fatalf("expected Bob to see 1 own tunnel, got %+v err=%v", bobTunnels, err)
	}
	bobTunnelID := bobTunnels[0].ID

	// - Alice sees 0 own tunnels via /api/v1/tunnels, and cannot disconnect Bob's tunnel via user endpoint.
	aliceOwnTunnels, err := aliceClient.ListMyTunnels(ctx)
	if err != nil || len(aliceOwnTunnels) != 0 {
		t.Fatalf("expected Alice own tunnels to be empty, got %+v err=%v", aliceOwnTunnels, err)
	}
	if err := aliceClient.DisconnectMyTunnel(ctx, bobTunnelID); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 when disconnecting another user's tunnel via user endpoint, got: %v", err)
	}

	// - Bob (regular user) is strictly denied ALL /api/v1/admin/* endpoints (403 Forbidden).
	if _, err := bobClient.AdminListUsers(ctx); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for Bob AdminListUsers, got: %v", err)
	}
	if _, err := bobClient.AdminListDomains(ctx); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for Bob AdminListDomains, got: %v", err)
	}
	if _, err := bobClient.AdminListTunnels(ctx); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for Bob AdminListTunnels, got: %v", err)
	}
	if _, err := bobClient.AdminSetUserRole(ctx, bobAuth.User.ID, store.RoleAdmin); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for Bob self-promotion, got: %v", err)
	}

	// - Alice (admin) can inspect all users, all domains, and all active tunnels across users.
	allUsers, err := aliceClient.AdminListUsers(ctx)
	if err != nil || len(allUsers) != 2 {
		t.Fatalf("expected Alice admin to see 2 users, got %+v err=%v", allUsers, err)
	}
	allDomains, err := aliceClient.AdminListDomains(ctx)
	if err != nil || len(allDomains) != 1 || allDomains[0].Domain != "bob-app.example.com" {
		t.Fatalf("expected Alice admin to see Bob's domain, got %+v err=%v", allDomains, err)
	}
	allTunnels, err := aliceClient.AdminListTunnels(ctx)
	if err != nil || len(allTunnels) != 1 || allTunnels[0].ID != bobTunnelID {
		t.Fatalf("expected Alice admin to see Bob's active tunnel, got %+v err=%v", allTunnels, err)
	}

	// - Alice (admin) disables Bob -> Bob's active tunnel is disconnected and Bob's token is revoked!
	disabledBob, err := aliceClient.AdminSetUserDisabled(ctx, bobAuth.User.ID, true)
	if err != nil || !disabledBob.Disabled {
		t.Fatalf("expected AdminSetUserDisabled to succeed, got %+v err=%v", disabledBob, err)
	}

	select {
	case <-bobErrCh:
		// Expected: Bob's active tunnel was forcibly closed when Alice disabled Bob.
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for Bob's tunnel to close after admin disabled Bob")
	}

	if _, err := bobClient.WhoAmI(ctx); err == nil {
		t.Fatalf("expected Bob's token to fail after admin disabled Bob")
	}
}
