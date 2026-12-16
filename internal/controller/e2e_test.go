package controller_test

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
	"github.com/tuna2134/FreeTunnel/internal/controller"
	"github.com/tuna2134/FreeTunnel/internal/dns"
	"github.com/tuna2134/FreeTunnel/internal/store"
	"github.com/tuna2134/FreeTunnel/internal/tunnelfile"
	"github.com/tuna2134/FreeTunnel/internal/tunnelserver"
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
		if r.FormValue("code") == "valid-code-alice" {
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
				Name:  "Alice User",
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

func waitUntil(t *testing.T, timeout time.Duration, fn func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", desc)
}

func TestEndToEndIndependentAdminAuthMultiTokensTTLAndGRPCTunnel(t *testing.T) {
	const (
		internalToken = "test-internal-grpc-secret"
		masterAdminKey = "master-admin-key-xyz"
	)

	// 1. Start Controller with independent Admin account + Master Admin Key (completely decoupled from GitHub).
	dbPath := filepath.Join(t.TempDir(), "controller.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if _, err := st.UpsertAdmin("root", "RootPassword123!"); err != nil {
		t.Fatalf("UpsertAdmin: %v", err)
	}

	mockGH := newMockGitHubServer(t)
	ghClient := auth.NewGitHubClient("client-id", "client-secret")
	ghClient.AuthorizeURL = mockGH.URL + "/login/oauth/authorize"
	ghClient.TokenURL = mockGH.URL + "/login/oauth/access_token"
	ghClient.APIBaseURL = mockGH.URL

	mockDNS := newMockResolver()
	verifier := dns.NewVerifier(mockDNS)

	ctrl := controller.New(controller.Config{
		VerifyBaseDomain: "freetunnel.test",
		AdminKey:         masterAdminKey,
		DefaultTokenTTL:  24 * time.Hour,
		AdminSessionTTL:  2 * time.Hour,
		InternalToken:    internalToken,
		Logger:           log.New(io.Discard, "", 0),
	}, st, ghClient, verifier)

	grpcLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen gRPC: %v", err)
	}
	grpcSrv := ctrl.NewGRPCServer()
	go func() { _ = grpcSrv.Serve(grpcLis) }()
	t.Cleanup(func() {
		grpcSrv.Stop()
		_ = grpcLis.Close()
	})

	ctrlHTTPTS := httptest.NewServer(ctrl.HTTPHandler())
	t.Cleanup(ctrlHTTPTS.Close)

	// 2. Start decoupled Tunnel Server connecting to Controller over gRPC.
	tunnelServerTS := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(tunnelServerTS.Close)

	tsrv, err := tunnelserver.DialAndNew(tunnelserver.Config{
		NodeID:             "edge-test-1",
		TunnelPublicURL:    tunnelServerTS.URL,
		ControllerGRPCAddr: grpcLis.Addr().String(),
		InternalToken:      internalToken,
		Logger:             log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("tunnelserver.DialAndNew: %v", err)
	}
	t.Cleanup(func() { _ = tsrv.Close() })
	tunnelServerTS.Config.Handler = tsrv.TunnelHandler()

	nodeCtx, nodeCancel := context.WithCancel(context.Background())
	t.Cleanup(nodeCancel)
	go func() { _ = tsrv.RunNodeChannel(nodeCtx) }()

	waitUntil(t, 5*time.Second, func() bool {
		return len(ctrl.Cluster().ListNodes()) == 1
	}, "tunnel-server node registration over gRPC")

	publicHTTPTS := httptest.NewServer(tsrv.ProxyHandler())
	t.Cleanup(publicHTTPTS.Close)

	tlsCfg, _, err := tunnelserver.BuildTLSConfig(tunnelserver.TLSOptions{SelfSigned: true}, tsrv.CheckDomainVerified)
	if err != nil {
		t.Fatalf("BuildTLSConfig: %v", err)
	}
	publicHTTPSTS := httptest.NewUnstartedServer(tsrv.ProxyHandler())
	publicHTTPSTS.TLS = tlsCfg
	publicHTTPSTS.StartTLS()
	t.Cleanup(publicHTTPSTS.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 3. Verify independent Admin authentication via BOTH Master Admin Key and Username+Password!
	adminKeyClient := client.NewAdmin(ctrlHTTPTS.URL, masterAdminKey, "")
	keyPrincipal, err := adminKeyClient.AdminWhoAmI(ctx)
	if err != nil || keyPrincipal.AuthMethod != "admin_key" {
		t.Fatalf("AdminWhoAmI via admin key failed: %+v err=%v", keyPrincipal, err)
	}

	// Admin logs in via username + password -> receives fta_... session token.
	adminPassClient := client.New(ctrlHTTPTS.URL, "")
	adminLoginRes, err := adminPassClient.AdminLogin(ctx, "root", "RootPassword123!", time.Hour)
	if err != nil || !strings.HasPrefix(adminLoginRes.Token, "fta_") {
		t.Fatalf("AdminLogin failed: %+v err=%v", adminLoginRes, err)
	}
	adminPassClient.Token = adminLoginRes.Token

	// Admin creates a second admin account and verifies admin listing.
	if _, err := adminPassClient.AdminCreateAdmin(ctx, "ops", "OpsSecret456!"); err != nil {
		t.Fatalf("AdminCreateAdmin: %v", err)
	}
	adminsList, err := adminPassClient.AdminListAdmins(ctx)
	if err != nil || len(adminsList) != 2 {
		t.Fatalf("expected 2 admin accounts, got %+v err=%v", adminsList, err)
	}

	// Admin checks gRPC-connected Tunnel Server nodes.
	nodes, err := adminPassClient.AdminListNodes(ctx)
	if err != nil || len(nodes) != 1 || nodes[0].NodeID != "edge-test-1" {
		t.Fatalf("expected 1 gRPC node, got %+v err=%v", nodes, err)
	}

	// 4. Authenticate regular GitHub users Alice (OAuth) & Bob (PAT).
	aliceClient := client.New(ctrlHTTPTS.URL, "")
	loginStart, err := aliceClient.StartGitHubOAuth(ctx)
	if err != nil {
		t.Fatalf("StartGitHubOAuth: %v", err)
	}
	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	startResp, err := noRedirect.Get(loginStart.AuthURL)
	if err != nil {
		t.Fatalf("GET auth_url: %v", err)
	}
	_ = startResp.Body.Close()
	loc, _ := url.Parse(startResp.Header.Get("Location"))
	cbResp, err := http.Get(fmt.Sprintf("%s/auth/github/callback?code=valid-code-alice&state=%s", ctrlHTTPTS.URL, url.QueryEscape(loc.Query().Get("state"))))
	if err != nil {
		t.Fatalf("GET callback: %v", err)
	}
	_ = cbResp.Body.Close()

	aliceAuth, err := aliceClient.PollGitHubOAuth(ctx, loginStart.SessionID, 50*time.Millisecond)
	if err != nil || aliceAuth.ExpiresAt == nil {
		t.Fatalf("expected Alice OAuth token with default TTL, got %+v err=%v", aliceAuth, err)
	}
	aliceClient.Token = aliceAuth.Token

	bobClient := client.New(ctrlHTTPTS.URL, "")
	bobAuth, err := bobClient.LoginWithGitHubToken(ctx, "ghp_bob_pat", "bob-primary", 24*time.Hour, false)
	if err != nil {
		t.Fatalf("Bob LoginWithGitHubToken: %v", err)
	}
	bobClient.Token = bobAuth.Token

	// GitHub user tokens MUST NEVER access Admin endpoints (403 Forbidden).
	if _, err := aliceClient.AdminListUsers(ctx); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for GitHub user calling AdminListUsers, got: %v", err)
	}
	if _, err := bobClient.AdminListAdmins(ctx); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for GitHub user calling AdminListAdmins, got: %v", err)
	}

	// 5. Regular user multi-token issuance, expiration (TTL), listing, and individual revocation!
	shortTok, shortMeta, err := bobClient.CreateToken(ctx, "ci-1s", 1*time.Second, false)
	if err != nil || shortMeta.ExpiresAt == nil {
		t.Fatalf("CreateToken short: meta=%+v err=%v", shortMeta, err)
	}
	ciTok, ciMeta, err := bobClient.CreateToken(ctx, "ci-deploy", 48*time.Hour, false)
	if err != nil {
		t.Fatalf("CreateToken ci-deploy: %v", err)
	}
	_, neverMeta, err := bobClient.CreateToken(ctx, "backup-never", 0, true)
	if err != nil || neverMeta.ExpiresAt != nil {
		t.Fatalf("CreateToken never: meta=%+v err=%v", neverMeta, err)
	}

	bobTokens, err := bobClient.ListTokens(ctx)
	if err != nil || len(bobTokens) != 4 {
		t.Fatalf("expected 4 tokens for Bob, got %d err=%v", len(bobTokens), err)
	}

	// Alice cannot revoke Bob's token (403 Forbidden).
	if err := aliceClient.RevokeTokenByID(ctx, ciMeta.ID); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 when Alice revokes Bob's token, got: %v", err)
	}

	// Bob's additional ci-deploy token works, then fails once Bob revokes it by ID.
	bobCIClient := client.New(ctrlHTTPTS.URL, ciTok)
	if u, err := bobCIClient.WhoAmI(ctx); err != nil || u.GitHubLogin != "bob" {
		t.Fatalf("expected ci-deploy token to authenticate Bob, got %+v err=%v", u, err)
	}
	if err := bobClient.RevokeTokenByID(ctx, ciMeta.ID); err != nil {
		t.Fatalf("RevokeTokenByID ci-deploy: %v", err)
	}
	if _, err := bobCIClient.WhoAmI(ctx); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 after revoking ci-deploy token, got: %v", err)
	}

	// Wait for 1s short token to expire -> must return 401 token expired!
	time.Sleep(1100 * time.Millisecond)
	bobExpiredClient := client.New(ctrlHTTPTS.URL, shortTok)
	if _, err := bobExpiredClient.WhoAmI(ctx); err == nil || !strings.Contains(err.Error(), "token expired") {
		t.Fatalf("expected token expired error for 1s token, got: %v", err)
	}

	// 6. Start local backend, verify CNAME, and test HTTP & HTTPS tunneling over gRPC!
	localBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "ok host=%s proto=%s path=%s",
			r.Host, r.Header.Get("X-Forwarded-Proto"), r.URL.Path)
	}))
	t.Cleanup(localBackend.Close)

	bu, _ := url.Parse(localBackend.URL)
	bHost, bPortStr, _ := net.SplitHostPort(bu.Host)
	bPort, _ := strconv.Atoi(bPortStr)

	bobTF, err := tunnelfile.Parse([]byte(fmt.Sprintf("bob-app.example.com:\n  to:\n    host: %s\n    port: %d\n", bHost, bPort)))
	if err != nil {
		t.Fatalf("Parse TunnelFile: %v", err)
	}

	// Expired token is also rejected by Tunnel Server via gRPC AuthorizeTunnel!
	if err := bobExpiredClient.ConnectAndServe(ctx, bobTF, nil); err == nil || !strings.Contains(err.Error(), "token expired") {
		t.Fatalf("expected expired token rejected by Tunnel Server gRPC AuthorizeTunnel, got: %v", err)
	}

	// Valid Bob token triggers CNAME challenge first.
	err = bobClient.ConnectAndServe(ctx, bobTF, nil)
	var unverifiedErr *client.UnverifiedDomainsError
	if !errors.As(err, &unverifiedErr) {
		t.Fatalf("expected UnverifiedDomainsError before CNAME, got: %v", err)
	}
	mockDNS.Set("_freetunnel.bob-app.example.com", unverifiedErr.Domains[0].CNAMETarget+".")
	if vRes, err := bobClient.VerifyDomains(ctx, []string{"bob-app.example.com"}); err != nil || !vRes.AllVerified {
		t.Fatalf("VerifyDomains failed: %+v err=%v", vRes, err)
	}

	bobTunnelCtx, bobTunnelCancel := context.WithCancel(ctx)
	defer bobTunnelCancel()
	connectedCh := make(chan struct{})
	bobErrCh := make(chan error, 1)
	go func() {
		bobErrCh <- bobClient.ConnectAndServe(bobTunnelCtx, bobTF, func() { close(connectedCh) })
	}()
	select {
	case <-connectedCh:
	case err := <-bobErrCh:
		t.Fatalf("Bob ConnectAndServe failed: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for Bob tunnel")
	}

	waitUntil(t, 5*time.Second, func() bool {
		tunnels, err := bobClient.ListMyTunnels(ctx)
		return err == nil && len(tunnels) == 1
	}, "TunnelConnected gRPC sync")

	// Verify HTTP & HTTPS proxying.
	httpReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, publicHTTPTS.URL+"/http", nil)
	httpReq.Host = "bob-app.example.com"
	httpResp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatalf("HTTP proxy failed: %v", err)
	}
	httpBody, _ := io.ReadAll(httpResp.Body)
	_ = httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK || string(httpBody) != "ok host=bob-app.example.com proto=http path=/http" {
		t.Fatalf("unexpected HTTP response: %d %q", httpResp.StatusCode, string(httpBody))
	}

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
	httpsReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://bob-app.example.com/https", nil)
	httpsResp, err := httpsClient.Do(httpsReq)
	if err != nil {
		t.Fatalf("HTTPS proxy failed: %v", err)
	}
	httpsBody, _ := io.ReadAll(httpsResp.Body)
	_ = httpsResp.Body.Close()
	if httpsResp.StatusCode != http.StatusOK || string(httpsBody) != "ok host=bob-app.example.com proto=https path=/https" {
		t.Fatalf("unexpected HTTPS response: %d %q", httpsResp.StatusCode, string(httpsBody))
	}

	// Independent Admin disables Bob -> revokes ALL of Bob's tokens AND disconnects tunnel over gRPC!
	if _, err := adminPassClient.AdminSetUserDisabled(ctx, bobAuth.User.ID, true); err != nil {
		t.Fatalf("AdminSetUserDisabled: %v", err)
	}
	select {
	case <-bobErrCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for Bob tunnel to close after admin disable")
	}
	if _, err := bobClient.WhoAmI(ctx); err == nil {
		t.Fatalf("expected disabled Bob token rejected")
	}
}
