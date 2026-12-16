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

func TestEndToEndSeparatedControllerAndTunnelServerOverGRPC(t *testing.T) {
	const internalToken = "test-internal-grpc-secret"

	// 1. Start Controller (bbolt + GitHub auth + DNS CNAME + HTTP Control API + gRPC ControlService).
	dbPath := filepath.Join(t.TempDir(), "controller.db")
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

	ctrl := controller.New(controller.Config{
		VerifyBaseDomain: "freetunnel.test",
		AdminGitHubUsers: []string{"alice"},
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

	// 2. Start decoupled Tunnel Server connecting to Controller exclusively over gRPC.
	var tunnelServerTS *httptest.Server
	tsrv, err := tunnelserver.DialAndNew(tunnelserver.Config{
		NodeID:             "edge-test-1",
		ControllerGRPCAddr: grpcLis.Addr().String(),
		InternalToken:      internalToken,
		Logger:             log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("tunnelserver.DialAndNew: %v", err)
	}
	t.Cleanup(func() { _ = tsrv.Close() })

	tunnelServerTS = httptest.NewServer(tsrv.TunnelHandler())
	t.Cleanup(tunnelServerTS.Close)

	// Re-create tunnelserver with its advertised TunnelPublicURL so client auto-discovery works via Controller.
	_ = tsrv.Close()
	tsrv, err = tunnelserver.DialAndNew(tunnelserver.Config{
		NodeID:             "edge-test-1",
		TunnelPublicURL:    tunnelServerTS.URL,
		ControllerGRPCAddr: grpcLis.Addr().String(),
		InternalToken:      internalToken,
		Logger:             log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("tunnelserver.DialAndNew (2): %v", err)
	}
	t.Cleanup(func() { _ = tsrv.Close() })
	tunnelServerTS.Config.Handler = tsrv.TunnelHandler()

	nodeCtx, nodeCancel := context.WithCancel(context.Background())
	t.Cleanup(nodeCancel)
	go func() { _ = tsrv.RunNodeChannel(nodeCtx) }()

	// Wait for Tunnel Server node registration over gRPC NodeChannel.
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

	// 3. Authenticate Alice (admin) via GitHub OAuth flow against Controller.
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
	state := loc.Query().Get("state")

	cbResp, err := http.Get(fmt.Sprintf("%s/auth/github/callback?code=valid-code-alice&state=%s", ctrlHTTPTS.URL, url.QueryEscape(state)))
	if err != nil {
		t.Fatalf("GET callback: %v", err)
	}
	_ = cbResp.Body.Close()

	aliceAuth, err := aliceClient.PollGitHubOAuth(ctx, loginStart.SessionID, 50*time.Millisecond)
	if err != nil || aliceAuth.User.Role != store.RoleAdmin {
		t.Fatalf("expected Alice admin login, got user=%+v err=%v", aliceAuth, err)
	}
	aliceClient.Token = aliceAuth.Token

	// Admin verifies gRPC-connected node is visible via /api/v1/admin/nodes.
	nodes, err := aliceClient.AdminListNodes(ctx)
	if err != nil || len(nodes) != 1 || nodes[0].NodeID != "edge-test-1" {
		t.Fatalf("expected 1 gRPC node, got %+v err=%v", nodes, err)
	}

	// 4. Authenticate Bob (regular user) via GitHub PAT.
	bobClient := client.New(ctrlHTTPTS.URL, "")
	bobAuth, err := bobClient.LoginWithGitHubToken(ctx, "ghp_bob_pat", "bob-cli")
	if err != nil || bobAuth.User.Role != store.RoleUser {
		t.Fatalf("expected Bob user login, got user=%+v err=%v", bobAuth, err)
	}
	bobClient.Token = bobAuth.Token

	// 5. Start local backend and build TunnelFile for Bob.
	localBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "grpc-edge-ok host=%s proto=%s path=%s",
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

	// 6. Bob connects directly (auto-discovering Tunnel Server URL from Controller):
	// Tunnel Server calls Controller gRPC AuthorizeTunnel -> must reject unverified domain!
	err = bobClient.ConnectAndServe(ctx, bobTF, nil)
	var unverifiedErr *client.UnverifiedDomainsError
	if !errors.As(err, &unverifiedErr) {
		t.Fatalf("expected UnverifiedDomainsError via gRPC AuthorizeTunnel, got: %v", err)
	}
	expectedTarget := unverifiedErr.Domains[0].CNAMETarget

	// Before DNS record, CheckDomainVerified over gRPC must return false.
	verifiedBefore, err := tsrv.CheckDomainVerified(ctx, "bob-app.example.com")
	if err != nil || verifiedBefore {
		t.Fatalf("expected CheckDomainVerified=false before CNAME, got %v err=%v", verifiedBefore, err)
	}

	// 7. Add CNAME record, verify via Controller, confirm gRPC CheckDomainVerified=true.
	mockDNS.Set("_freetunnel.bob-app.example.com", expectedTarget+".")
	vRes, err := bobClient.VerifyDomains(ctx, []string{"bob-app.example.com"})
	if err != nil || !vRes.AllVerified || vRes.TunnelServerURL != tunnelServerTS.URL {
		t.Fatalf("unexpected VerifyDomains result: %+v err=%v", vRes, err)
	}

	verifiedAfter, err := tsrv.CheckDomainVerified(ctx, "bob-app.example.com")
	if err != nil || !verifiedAfter {
		t.Fatalf("expected CheckDomainVerified=true after CNAME, got %v err=%v", verifiedAfter, err)
	}

	// 8. Bob opens yamux tunnel to Tunnel Server (authorized via gRPC AuthorizeTunnel, synced via gRPC NodeChannel).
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
		t.Fatalf("timed out waiting for Bob tunnel connect")
	}

	// Wait for TunnelConnected event to arrive at Controller over gRPC NodeChannel.
	waitUntil(t, 5*time.Second, func() bool {
		tunnels, err := bobClient.ListMyTunnels(ctx)
		return err == nil && len(tunnels) == 1
	}, "TunnelConnected gRPC sync to Controller")

	// 9. Verify public HTTP and HTTPS traffic through Tunnel Server -> yamux -> local backend.
	httpReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, publicHTTPTS.URL+"/via-http", nil)
	httpReq.Host = "bob-app.example.com"
	httpResp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatalf("HTTP proxy failed: %v", err)
	}
	httpBody, _ := io.ReadAll(httpResp.Body)
	_ = httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK || string(httpBody) != "grpc-edge-ok host=bob-app.example.com proto=http path=/via-http" {
		t.Fatalf("unexpected HTTP response: status=%d body=%q", httpResp.StatusCode, string(httpBody))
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
	httpsReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://bob-app.example.com/via-https", nil)
	httpsResp, err := httpsClient.Do(httpsReq)
	if err != nil {
		t.Fatalf("HTTPS proxy failed: %v", err)
	}
	httpsBody, _ := io.ReadAll(httpsResp.Body)
	_ = httpsResp.Body.Close()
	if httpsResp.StatusCode != http.StatusOK || string(httpsBody) != "grpc-edge-ok host=bob-app.example.com proto=https path=/via-https" {
		t.Fatalf("unexpected HTTPS response: status=%d body=%q", httpsResp.StatusCode, string(httpsBody))
	}

	// 10. Verify RBAC + remote disconnect pushed from Controller to Tunnel Server over gRPC NodeChannel!
	if _, err := bobClient.AdminListNodes(ctx); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for Bob AdminListNodes, got: %v", err)
	}

	allTunnels, err := aliceClient.AdminListTunnels(ctx)
	if err != nil || len(allTunnels) != 1 || allTunnels[0].NodeID != "edge-test-1" {
		t.Fatalf("expected Alice admin to see Bob's tunnel on edge-test-1, got %+v err=%v", allTunnels, err)
	}

	// Admin disables Bob on Controller -> Controller pushes DisconnectUserCommand over gRPC -> Tunnel Server closes Bob's tunnel!
	if _, err := aliceClient.AdminSetUserDisabled(ctx, bobAuth.User.ID, true); err != nil {
		t.Fatalf("AdminSetUserDisabled: %v", err)
	}

	select {
	case <-bobErrCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for Bob tunnel to disconnect after Controller gRPC DisconnectUserCommand")
	}

	if _, err := bobClient.WhoAmI(ctx); err == nil {
		t.Fatalf("expected disabled Bob token to be rejected")
	}
}
