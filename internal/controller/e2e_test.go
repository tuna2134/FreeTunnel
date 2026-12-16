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
	records map[string][]string
}

func newMockResolver() *mockResolver {
	return &mockResolver{records: make(map[string][]string)}
}

func (m *mockResolver) SetTXT(host string, values ...string) {
	m.mu.Lock()
	m.records[dns.NormalizeHost(host)] = append([]string(nil), values...)
	m.mu.Unlock()
}

func (m *mockResolver) LookupTXT(_ context.Context, host string) ([]string, error) {
	m.mu.RLock()
	vals, ok := m.records[dns.NormalizeHost(host)]
	m.mu.RUnlock()
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return append([]string(nil), vals...), nil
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

type edgeTestNode struct {
	nodeID      string
	cnameDomain string
	srv         *tunnelserver.Server
	httpTS      *httptest.Server
	httpsTS     *httptest.Server
	grpcAddr    string
	stopNode    func()
}

func startTestEdgeNode(t *testing.T, nodeID, cnameDomain, controllerGRPCAddr, internalToken string) *edgeTestNode {
	t.Helper()

	httpTS := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(httpTS.Close)

	edgeGRPCListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen edge gRPC %s: %v", nodeID, err)
	}

	tsrv, err := tunnelserver.DialAndNew(tunnelserver.Config{
		NodeID:             nodeID,
		TunnelPublicURL:    httpTS.URL,
		GRPCAdvertiseAddr:  edgeGRPCListener.Addr().String(),
		CNAMEDomain:        cnameDomain,
		ControllerGRPCAddr: controllerGRPCAddr,
		InternalToken:      internalToken,
		HeartbeatInterval:  200 * time.Millisecond,
		Logger:             log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("tunnelserver.DialAndNew %s: %v", nodeID, err)
	}

	httpTS.Config.Handler = tsrv.HTTPHandler()

	edgeGRPCSrv := tsrv.NewGRPCServer()
	go func() { _ = edgeGRPCSrv.Serve(edgeGRPCListener) }()

	tlsCfg, _, err := tunnelserver.BuildTLSConfig(tunnelserver.TLSOptions{SelfSigned: true}, tsrv.CheckTLSAllowedDomain)
	if err != nil {
		t.Fatalf("BuildTLSConfig %s: %v", nodeID, err)
	}
	httpsTS := httptest.NewUnstartedServer(tsrv.PublicHTTPHandler())
	httpsTS.TLS = tlsCfg
	httpsTS.StartTLS()
	t.Cleanup(httpsTS.Close)

	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = tsrv.RunNodeChannel(ctx) }()

	var stopOnce sync.Once
	stopFn := func() {
		stopOnce.Do(func() {
			cancel()
			edgeGRPCSrv.Stop()
			_ = edgeGRPCListener.Close()
			_ = tsrv.Close()
			httpTS.Close()
			httpsTS.Close()
		})
	}
	t.Cleanup(stopFn)

	return &edgeTestNode{
		nodeID:      nodeID,
		cnameDomain: cnameDomain,
		srv:         tsrv,
		httpTS:      httpTS,
		httpsTS:     httpsTS,
		grpcAddr:    edgeGRPCListener.Addr().String(),
		stopNode:    stopFn,
	}
}

func TestEndToEndMultiServerClusterCrossNodeGRPCAndTokenRevocationSync(t *testing.T) {
	const (
		internalToken  = "test-internal-grpc-secret"
		masterAdminKey = "master-admin-key-xyz"
	)

	// 1. Start Controller (HTTP + gRPC ControlService + bbolt + independent Admin auth).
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

	ctrlGRPCLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen controller gRPC: %v", err)
	}
	ctrlGRPCSrv := ctrl.NewGRPCServer()
	go func() { _ = ctrlGRPCSrv.Serve(ctrlGRPCLis) }()
	t.Cleanup(func() {
		ctrlGRPCSrv.Stop()
		_ = ctrlGRPCLis.Close()
	})

	// Full API (:8000: User + Admin) and Public HTTPS User-only API (:443: Admin disabled).
	ctrlHTTPTS := httptest.NewServer(ctrl.HTTPHandler())
	t.Cleanup(ctrlHTTPTS.Close)

	ctrlPublicHTTPSTS := httptest.NewTLSServer(ctrl.PublicUserHTTPHandler())
	t.Cleanup(ctrlPublicHTTPSTS.Close)

	// 2. Start TWO separate Tunnel Server nodes (edge-1 & edge-2), each advertising its FREETUNNEL_CNAME_DOMAIN.
	edge1 := startTestEdgeNode(t, "edge-1", "edge-1.tunnel.test", ctrlGRPCLis.Addr().String(), internalToken)
	edge2 := startTestEdgeNode(t, "edge-2", "edge-2.tunnel.test", ctrlGRPCLis.Addr().String(), internalToken)

	waitUntil(t, 5*time.Second, func() bool {
		return len(ctrl.Cluster().ListNodes()) == 2
	}, "both edge-1 and edge-2 registered over gRPC")

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	// Verify Tunnel Server CheckTLSAllowedDomain permits its own CNAME domain and denies unverified domains.
	if ok, err := edge1.srv.CheckTLSAllowedDomain(ctx, "edge-1.tunnel.test"); err != nil || !ok {
		t.Fatalf("expected CheckTLSAllowedDomain=true for edge-1 CNAME domain, got ok=%v err=%v", ok, err)
	}
	if ok, err := edge1.srv.CheckTLSAllowedDomain(ctx, "unverified.invalid"); err != nil || ok {
		t.Fatalf("expected CheckTLSAllowedDomain=false for unverified domain, got ok=%v err=%v", ok, err)
	}

	// 3. Verify independent Admin auth works on :8000 AND is strictly blocked (404) on public :443!
	adminClient := client.NewAdmin(ctrlHTTPTS.URL, masterAdminKey, "")
	nodes, err := adminClient.AdminListNodes(ctx)
	if err != nil || len(nodes) != 2 {
		t.Fatalf("expected 2 registered Tunnel Server nodes, got %+v err=%v", nodes, err)
	}
	if nodes[0].GRPCAdvertiseAddr != edge1.grpcAddr || nodes[0].CNAMEDomain != "edge-1.tunnel.test" ||
		nodes[1].GRPCAdvertiseAddr != edge2.grpcAddr || nodes[1].CNAMEDomain != "edge-2.tunnel.test" {
		t.Fatalf("unexpected node metadata: %+v", nodes)
	}

	insecureTLS := &tls.Config{InsecureSkipVerify: true}
	publicAdminClient := client.NewAdmin(ctrlPublicHTTPSTS.URL, masterAdminKey, "")
	publicAdminClient.HTTPClient = &http.Client{
		Timeout:   15 * time.Second,
		Transport: &http.Transport{TLSClientConfig: insecureTLS},
	}
	if _, err := publicAdminClient.AdminListNodes(ctx); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("expected 404 for /api/v1/admin/nodes on public 443 handler, got: %v", err)
	}
	if _, err := publicAdminClient.AdminWhoAmI(ctx); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("expected 404 for /api/v1/admin/auth/me on public 443 handler, got: %v", err)
	}

	// Admin password login also works independently of GitHub on :8000.
	adminPassClient := client.New(ctrlHTTPTS.URL, "")
	adminLogin, err := adminPassClient.AdminLogin(ctx, "root", "RootPassword123!", time.Hour)
	if err != nil || !strings.HasPrefix(adminLogin.Token, "fta_") {
		t.Fatalf("AdminLogin failed: %+v err=%v", adminLogin, err)
	}

	// 4. Authenticate regular GitHub user Bob ENTIRELY over Controller's public HTTPS (443-style) handler!
	newPublicUserClient := func(token string) *client.Client {
		c := client.New(ctrlPublicHTTPSTS.URL, token)
		c.TLSConfig = insecureTLS.Clone()
		c.HTTPClient = &http.Client{
			Timeout:   15 * time.Second,
			Transport: &http.Transport{TLSClientConfig: insecureTLS.Clone()},
		}
		return c
	}

	bobClient := newPublicUserClient("")
	bobAuth, err := bobClient.LoginWithGitHubToken(ctx, "ghp_bob_pat", "bob-primary", 24*time.Hour, false)
	if err != nil {
		t.Fatalf("Bob login over public HTTPS failed: %v", err)
	}
	bobClient.Token = bobAuth.Token

	// GitHub user cannot call admin endpoints even on :8000.
	bobInternalCheck := client.New(ctrlHTTPTS.URL, bobAuth.Token)
	if _, err := bobInternalCheck.AdminListNodes(ctx); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for GitHub user calling AdminListNodes on :8000, got: %v", err)
	}

	ciToken, ciMeta, err := bobClient.CreateToken(ctx, "ci-edge", 24*time.Hour, false)
	if err != nil {
		t.Fatalf("CreateToken ci-edge: %v", err)
	}
	shortToken, _, err := bobClient.CreateToken(ctx, "short-1s", 1*time.Second, false)
	if err != nil {
		t.Fatalf("CreateToken short-1s: %v", err)
	}

	// 5. Start local backend and verify Bob's domain via TXT record + inspect advertised CNAME domain.
	localBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "multi-server-ok host=%s proto=%s path=%s",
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

	vChallenge, err := bobClient.VerifyDomains(ctx, []string{"bob-app.example.com"})
	if err != nil || vChallenge.AllVerified || len(vChallenge.TunnelServers) != 2 || vChallenge.CNAMEDomain == "" {
		t.Fatalf("expected unverified TXT challenge + 2 tunnel_servers + cname_domain, got %+v err=%v", vChallenge, err)
	}
	if vChallenge.Results[0].TXTHost != "_freetunnel.bob-app.example.com" || !strings.HasPrefix(vChallenge.Results[0].TXTValue, "freetunnel-verify=") {
		t.Fatalf("unexpected TXT challenge payload: %+v", vChallenge.Results[0])
	}
	mockDNS.SetTXT("_freetunnel.bob-app.example.com", "unrelated-txt=1", vChallenge.Results[0].TXTValue)
	if vOK, err := bobClient.VerifyDomains(ctx, []string{"bob-app.example.com"}); err != nil || !vOK.AllVerified {
		t.Fatalf("VerifyDomains after TXT failed: %+v err=%v", vOK, err)
	}

	// 6. Connect Bob's tunnel SPECIFICALLY to edge-1 OVER HTTPS (443-style PublicHTTPHandler) using the ci-edge token!
	bobEdge1Client := newPublicUserClient(ciToken)
	bobEdge1Client.TunnelServerURL = edge1.httpsTS.URL

	t1Ctx, t1Cancel := context.WithCancel(ctx)
	defer t1Cancel()
	t1Connected := make(chan struct{})
	t1ErrCh := make(chan error, 1)
	go func() {
		t1ErrCh <- bobEdge1Client.ConnectAndServe(t1Ctx, bobTF, func() { close(t1Connected) })
	}()

	select {
	case <-t1Connected:
	case err := <-t1ErrCh:
		t.Fatalf("Bob ConnectAndServe over HTTPS to edge-1 failed: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for Bob tunnel over HTTPS on edge-1")
	}

	// Wait until Controller knows the tunnel is on edge-1 (and broadcasts RouteUpsert to edge-2).
	waitUntil(t, 5*time.Second, func() bool {
		tunnels, err := bobClient.ListMyTunnels(ctx)
		return err == nil && len(tunnels) == 1 && tunnels[0].NodeID == "edge-1"
	}, "Controller synced Bob tunnel on edge-1")

	// 7. CROSS-SERVER FORWARDING: Send HTTP AND HTTPS requests to edge-2 (NOT edge-1)!
	// edge-2 must transparently forward to edge-1 over gRPC EdgeService.ProxyStream!
	httpReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, edge2.httpTS.URL+"/cross-node-http", nil)
	httpReq.Host = "bob-app.example.com"
	httpResp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatalf("cross-node HTTP request to edge-2 failed: %v", err)
	}
	httpBody, _ := io.ReadAll(httpResp.Body)
	_ = httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK || string(httpBody) != "multi-server-ok host=bob-app.example.com proto=http path=/cross-node-http" {
		t.Fatalf("unexpected cross-node HTTP response via edge-2 -> edge-1: status=%d body=%q", httpResp.StatusCode, string(httpBody))
	}

	httpsURL, _ := url.Parse(edge2.httpsTS.URL)
	httpsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "bob-app.example.com"},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, httpsURL.Host)
			},
		},
	}
	httpsReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://bob-app.example.com/cross-node-https", nil)
	httpsResp, err := httpsClient.Do(httpsReq)
	if err != nil {
		t.Fatalf("cross-node HTTPS request to edge-2 failed: %v", err)
	}
	httpsBody, _ := io.ReadAll(httpsResp.Body)
	_ = httpsResp.Body.Close()
	if httpsResp.StatusCode != http.StatusOK || string(httpsBody) != "multi-server-ok host=bob-app.example.com proto=https path=/cross-node-https" {
		t.Fatalf("unexpected cross-node HTTPS response via edge-2 -> edge-1: status=%d body=%q", httpsResp.StatusCode, string(httpsBody))
	}

	// 8. CLUSTER-WIDE TOKEN REVOCATION SYNC:
	// Bob revokes the ci-edge token -> Controller broadcasts DisconnectToken -> edge-1 immediately drops Bob's tunnel!
	if err := bobClient.RevokeTokenByID(ctx, ciMeta.ID); err != nil {
		t.Fatalf("RevokeTokenByID ci-edge: %v", err)
	}
	select {
	case <-t1ErrCh:
		// Expected: edge-1 closed Bob's tunnel immediately upon DisconnectToken gRPC broadcast.
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for edge-1 tunnel to disconnect after token revocation")
	}

	// 9. Verify short-lived token expires cleanly on Tunnel Server AuthorizeTunnel.
	time.Sleep(1100 * time.Millisecond)
	expiredClient := client.New(ctrlHTTPTS.URL, shortToken)
	if err := expiredClient.ConnectAndServe(ctx, bobTF, nil); err == nil || !strings.Contains(err.Error(), "token expired") {
		t.Fatalf("expected token expired rejection, got: %v", err)
	}

	// 10. CLIENT AUTOMATIC MULTI-SERVER FAILOVER:
	// Shut down edge-1 -> Bob connects WITHOUT specifying TunnelServerURL -> client automatically lands on edge-2!
	edge1.stopNode()
	waitUntil(t, 5*time.Second, func() bool {
		return len(ctrl.Cluster().ListNodes()) == 1
	}, "Controller detected edge-1 disconnect")

	t2Ctx, t2Cancel := context.WithCancel(ctx)
	defer t2Cancel()
	t2Connected := make(chan struct{})
	t2ErrCh := make(chan error, 1)
	go func() {
		t2ErrCh <- bobClient.ConnectAndServe(t2Ctx, bobTF, func() { close(t2Connected) })
	}()
	select {
	case <-t2Connected:
	case err := <-t2ErrCh:
		t.Fatalf("Bob failover ConnectAndServe to edge-2 failed: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for Bob failover tunnel on edge-2")
	}

	waitUntil(t, 5*time.Second, func() bool {
		tunnels, err := bobClient.ListMyTunnels(ctx)
		return err == nil && len(tunnels) == 1 && tunnels[0].NodeID == "edge-2"
	}, "Bob tunnel landed on edge-2 after edge-1 failed")

	// Verify traffic flows directly through edge-2.
	req2, _ := http.NewRequestWithContext(ctx, http.MethodGet, edge2.httpTS.URL+"/after-failover", nil)
	req2.Host = "bob-app.example.com"
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("HTTP after failover failed: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || string(body2) != "multi-server-ok host=bob-app.example.com proto=http path=/after-failover" {
		t.Fatalf("unexpected response after failover: %d %q", resp2.StatusCode, string(body2))
	}

	t2Cancel()
	if err := <-t2ErrCh; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("unexpected tunnel exit error: %v", err)
	}
}
