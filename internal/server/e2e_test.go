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
				Name:  "Alice",
				Email: "alice@example.com",
			})
		case "Bearer ghp_bob_pat":
			_ = json.NewEncoder(w).Encode(auth.GitHubUser{
				ID:    202,
				Login: "bob",
				Name:  "Bob",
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

func TestEndToEndGitHubAuthCNAMEVerificationAndHTTPSTunnel(t *testing.T) {
	// 1. Setup bbolt store, mock GitHub, mock DNS, and FreeTunnel server.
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

	// 2. Authenticate Alice using the GitHub OAuth web flow + CLI session polling.
	aliceClient := client.New(controlTS.URL, "")
	loginStart, err := aliceClient.StartGitHubOAuth(ctx)
	if err != nil {
		t.Fatalf("StartGitHubOAuth: %v", err)
	}

	// Simulate user browser opening auth_url -> redirected to GitHub authorize URL with state.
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
	if state == "" {
		t.Fatalf("expected state query param in redirect to GitHub")
	}

	// Simulate GitHub redirecting back to /auth/github/callback with code & state.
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
	if authRes.User == nil || authRes.User.GitHubLogin != "alice" || authRes.Token == "" {
		t.Fatalf("unexpected OAuth result: %+v", authRes)
	}
	aliceClient.Token = authRes.Token

	// 3. Start a local backend HTTP server and create a TunnelFile pointing to it.
	localBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Local-Backend", "ok")
		_, _ = fmt.Fprintf(w, "hello from local! host=%s proto=%s path=%s",
			r.Host, r.Header.Get("X-Forwarded-Proto"), r.URL.Path)
	}))
	t.Cleanup(localBackend.Close)

	backendURL, _ := url.Parse(localBackend.URL)
	bHost, bPortStr, _ := net.SplitHostPort(backendURL.Host)
	bPort, _ := strconv.Atoi(bPortStr)

	tfYAML := fmt.Sprintf("app.example.com:\n  to:\n    host: %s\n    port: %d\n", bHost, bPort)
	tf, err := tunnelfile.Parse([]byte(tfYAML))
	if err != nil {
		t.Fatalf("tunnelfile.Parse: %v", err)
	}

	// 4. Attempting to connect BEFORE CNAME verification must fail with UnverifiedDomainsError.
	err = aliceClient.ConnectAndServe(ctx, tf, nil)
	var unverifiedErr *client.UnverifiedDomainsError
	if !errors.As(err, &unverifiedErr) {
		t.Fatalf("expected UnverifiedDomainsError before CNAME setup, got: %v", err)
	}
	if len(unverifiedErr.Domains) != 1 || unverifiedErr.Domains[0].CNAMEHost != "_freetunnel.app.example.com" {
		t.Fatalf("unexpected unverified domain challenge: %+v", unverifiedErr.Domains)
	}
	expectedTarget := unverifiedErr.Domains[0].CNAMETarget

	// 5. Add the required CNAME record to mock DNS and verify via API.
	mockDNS.Set("_freetunnel.app.example.com", expectedTarget+".")
	verifyRes, err := aliceClient.VerifyDomains(ctx, []string{"app.example.com"})
	if err != nil {
		t.Fatalf("VerifyDomains: %v", err)
	}
	if !verifyRes.AllVerified || !verifyRes.Results[0].Verified {
		t.Fatalf("expected domain verified after adding CNAME, got: %+v", verifyRes)
	}

	// 6. Authenticate Bob via GitHub PAT and ensure Bob cannot hijack Alice's verified domain.
	bobClient := client.New(controlTS.URL, "")
	bobAuth, err := bobClient.LoginWithGitHubToken(ctx, "ghp_bob_pat", "bob-cli")
	if err != nil {
		t.Fatalf("Bob LoginWithGitHubToken: %v", err)
	}
	bobClient.Token = bobAuth.Token

	bobVerify, err := bobClient.VerifyDomains(ctx, []string{"app.example.com"})
	if err != nil {
		t.Fatalf("Bob VerifyDomains: %v", err)
	}
	if bobVerify.AllVerified || !bobVerify.Results[0].Conflict {
		t.Fatalf("expected ownership conflict for Bob, got: %+v", bobVerify)
	}

	// 7. Bring Alice's tunnel UP and verify both HTTP and HTTPS traffic reach the local backend!
	tunnelCtx, tunnelCancel := context.WithCancel(ctx)
	defer tunnelCancel()

	connectedCh := make(chan struct{})
	errCh := make(chan error, 1)
	go func() {
		errCh <- aliceClient.ConnectAndServe(tunnelCtx, tf, func() {
			close(connectedCh)
		})
	}()

	select {
	case <-connectedCh:
	case err := <-errCh:
		t.Fatalf("ConnectAndServe failed: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for tunnel to connect")
	}

	// Test HTTP request through public HTTP proxy.
	httpReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, publicHTTPTS.URL+"/hello-http", nil)
	httpReq.Host = "app.example.com"
	httpResp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatalf("HTTP proxy request failed: %v", err)
	}
	httpBody, _ := io.ReadAll(httpResp.Body)
	_ = httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK || httpResp.Header.Get("X-Local-Backend") != "ok" {
		t.Fatalf("unexpected HTTP proxy response: status=%d body=%s", httpResp.StatusCode, string(httpBody))
	}
	if string(httpBody) != "hello from local! host=app.example.com proto=http path=/hello-http" {
		t.Fatalf("unexpected HTTP proxy body: %q", string(httpBody))
	}

	// Test HTTPS request through public HTTPS proxy (with SNI app.example.com).
	httpsURL, _ := url.Parse(publicHTTPSTS.URL)
	httpsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				ServerName:         "app.example.com",
			},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, httpsURL.Host)
			},
		},
	}
	httpsReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://app.example.com/hello-https", nil)
	httpsResp, err := httpsClient.Do(httpsReq)
	if err != nil {
		t.Fatalf("HTTPS proxy request failed: %v", err)
	}
	httpsBody, _ := io.ReadAll(httpsResp.Body)
	_ = httpsResp.Body.Close()
	if httpsResp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected HTTPS proxy status: %d body=%s", httpsResp.StatusCode, string(httpsBody))
	}
	if string(httpsBody) != "hello from local! host=app.example.com proto=https path=/hello-https" {
		t.Fatalf("unexpected HTTPS proxy body: %q", string(httpsBody))
	}

	// Shut down tunnel cleanly.
	tunnelCancel()
	if err := <-errCh; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("unexpected tunnel exit error: %v", err)
	}
}
