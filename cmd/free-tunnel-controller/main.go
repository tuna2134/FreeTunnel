package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/tuna2134/FreeTunnel/internal/auth"
	"github.com/tuna2134/FreeTunnel/internal/controller"
	"github.com/tuna2134/FreeTunnel/internal/dns"
	"github.com/tuna2134/FreeTunnel/internal/store"
	"github.com/tuna2134/FreeTunnel/internal/tlsutil"
	"github.com/tuna2134/FreeTunnel/internal/tunnelfile"
)

var version = "dev"

func main() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	var (
		dbPath              string
		httpAddr            string
		grpcAddr            string
		publicHTTPAddr      string
		publicHTTPSAddr     string
		exposeAdminOnPublic bool
		autoCert            bool
		autoCertHosts       string
		autoCertDir         string
		autoCertEmail       string
		selfSigned          bool
		tlsCert             string
		tlsKey              string
		controlBaseURL      string
		tunnelServerURL     string
		adminKey            string
		adminUsername       string
		adminPassword       string
		defaultTokenTTLStr  string
		adminSessionTTLStr  string
		internalToken       string
		githubClientID      string
		githubClientSecret  string
	)

	cmd := &cobra.Command{
		Use:           "free-tunnel-controller",
		Version:       version,
		Short:         "FreeTunnel Controller (Control Plane) — internal HTTP :8000 & gRPC :50051, plus optional public :80/:443 for general user API",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if githubClientID == "" {
				githubClientID = os.Getenv("GITHUB_CLIENT_ID")
			}
			if githubClientSecret == "" {
				githubClientSecret = os.Getenv("GITHUB_CLIENT_SECRET")
			}
			if adminKey == "" {
				adminKey = os.Getenv("FREETUNNEL_ADMIN_KEY")
			}
			if adminUsername == "" {
				adminUsername = os.Getenv("FREETUNNEL_ADMIN_USERNAME")
			}
			if adminPassword == "" {
				adminPassword = os.Getenv("FREETUNNEL_ADMIN_PASSWORD")
			}
			if defaultTokenTTLStr == "" {
				defaultTokenTTLStr = os.Getenv("FREETUNNEL_DEFAULT_TOKEN_TTL")
			}
			if adminSessionTTLStr == "" {
				adminSessionTTLStr = os.Getenv("FREETUNNEL_ADMIN_SESSION_TTL")
			}
			if internalToken == "" {
				internalToken = os.Getenv("FREETUNNEL_INTERNAL_TOKEN")
			}
			if tunnelServerURL == "" {
				tunnelServerURL = os.Getenv("FREETUNNEL_TUNNEL_SERVER_URL")
			}
			if controlBaseURL == "" {
				controlBaseURL = os.Getenv("FREETUNNEL_CONTROL_URL")
			}
			if publicHTTPAddr == "" {
				publicHTTPAddr = os.Getenv("FREETUNNEL_PUBLIC_HTTP_ADDR")
			}
			if publicHTTPSAddr == "" {
				publicHTTPSAddr = os.Getenv("FREETUNNEL_PUBLIC_HTTPS_ADDR")
			}
			if autoCertHosts == "" {
				autoCertHosts = os.Getenv("FREETUNNEL_AUTOCERT_HOSTS")
			}

			defaultTokenTTL := controller.DefaultUserTokenTTL
			if defaultTokenTTLStr != "" {
				d, err := time.ParseDuration(defaultTokenTTLStr)
				if err != nil || d <= 0 {
					return fmt.Errorf("invalid default-token-ttl %q: %w", defaultTokenTTLStr, err)
				}
				defaultTokenTTL = d
			}

			adminSessionTTL := controller.DefaultAdminTokenTTL
			if adminSessionTTLStr != "" {
				d, err := time.ParseDuration(adminSessionTTLStr)
				if err != nil || d <= 0 {
					return fmt.Errorf("invalid admin-session-ttl %q: %w", adminSessionTTLStr, err)
				}
				adminSessionTTL = d
			}

			st, err := store.Open(dbPath)
			if err != nil {
				return err
			}
			defer st.Close()

			logger := log.New(os.Stdout, "[controller] ", log.LstdFlags)

			if adminPassword != "" {
				if adminUsername == "" {
					adminUsername = "admin"
				}
				if _, err := st.UpsertAdmin(adminUsername, adminPassword); err != nil {
					return fmt.Errorf("bootstrap admin account %q: %w", adminUsername, err)
				}
				logger.Printf("bootstrapped independent admin account: username=%s", adminUsername)
			}

			ghClient := auth.NewGitHubClient(githubClientID, githubClientSecret)
			verifier := dns.NewVerifier(dns.NewNetResolver())

			ctrl := controller.New(controller.Config{
				ControlBaseURL:  controlBaseURL,
				TunnelServerURL: tunnelServerURL,
				AdminKey:        adminKey,
				DefaultTokenTTL: defaultTokenTTL,
				AdminSessionTTL: adminSessionTTL,
				InternalToken:   internalToken,
				Logger:          logger,
			}, st, ghClient, verifier)

			var (
				tlsCfg          *tls.Config
				acmeHTTPHandler http.Handler
			)
			if publicHTTPSAddr != "" {
				allowedHosts := buildAllowedHostSet(autoCertHosts, controlBaseURL)
				tlsCfg, acmeHTTPHandler, err = tlsutil.BuildConfig(tlsutil.Options{
					AutoCert:     autoCert,
					AutoCertDir:  autoCertDir,
					AutoCertMail: autoCertEmail,
					CertFile:     tlsCert,
					KeyFile:      tlsKey,
					SelfSigned:   selfSigned,
				}, func(_ context.Context, host string) (bool, error) {
					if len(allowedHosts) == 0 {
						return false, nil
					}
					_, ok := allowedHosts[tunnelfile.NormalizeDomain(host)]
					return ok, nil
				})
				if err != nil {
					return err
				}
			}

			grpcListener, err := net.Listen("tcp", grpcAddr)
			if err != nil {
				return fmt.Errorf("listen gRPC %s: %w", grpcAddr, err)
			}
			grpcSrv := ctrl.NewGRPCServer()

			// Port 8000: Full API (User + Admin)
			httpSrv := &http.Server{
				Addr:              httpAddr,
				Handler:           ctrl.HTTPHandler(),
				ReadHeaderTimeout: 15 * time.Second,
			}

			// Public ports 80/443: General User API only (unless --expose-admin-on-public is explicitly true)
			publicAPIHandler := ctrl.PublicUserHTTPHandler()
			if exposeAdminOnPublic {
				publicAPIHandler = ctrl.HTTPHandler()
			}

			var publicHTTP *http.Server
			if publicHTTPAddr != "" && publicHTTPAddr != httpAddr {
				h := publicAPIHandler
				if acmeHTTPHandler != nil {
					base := h
					h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
							acmeHTTPHandler.ServeHTTP(w, r)
							return
						}
						base.ServeHTTP(w, r)
					})
				}
				publicHTTP = &http.Server{
					Addr:              publicHTTPAddr,
					Handler:           h,
					ReadHeaderTimeout: 15 * time.Second,
				}
			}

			var publicHTTPS *http.Server
			if publicHTTPSAddr != "" {
				publicHTTPS = &http.Server{
					Addr:              publicHTTPSAddr,
					Handler:           publicAPIHandler,
					TLSConfig:         tlsCfg,
					ReadHeaderTimeout: 15 * time.Second,
				}
			}

			errCh := make(chan error, 4)
			go func() {
				logger.Printf("gRPC ControlService listening on %s", grpcAddr)
				if err := grpcSrv.Serve(grpcListener); err != nil {
					errCh <- fmt.Errorf("gRPC server: %w", err)
				}
			}()
			go func() {
				logger.Printf("HTTP Control API (User+Admin) listening on %s (bbolt=%s, default_token_ttl=%s, admin_key_enabled=%v)",
					httpAddr, dbPath, defaultTokenTTL, adminKey != "")
				if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
					errCh <- fmt.Errorf("HTTP control server: %w", err)
				}
			}()
			if publicHTTP != nil {
				go func() {
					logger.Printf("public User HTTP API listening on %s (admin_exposed=%v)", publicHTTPAddr, exposeAdminOnPublic)
					if err := publicHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
						errCh <- fmt.Errorf("public HTTP server: %w", err)
					}
				}()
			}
			if publicHTTPS != nil {
				go func() {
					logger.Printf("public User HTTPS API listening on %s (admin_exposed=%v)", publicHTTPSAddr, exposeAdminOnPublic)
					if err := publicHTTPS.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
						errCh <- fmt.Errorf("public HTTPS server: %w", err)
					}
				}()
			}

			sigCh := make(chan os.Signal, 1)
			signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

			select {
			case err := <-errCh:
				return err
			case sig := <-sigCh:
				logger.Printf("received %s, shutting down controller...", sig)
			}

			grpcSrv.GracefulStop()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(shutdownCtx)
			if publicHTTP != nil {
				_ = publicHTTP.Shutdown(shutdownCtx)
			}
			if publicHTTPS != nil {
				_ = publicHTTPS.Shutdown(shutdownCtx)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&dbPath, "db", "free-tunnel.db", "Path to bbolt database file")
	cmd.Flags().StringVar(&httpAddr, "http-addr", ":8000", "Listen address for full HTTP Control API (User + Admin, default :8000)")
	cmd.Flags().StringVar(&grpcAddr, "grpc-addr", ":50051", "Listen address for internal gRPC ControlService")
	cmd.Flags().StringVar(&publicHTTPAddr, "public-http-addr", "", "Optional public HTTP listen address for general User API (e.g. :80 or FREETUNNEL_PUBLIC_HTTP_ADDR)")
	cmd.Flags().StringVar(&publicHTTPSAddr, "public-https-addr", "", "Optional public HTTPS listen address for general User API (e.g. :443 or FREETUNNEL_PUBLIC_HTTPS_ADDR)")
	cmd.Flags().BoolVar(&exposeAdminOnPublic, "expose-admin-on-public", false, "Also expose /api/v1/admin/* on --public-http-addr / --public-https-addr (default false: Admin API stays on --http-addr :8000)")
	cmd.Flags().BoolVar(&autoCert, "autocert", false, "Enable automatic Let's Encrypt TLS certificates on --public-https-addr")
	cmd.Flags().StringVar(&autoCertHosts, "autocert-hosts", "", "Comma-separated hostnames allowed for Controller autocert (or FREETUNNEL_AUTOCERT_HOSTS; also includes --control-url host)")
	cmd.Flags().StringVar(&autoCertDir, "autocert-dir", "./freetunnel-controller-certs", "Directory to cache Controller Let's Encrypt certificates")
	cmd.Flags().StringVar(&autoCertEmail, "autocert-email", "", "Contact email for Let's Encrypt ACME registration")
	cmd.Flags().BoolVar(&selfSigned, "self-signed", false, "Generate dynamic self-signed TLS certificates on --public-https-addr")
	cmd.Flags().StringVar(&tlsCert, "tls-cert", "", "Path to custom TLS certificate file for --public-https-addr")
	cmd.Flags().StringVar(&tlsKey, "tls-key", "", "Path to custom TLS private key file for --public-https-addr")
	cmd.Flags().StringVar(&controlBaseURL, "control-url", "", "External HTTP(S) URL of the Controller for GitHub OAuth callbacks (e.g. https://control.example.com)")
	cmd.Flags().StringVar(&tunnelServerURL, "tunnel-server-url", "", "Default external Tunnel Server URL advertised to clients")
	cmd.Flags().StringVar(&adminKey, "admin-key", "", "Static master administrator API key (or FREETUNNEL_ADMIN_KEY)")
	cmd.Flags().StringVar(&adminUsername, "admin-username", "", "Bootstrap administrator username (default: admin when --admin-password is set)")
	cmd.Flags().StringVar(&adminPassword, "admin-password", "", "Bootstrap administrator password hashed with bcrypt into bbolt (or FREETUNNEL_ADMIN_PASSWORD)")
	cmd.Flags().StringVar(&defaultTokenTTLStr, "default-token-ttl", "", "Default lifetime for user API tokens (default: 720h / 30 days, or FREETUNNEL_DEFAULT_TOKEN_TTL)")
	cmd.Flags().StringVar(&adminSessionTTLStr, "admin-session-ttl", "", "Default lifetime for admin login session tokens (default: 24h, or FREETUNNEL_ADMIN_SESSION_TTL)")
	cmd.Flags().StringVar(&internalToken, "internal-token", "", "Shared secret required from Tunnel Server gRPC clients")
	cmd.Flags().StringVar(&githubClientID, "github-client-id", "", "GitHub OAuth App Client ID (or GITHUB_CLIENT_ID)")
	cmd.Flags().StringVar(&githubClientSecret, "github-client-secret", "", "GitHub OAuth App Client Secret (or GITHUB_CLIENT_SECRET)")

	return cmd
}

func buildAllowedHostSet(csvHosts, controlBaseURL string) map[string]struct{} {
	allowed := make(map[string]struct{})
	for _, raw := range strings.Split(csvHosts, ",") {
		if h := tunnelfile.NormalizeDomain(raw); h != "" {
			allowed[h] = struct{}{}
		}
	}
	if u, err := url.Parse(strings.TrimSpace(controlBaseURL)); err == nil && u.Hostname() != "" {
		if h := tunnelfile.NormalizeDomain(u.Hostname()); h != "" {
			allowed[h] = struct{}{}
		}
	}
	return allowed
}
