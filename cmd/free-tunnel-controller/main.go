package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/tuna2134/FreeTunnel/internal/auth"
	"github.com/tuna2134/FreeTunnel/internal/controller"
	"github.com/tuna2134/FreeTunnel/internal/dns"
	"github.com/tuna2134/FreeTunnel/internal/store"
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
		dbPath             string
		httpAddr           string
		grpcAddr           string
		controlBaseURL     string
		tunnelServerURL    string
		verifyBaseDomain   string
		adminKey           string
		adminUsername      string
		adminPassword      string
		defaultTokenTTLStr string
		adminSessionTTLStr string
		internalToken      string
		githubClientID     string
		githubClientSecret string
	)

	cmd := &cobra.Command{
		Use:           "free-tunnel-controller",
		Version:       version,
		Short:         "FreeTunnel Controller (Control Plane) — bbolt persistence, independent admin auth, GitHub user auth, CNAME verifier, HTTP API, and gRPC server",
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
			if verifyBaseDomain == "" {
				if v := os.Getenv("FREETUNNEL_VERIFY_DOMAIN"); v != "" {
					verifyBaseDomain = v
				} else {
					verifyBaseDomain = "freetunnel.local"
				}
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
				ControlBaseURL:   controlBaseURL,
				TunnelServerURL:  tunnelServerURL,
				VerifyBaseDomain: verifyBaseDomain,
				AdminKey:         adminKey,
				DefaultTokenTTL:  defaultTokenTTL,
				AdminSessionTTL:  adminSessionTTL,
				InternalToken:    internalToken,
				Logger:           logger,
			}, st, ghClient, verifier)

			grpcListener, err := net.Listen("tcp", grpcAddr)
			if err != nil {
				return fmt.Errorf("listen gRPC %s: %w", grpcAddr, err)
			}
			grpcSrv := ctrl.NewGRPCServer()

			httpSrv := &http.Server{
				Addr:              httpAddr,
				Handler:           ctrl.HTTPHandler(),
				ReadHeaderTimeout: 15 * time.Second,
			}

			errCh := make(chan error, 2)
			go func() {
				logger.Printf("gRPC ControlService listening on %s", grpcAddr)
				if err := grpcSrv.Serve(grpcListener); err != nil {
					errCh <- fmt.Errorf("gRPC server: %w", err)
				}
			}()
			go func() {
				logger.Printf("HTTP Control API listening on %s (bbolt=%s, verify_base=%s, default_token_ttl=%s, admin_key_enabled=%v)",
					httpAddr, dbPath, verifyBaseDomain, defaultTokenTTL, adminKey != "")
				if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
					errCh <- fmt.Errorf("HTTP control server: %w", err)
				}
			}()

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
			return nil
		},
	}

	cmd.Flags().StringVar(&dbPath, "db", "free-tunnel.db", "Path to bbolt database file")
	cmd.Flags().StringVar(&httpAddr, "http-addr", ":8000", "Listen address for HTTP Control API & GitHub OAuth (port 8000)")
	cmd.Flags().StringVar(&grpcAddr, "grpc-addr", ":50051", "Listen address for internal gRPC ControlService")
	cmd.Flags().StringVar(&controlBaseURL, "control-url", "", "External HTTP Control API URL for GitHub OAuth callbacks")
	cmd.Flags().StringVar(&tunnelServerURL, "tunnel-server-url", "", "Default external Tunnel Server URL advertised to clients")
	cmd.Flags().StringVar(&verifyBaseDomain, "verify-domain", "", "Base domain used for CNAME verification targets (default: freetunnel.local)")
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
