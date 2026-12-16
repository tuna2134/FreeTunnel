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
	"strings"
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
		adminGitHubUsers   string
		internalToken      string
		githubClientID     string
		githubClientSecret string
	)

	cmd := &cobra.Command{
		Use:           "free-tunnel-controller",
		Version:       version,
		Short:         "FreeTunnel Controller (Control Plane) — bbolt persistence, GitHub auth, RBAC, CNAME verifier, HTTP API, and gRPC server",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if githubClientID == "" {
				githubClientID = os.Getenv("GITHUB_CLIENT_ID")
			}
			if githubClientSecret == "" {
				githubClientSecret = os.Getenv("GITHUB_CLIENT_SECRET")
			}
			if adminGitHubUsers == "" {
				adminGitHubUsers = os.Getenv("FREETUNNEL_ADMIN_GITHUB_USERS")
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

			var admins []string
			for _, u := range strings.Split(adminGitHubUsers, ",") {
				if u = strings.TrimSpace(u); u != "" {
					admins = append(admins, u)
				}
			}

			st, err := store.Open(dbPath)
			if err != nil {
				return err
			}
			defer st.Close()

			ghClient := auth.NewGitHubClient(githubClientID, githubClientSecret)
			verifier := dns.NewVerifier(dns.NewNetResolver())
			logger := log.New(os.Stdout, "[controller] ", log.LstdFlags)

			ctrl := controller.New(controller.Config{
				ControlBaseURL:   controlBaseURL,
				TunnelServerURL:  tunnelServerURL,
				VerifyBaseDomain: verifyBaseDomain,
				AdminGitHubUsers: admins,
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
				logger.Printf("HTTP Control API listening on %s (bbolt=%s, verify_base=%s, admins=%v)",
					httpAddr, dbPath, verifyBaseDomain, admins)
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
	cmd.Flags().StringVar(&httpAddr, "http-addr", ":4040", "Listen address for HTTP Control API & GitHub OAuth")
	cmd.Flags().StringVar(&grpcAddr, "grpc-addr", ":50051", "Listen address for internal gRPC ControlService")
	cmd.Flags().StringVar(&controlBaseURL, "control-url", "", "External HTTP Control API URL for GitHub OAuth callbacks")
	cmd.Flags().StringVar(&tunnelServerURL, "tunnel-server-url", "", "Default external Tunnel Server URL advertised to clients")
	cmd.Flags().StringVar(&verifyBaseDomain, "verify-domain", "", "Base domain used for CNAME verification targets (default: freetunnel.local)")
	cmd.Flags().StringVar(&adminGitHubUsers, "admin-github-users", "", "Comma-separated GitHub usernames granted admin role")
	cmd.Flags().StringVar(&internalToken, "internal-token", "", "Shared secret required from Tunnel Server gRPC clients")
	cmd.Flags().StringVar(&githubClientID, "github-client-id", "", "GitHub OAuth App Client ID (or GITHUB_CLIENT_ID)")
	cmd.Flags().StringVar(&githubClientSecret, "github-client-secret", "", "GitHub OAuth App Client Secret (or GITHUB_CLIENT_SECRET)")

	return cmd
}
