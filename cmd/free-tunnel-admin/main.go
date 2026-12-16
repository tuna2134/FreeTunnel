package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/tuna2134/FreeTunnel/internal/auth"
	"github.com/tuna2134/FreeTunnel/internal/client"
	"github.com/tuna2134/FreeTunnel/internal/dns"
	"github.com/tuna2134/FreeTunnel/internal/server"
	"github.com/tuna2134/FreeTunnel/internal/store"
)

func main() {
	root := newRootCmd()
	if err := root.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	var serverURL string

	rootCmd := &cobra.Command{
		Use:           "free-tunnel-admin",
		Short:         "FreeTunnel Admin CLI & Server — run the FreeTunnel server and manage users, domains, and tunnels",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	rootCmd.PersistentFlags().StringVar(&serverURL, "server", "", "FreeTunnel control server URL (defaults to saved config or http://127.0.0.1:4040)")

	rootCmd.AddCommand(
		newServerCmd(),
		newAdminUsersCmd(&serverURL),
		newAdminDomainsCmd(&serverURL),
		newAdminTunnelsCmd(&serverURL),
		newLoginCmd(&serverURL),
		newWhoAmICmd(&serverURL),
	)

	return rootCmd
}

func resolveClient(serverOverride string) (*client.Client, *client.Config, error) {
	cfg, err := client.LoadConfig()
	if err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(serverOverride) != "" {
		cfg.ServerURL = strings.TrimSpace(serverOverride)
	}
	cl := client.New(cfg.ServerURL, cfg.Token)
	return cl, cfg, nil
}

func newServerCmd() *cobra.Command {
	var (
		dbPath             string
		controlAddr        string
		controlBaseURL     string
		httpAddr           string
		httpsAddr          string
		verifyBaseDomain   string
		adminGitHubUsers   string
		githubClientID     string
		githubClientSecret string
		autoCert           bool
		autoCertDir        string
		autoCertEmail      string
		selfSigned         bool
		tlsCert            string
		tlsKey             string
	)

	cmd := &cobra.Command{
		Use:   "server",
		Short: "Run the FreeTunnel server (bbolt store, GitHub auth, RBAC, CNAME verification, HTTP/HTTPS proxy)",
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

			var admins []string
			for _, u := range strings.Split(adminGitHubUsers, ",") {
				u = strings.TrimSpace(u)
				if u != "" {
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
			logger := log.New(os.Stdout, "[free-tunnel] ", log.LstdFlags)

			srv := server.New(server.Config{
				ControlBaseURL:   controlBaseURL,
				VerifyBaseDomain: verifyBaseDomain,
				AdminGitHubUsers: admins,
				Logger:           logger,
			}, st, ghClient, verifier)

			var (
				tlsCfg          *tls.Config
				acmeHTTPHandler http.Handler
			)
			if httpsAddr != "" {
				tlsCfg, acmeHTTPHandler, err = server.BuildTLSConfig(server.TLSOptions{
					AutoCert:     autoCert,
					AutoCertDir:  autoCertDir,
					AutoCertMail: autoCertEmail,
					CertFile:     tlsCert,
					KeyFile:      tlsKey,
					SelfSigned:   selfSigned,
				}, st)
				if err != nil {
					return err
				}
			}

			controlHTTP := &http.Server{
				Addr:              controlAddr,
				Handler:           srv.ControlHandler(),
				ReadHeaderTimeout: 15 * time.Second,
			}

			var publicHandler http.Handler = srv.ProxyHandler()
			if acmeHTTPHandler != nil {
				baseProxy := publicHandler
				publicHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
						acmeHTTPHandler.ServeHTTP(w, r)
						return
					}
					baseProxy.ServeHTTP(w, r)
				})
			}

			publicHTTP := &http.Server{
				Addr:              httpAddr,
				Handler:           publicHandler,
				ReadHeaderTimeout: 15 * time.Second,
			}

			var publicHTTPS *http.Server
			if httpsAddr != "" {
				publicHTTPS = &http.Server{
					Addr:              httpsAddr,
					Handler:           srv.ProxyHandler(),
					TLSConfig:         tlsCfg,
					ReadHeaderTimeout: 15 * time.Second,
				}
			}

			errCh := make(chan error, 3)
			go func() {
				logger.Printf("control API listening on %s (bbolt=%s, verify_base=%s, admins=%v)",
					controlAddr, dbPath, verifyBaseDomain, admins)
				if err := controlHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
					errCh <- fmt.Errorf("control server: %w", err)
				}
			}()
			if httpAddr != "" {
				go func() {
					logger.Printf("public HTTP proxy listening on %s", httpAddr)
					if err := publicHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
						errCh <- fmt.Errorf("public HTTP server: %w", err)
					}
				}()
			}
			if publicHTTPS != nil {
				go func() {
					logger.Printf("public HTTPS proxy listening on %s", httpsAddr)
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
				logger.Printf("received %s, shutting down...", sig)
			}

			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = controlHTTP.Shutdown(shutdownCtx)
			if httpAddr != "" {
				_ = publicHTTP.Shutdown(shutdownCtx)
			}
			if publicHTTPS != nil {
				_ = publicHTTPS.Shutdown(shutdownCtx)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&dbPath, "db", "free-tunnel.db", "Path to bbolt database file")
	cmd.Flags().StringVar(&controlAddr, "control-addr", ":4040", "Listen address for control API and tunnel connections")
	cmd.Flags().StringVar(&controlBaseURL, "control-url", "", "External control API URL for GitHub OAuth callbacks")
	cmd.Flags().StringVar(&httpAddr, "http-addr", ":8080", "Listen address for public HTTP proxy")
	cmd.Flags().StringVar(&httpsAddr, "https-addr", "", "Optional listen address for public HTTPS proxy")
	cmd.Flags().StringVar(&verifyBaseDomain, "verify-domain", "freetunnel.local", "Base domain used for CNAME verification targets")
	cmd.Flags().StringVar(&adminGitHubUsers, "admin-github-users", "", "Comma-separated GitHub usernames granted admin role (or FREETUNNEL_ADMIN_GITHUB_USERS)")
	cmd.Flags().StringVar(&githubClientID, "github-client-id", "", "GitHub OAuth App Client ID (or GITHUB_CLIENT_ID)")
	cmd.Flags().StringVar(&githubClientSecret, "github-client-secret", "", "GitHub OAuth App Client Secret (or GITHUB_CLIENT_SECRET)")
	cmd.Flags().BoolVar(&autoCert, "autocert", false, "Enable automatic Let's Encrypt TLS certificates for verified domains")
	cmd.Flags().StringVar(&autoCertDir, "autocert-dir", "./freetunnel-certs", "Directory to cache Let's Encrypt certificates")
	cmd.Flags().StringVar(&autoCertEmail, "autocert-email", "", "Contact email for Let's Encrypt ACME registration")
	cmd.Flags().BoolVar(&selfSigned, "self-signed", false, "Generate dynamic self-signed TLS certificates for HTTPS testing")
	cmd.Flags().StringVar(&tlsCert, "tls-cert", "", "Path to custom TLS certificate file")
	cmd.Flags().StringVar(&tlsKey, "tls-key", "", "Path to custom TLS private key file")

	return cmd
}

func newAdminUsersCmd(serverURL *string) *cobra.Command {
	usersCmd := &cobra.Command{
		Use:   "users",
		Short: "Administer FreeTunnel users and roles (admin only)",
	}

	usersCmd.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List all registered users",
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveClient(*serverURL)
				if err != nil {
					return err
				}
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				users, err := cl.AdminListUsers(ctx)
				if err != nil {
					return err
				}
				if len(users) == 0 {
					fmt.Println("No users registered.")
					return nil
				}
				tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
				_, _ = fmt.Fprintln(tw, "ID\tGITHUB\tROLE\tSTATUS\tCREATED AT")
				for _, u := range users {
					status := "active"
					if u.Disabled {
						status = "disabled"
					}
					_, _ = fmt.Fprintf(tw, "%s\t@%s\t%s\t%s\t%s\n",
						u.ID, u.GitHubLogin, u.Role, status, u.CreatedAt.Format(time.RFC3339))
				}
				_ = tw.Flush()
				return nil
			},
		},
		&cobra.Command{
			Use:   "set-role <user-id> <admin|user>",
			Short: "Assign admin or user role to a user",
			Args:  cobra.ExactArgs(2),
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveClient(*serverURL)
				if err != nil {
					return err
				}
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				u, err := cl.AdminSetUserRole(ctx, args[0], args[1])
				if err != nil {
					return err
				}
				fmt.Printf("Updated @%s (%s) role to %s.\n", u.GitHubLogin, u.ID, u.Role)
				return nil
			},
		},
		&cobra.Command{
			Use:   "disable <user-id>",
			Short: "Disable a user account, revoking tokens and disconnecting active tunnels",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveClient(*serverURL)
				if err != nil {
					return err
				}
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				u, err := cl.AdminSetUserDisabled(ctx, args[0], true)
				if err != nil {
					return err
				}
				fmt.Printf("Disabled @%s (%s).\n", u.GitHubLogin, u.ID)
				return nil
			},
		},
		&cobra.Command{
			Use:   "enable <user-id>",
			Short: "Re-enable a previously disabled user account",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveClient(*serverURL)
				if err != nil {
					return err
				}
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				u, err := cl.AdminSetUserDisabled(ctx, args[0], false)
				if err != nil {
					return err
				}
				fmt.Printf("Enabled @%s (%s).\n", u.GitHubLogin, u.ID)
				return nil
			},
		},
	)

	return usersCmd
}

func newAdminDomainsCmd(serverURL *string) *cobra.Command {
	domainsCmd := &cobra.Command{
		Use:   "domains",
		Short: "Inspect and manage all verified domains across all users (admin only)",
	}

	domainsCmd.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List all verified domains across all users",
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveClient(*serverURL)
				if err != nil {
					return err
				}
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				list, err := cl.AdminListDomains(ctx)
				if err != nil {
					return err
				}
				if len(list) == 0 {
					fmt.Println("No verified domains.")
					return nil
				}
				tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
				_, _ = fmt.Fprintln(tw, "DOMAIN\tOWNER USER ID\tVERIFIED AT")
				for _, d := range list {
					_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\n",
						d.Domain, d.UserID, d.VerifiedAt.Format(time.RFC3339))
				}
				_ = tw.Flush()
				return nil
			},
		},
		&cobra.Command{
			Use:   "remove <domain>",
			Short: "Force-remove any verified domain",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveClient(*serverURL)
				if err != nil {
					return err
				}
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				if err := cl.AdminDeleteDomain(ctx, args[0]); err != nil {
					return err
				}
				fmt.Printf("Force-removed domain %s.\n", args[0])
				return nil
			},
		},
	)

	return domainsCmd
}

func newAdminTunnelsCmd(serverURL *string) *cobra.Command {
	tunnelsCmd := &cobra.Command{
		Use:   "tunnels",
		Short: "Inspect and forcibly disconnect any active tunnel (admin only)",
	}

	tunnelsCmd.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List all active tunnels across all users",
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveClient(*serverURL)
				if err != nil {
					return err
				}
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				list, err := cl.AdminListTunnels(ctx)
				if err != nil {
					return err
				}
				if len(list) == 0 {
					fmt.Println("No active tunnels.")
					return nil
				}
				tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
				_, _ = fmt.Fprintln(tw, "ID\tOWNER\tDOMAINS\tCONNECTED AT")
				for _, t := range list {
					_, _ = fmt.Fprintf(tw, "%s\t@%s (%s)\t%s\t%s\n",
						t.ID, t.GitHubLogin, t.UserID, strings.Join(t.Domains, ","), t.ConnectedAt.Format(time.RFC3339))
				}
				_ = tw.Flush()
				return nil
			},
		},
		&cobra.Command{
			Use:   "disconnect <tunnel-id>",
			Short: "Forcibly disconnect any active tunnel",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveClient(*serverURL)
				if err != nil {
					return err
				}
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				if err := cl.AdminDisconnectTunnel(ctx, args[0]); err != nil {
					return err
				}
				fmt.Printf("Forcibly disconnected tunnel %s.\n", args[0])
				return nil
			},
		},
	)

	return tunnelsCmd
}

func newLoginCmd(serverURL *string) *cobra.Command {
	var (
		githubToken string
		noBrowser   bool
	)

	cmd := &cobra.Command{
		Use:   "login",
		Short: "Authenticate as an administrator via GitHub",
		RunE: func(cmd *cobra.Command, args []string) error {
			cl, cfg, err := resolveClient(*serverURL)
			if err != nil {
				return err
			}

			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			var res *client.AuthResult
			if strings.TrimSpace(githubToken) != "" {
				res, err = cl.LoginWithGitHubToken(ctx, githubToken, "admin-cli-github-token")
				if err != nil {
					return err
				}
			} else {
				start, err := cl.StartGitHubOAuth(ctx)
				if err != nil {
					return err
				}
				fmt.Printf("Open the following URL in your browser to authenticate with GitHub:\n\n  %s\n\n", start.AuthURL)
				if !noBrowser {
					_ = tryOpenBrowser(start.AuthURL)
				}
				fmt.Println("Waiting for GitHub authentication to complete...")
				res, err = cl.PollGitHubOAuth(ctx, start.SessionID, 2*time.Second)
				if err != nil {
					return err
				}
			}

			cfg.ServerURL = cl.ServerURL
			cfg.Token = res.Token
			if res.User != nil {
				cfg.UserID = res.User.ID
				cfg.GitHubID = res.User.GitHubID
				cfg.GitHubLogin = res.User.GitHubLogin
				cfg.Role = res.User.Role
			}
			if err := client.SaveConfig(cfg); err != nil {
				return err
			}

			fmt.Printf("Logged in as @%s (role=%s).\n", cfg.GitHubLogin, cfg.Role)
			if cfg.Role != store.RoleAdmin {
				fmt.Println("Warning: this account does not have admin privileges. Add this GitHub username to --admin-github-users or ask an admin to promote it.")
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&githubToken, "github-token", "", "Authenticate using a GitHub Personal Access Token")
	cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "Do not attempt to open the system browser automatically")
	return cmd
}

func newWhoAmICmd(serverURL *string) *cobra.Command {
	return &cobra.Command{
		Use:   "whoami",
		Short: "Show current authenticated account and role",
		RunE: func(cmd *cobra.Command, args []string) error {
			cl, _, err := resolveClient(*serverURL)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			user, err := cl.WhoAmI(ctx)
			if err != nil {
				return err
			}
			fmt.Printf("Server:   %s\n", cl.ServerURL)
			fmt.Printf("User ID:  %s\n", user.ID)
			fmt.Printf("GitHub:   @%s (ID: %d)\n", user.GitHubLogin, user.GitHubID)
			fmt.Printf("Role:     %s\n", user.Role)
			return nil
		},
	}
}

func tryOpenBrowser(targetURL string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", targetURL)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL)
	default:
		cmd = exec.Command("xdg-open", targetURL)
	}
	return cmd.Start()
}
