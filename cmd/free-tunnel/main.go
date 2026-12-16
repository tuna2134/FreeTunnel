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
	"github.com/tuna2134/FreeTunnel/internal/tunnelfile"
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
		Use:           "free-tunnel",
		Short:         "FreeTunnel — expose local HTTP(S) servers via TunnelFile with CNAME domain verification and GitHub auth",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	rootCmd.PersistentFlags().StringVar(&serverURL, "server", "", "FreeTunnel control server URL (defaults to saved config or http://127.0.0.1:4040)")

	rootCmd.AddCommand(
		newUpCmd(&serverURL),
		newLoginCmd(&serverURL),
		newLogoutCmd(&serverURL),
		newWhoAmICmd(&serverURL),
		newDomainsCmd(&serverURL),
		newServerCmd(),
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

func newUpCmd(serverURL *string) *cobra.Command {
	var (
		filePath       string
		noWait         bool
		verifyInterval time.Duration
		reconnect      bool
		insecureTLS    bool
	)

	cmd := &cobra.Command{
		Use:   "up",
		Short: "Start tunnels defined in TunnelFile (verifies domain ownership via CNAME if needed)",
		RunE: func(cmd *cobra.Command, args []string) error {
			path, err := tunnelfile.ResolvePath(filePath)
			if err != nil {
				return err
			}
			tf, err := tunnelfile.LoadFile(path)
			if err != nil {
				return err
			}

			cl, cfg, err := resolveClient(*serverURL)
			if err != nil {
				return err
			}
			if cfg.Token == "" {
				return fmt.Errorf("not logged in — run `free-tunnel login` first to link your GitHub account")
			}
			if insecureTLS {
				cl.TLSConfig = &tls.Config{InsecureSkipVerify: true}
			}
			cl.Logf = func(format string, args ...any) {
				fmt.Printf("[%s] %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
			}

			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			domains := tf.Domains()
			fmt.Printf("Loaded %s (%d domain(s))\n", path, len(domains))

			// Step 1: Ensure every domain in TunnelFile is verified (via bbolt or live CNAME lookup).
			if err := ensureDomainsVerified(ctx, cl, domains, noWait, verifyInterval); err != nil {
				return err
			}

			// Step 2: Establish multiplexed tunnel connection.
			for {
				err := cl.ConnectAndServe(ctx, tf, func() {
					fmt.Println("\nFreeTunnel is live:")
					for _, d := range domains {
						route := tf[d]
						fmt.Printf("  https://%s  (http://%s)  ->  %s://%s\n",
							d, d, route.To.NormalizedScheme(), route.To.Address())
					}
					fmt.Println("\nPress Ctrl+C to stop.")
				})
				if ctx.Err() != nil {
					fmt.Println("\nTunnel stopped.")
					return nil
				}
				if !reconnect {
					return err
				}
				fmt.Printf("Tunnel disconnected (%v). Reconnecting in 3s...\n", err)
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(3 * time.Second):
				}
			}
		},
	}

	cmd.Flags().StringVarP(&filePath, "file", "f", "", "Path to TunnelFile (defaults to ./TunnelFile)")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Exit immediately if any domain fails CNAME verification instead of polling")
	cmd.Flags().DurationVar(&verifyInterval, "verify-interval", 5*time.Second, "Interval between DNS CNAME verification retries")
	cmd.Flags().BoolVar(&reconnect, "reconnect", true, "Automatically reconnect if the tunnel drops")
	cmd.Flags().BoolVar(&insecureTLS, "insecure", false, "Skip TLS certificate verification when connecting to the control server")

	return cmd
}

func ensureDomainsVerified(ctx context.Context, cl *client.Client, domains []string, noWait bool, interval time.Duration) error {
	printedNotice := false
	for {
		resp, err := cl.VerifyDomains(ctx, domains)
		if err != nil {
			return fmt.Errorf("verify domains: %w", err)
		}

		var conflicts []string
		var pending []server.DomainVerificationStatus
		for _, r := range resp.Results {
			if r.Conflict {
				conflicts = append(conflicts, fmt.Sprintf("%s: %s", r.Domain, r.Message))
			} else if !r.Verified {
				pending = append(pending, r)
			}
		}

		if len(conflicts) > 0 {
			return fmt.Errorf("domain ownership conflict:\n  %s", strings.Join(conflicts, "\n  "))
		}

		if len(pending) == 0 && resp.AllVerified {
			for _, r := range resp.Results {
				if r.AlreadyVerified {
					fmt.Printf("  [ok] %s (already verified)\n", r.Domain)
				} else {
					fmt.Printf("  [ok] %s (verified via CNAME %s -> %s)\n", r.Domain, r.CNAMEHost, r.CNAMETarget)
				}
			}
			return nil
		}

		if !printedNotice {
			fmt.Println("\nDomain ownership verification required.")
			fmt.Println("Add the following DNS CNAME record(s) to verify ownership:")
			printCNAMEInstructions(pending)
			printedNotice = true
		}

		if noWait {
			return fmt.Errorf("one or more domains are not yet verified via CNAME")
		}

		fmt.Printf("Waiting for CNAME record propagation (retrying every %s, Ctrl+C to cancel)...\n", interval)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
}

func printCNAMEInstructions(items []server.DomainVerificationStatus) {
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "  DOMAIN\tTYPE\tHOST\tTARGET")
	for _, it := range items {
		_, _ = fmt.Fprintf(tw, "  %s\tCNAME\t%s\t%s\n", it.Domain, it.CNAMEHost, it.CNAMETarget)
	}
	_ = tw.Flush()
	fmt.Println()
}

func newLoginCmd(serverURL *string) *cobra.Command {
	var (
		githubToken string
		noBrowser   bool
	)

	cmd := &cobra.Command{
		Use:   "login",
		Short: "Authenticate and link your GitHub account with FreeTunnel",
		RunE: func(cmd *cobra.Command, args []string) error {
			cl, cfg, err := resolveClient(*serverURL)
			if err != nil {
				return err
			}

			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			var res *client.AuthResult
			if strings.TrimSpace(githubToken) != "" {
				fmt.Printf("Linking GitHub account via token against %s...\n", cl.ServerURL)
				res, err = cl.LoginWithGitHubToken(ctx, githubToken, "cli-github-token")
				if err != nil {
					return err
				}
			} else {
				start, err := cl.StartGitHubOAuth(ctx)
				if err != nil {
					return err
				}
				fmt.Printf("Open the following URL in your browser to link your GitHub account:\n\n  %s\n\n", start.AuthURL)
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
			}
			if err := client.SaveConfig(cfg); err != nil {
				return err
			}

			fmt.Printf("Logged in as GitHub user @%s (id=%d).\n", cfg.GitHubLogin, cfg.GitHubID)
			return nil
		},
	}

	cmd.Flags().StringVar(&githubToken, "github-token", "", "Link GitHub account directly using a GitHub Personal Access Token instead of browser OAuth")
	cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "Do not attempt to open the system browser automatically")

	return cmd
}

func newLogoutCmd(serverURL *string) *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Revoke the local FreeTunnel token and clear saved credentials",
		RunE: func(cmd *cobra.Command, args []string) error {
			cl, cfg, err := resolveClient(*serverURL)
			if err != nil {
				return err
			}
			if cfg.Token != "" {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				_ = cl.Logout(ctx)
			}
			cfg.Token = ""
			cfg.UserID = ""
			cfg.GitHubID = 0
			cfg.GitHubLogin = ""
			if err := client.SaveConfig(cfg); err != nil {
				return err
			}
			fmt.Println("Logged out.")
			return nil
		},
	}
}

func newWhoAmICmd(serverURL *string) *cobra.Command {
	return &cobra.Command{
		Use:   "whoami",
		Short: "Show the currently linked GitHub account",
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
			if user.Email != "" {
				fmt.Printf("Email:    %s\n", user.Email)
			}
			return nil
		},
	}
}

func newDomainsCmd(serverURL *string) *cobra.Command {
	domainsCmd := &cobra.Command{
		Use:   "domains",
		Short: "Manage verified domains linked to your account",
	}

	domainsCmd.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List verified domains owned by your account",
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveClient(*serverURL)
				if err != nil {
					return err
				}
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				list, err := cl.ListDomains(ctx)
				if err != nil {
					return err
				}
				if len(list) == 0 {
					fmt.Println("No verified domains yet.")
					return nil
				}
				tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
				_, _ = fmt.Fprintln(tw, "DOMAIN\tVERIFIED AT\tCNAME HOST\tCNAME TARGET")
				for _, d := range list {
					_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n",
						d.Domain, d.VerifiedAt.Format(time.RFC3339), d.CNAMEHost, d.CNAMETarget)
				}
				_ = tw.Flush()
				return nil
			},
		},
		&cobra.Command{
			Use:   "verify <domain...>",
			Short: "Check CNAME domain verification status or print required CNAME records",
			Args:  cobra.MinimumNArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveClient(*serverURL)
				if err != nil {
					return err
				}
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				resp, err := cl.VerifyDomains(ctx, args)
				if err != nil {
					return err
				}
				var pending []server.DomainVerificationStatus
				for _, r := range resp.Results {
					if r.Verified {
						fmt.Printf("[verified] %s (%s)\n", r.Domain, r.Message)
					} else if r.Conflict {
						fmt.Printf("[conflict] %s (%s)\n", r.Domain, r.Message)
					} else {
						fmt.Printf("[pending]  %s (%s)\n", r.Domain, r.Message)
						pending = append(pending, r)
					}
				}
				if len(pending) > 0 {
					fmt.Println("\nAdd the following CNAME record(s):")
					printCNAMEInstructions(pending)
				}
				return nil
			},
		},
		&cobra.Command{
			Use:   "remove <domain>",
			Short: "Remove a verified domain from your account",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveClient(*serverURL)
				if err != nil {
					return err
				}
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				if err := cl.DeleteDomain(ctx, args[0]); err != nil {
					return err
				}
				fmt.Printf("Removed domain %s.\n", args[0])
				return nil
			},
		},
	)

	return domainsCmd
}

func newServerCmd() *cobra.Command {
	var (
		dbPath             string
		controlAddr        string
		controlBaseURL     string
		httpAddr           string
		httpsAddr          string
		verifyBaseDomain   string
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
		Short: "Run the FreeTunnel server (bbolt store, GitHub auth, CNAME verification, HTTP/HTTPS reverse proxy)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if githubClientID == "" {
				githubClientID = os.Getenv("GITHUB_CLIENT_ID")
			}
			if githubClientSecret == "" {
				githubClientSecret = os.Getenv("GITHUB_CLIENT_SECRET")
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
				logger.Printf("control API listening on %s (bbolt=%s, verify_base=%s)", controlAddr, dbPath, verifyBaseDomain)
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
	cmd.Flags().StringVar(&controlBaseURL, "control-url", "", "External control API URL for GitHub OAuth callbacks (e.g. https://control.example.com)")
	cmd.Flags().StringVar(&httpAddr, "http-addr", ":8080", "Listen address for public HTTP proxy")
	cmd.Flags().StringVar(&httpsAddr, "https-addr", "", "Optional listen address for public HTTPS proxy (e.g. :8443 or :443)")
	cmd.Flags().StringVar(&verifyBaseDomain, "verify-domain", "freetunnel.local", "Base domain used for CNAME verification targets (<token>.verify.<verify-domain>)")
	cmd.Flags().StringVar(&githubClientID, "github-client-id", "", "GitHub OAuth App Client ID (or GITHUB_CLIENT_ID env var)")
	cmd.Flags().StringVar(&githubClientSecret, "github-client-secret", "", "GitHub OAuth App Client Secret (or GITHUB_CLIENT_SECRET env var)")
	cmd.Flags().BoolVar(&autoCert, "autocert", false, "Enable automatic Let's Encrypt TLS certificates for verified domains")
	cmd.Flags().StringVar(&autoCertDir, "autocert-dir", "./freetunnel-certs", "Directory to cache Let's Encrypt certificates")
	cmd.Flags().StringVar(&autoCertEmail, "autocert-email", "", "Contact email for Let's Encrypt ACME registration")
	cmd.Flags().BoolVar(&selfSigned, "self-signed", false, "Generate dynamic self-signed TLS certificates for HTTPS testing")
	cmd.Flags().StringVar(&tlsCert, "tls-cert", "", "Path to custom TLS certificate file")
	cmd.Flags().StringVar(&tlsKey, "tls-key", "", "Path to custom TLS private key file")

	return cmd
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
