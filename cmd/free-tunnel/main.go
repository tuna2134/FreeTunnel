package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/tuna2134/FreeTunnel/internal/api"
	"github.com/tuna2134/FreeTunnel/internal/client"
	"github.com/tuna2134/FreeTunnel/internal/tunnelfile"
)

var version = "dev"

func main() {
	root := newRootCmd()
	if err := root.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	var (
		serverURL   string
		insecureTLS bool
	)

	rootCmd := &cobra.Command{
		Use:           "free-tunnel",
		Version:       version,
		Short:         "FreeTunnel User CLI — manage your own HTTP(S) tunnels, domains, and API tokens",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	rootCmd.PersistentFlags().StringVar(&serverURL, "server", "", "FreeTunnel Controller URL (defaults to saved config or "+client.DefaultServerURL+")")
	rootCmd.PersistentFlags().BoolVar(&insecureTLS, "insecure", false, "Skip TLS certificate verification when connecting over HTTPS (for self-signed certs)")

	rootCmd.AddCommand(
		newUpCmd(&serverURL, &insecureTLS),
		newTunnelsCmd(&serverURL, &insecureTLS),
		newDomainsCmd(&serverURL, &insecureTLS),
		newTokensCmd(&serverURL, &insecureTLS),
		newLoginCmd(&serverURL, &insecureTLS),
		newLogoutCmd(&serverURL, &insecureTLS),
		newWhoAmICmd(&serverURL, &insecureTLS),
	)

	return rootCmd
}

func resolveClient(serverOverride string, insecureTLS bool) (*client.Client, *client.Config, error) {
	cfg, err := client.LoadConfig()
	if err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(serverOverride) != "" {
		cfg.ServerURL = strings.TrimSpace(serverOverride)
	}
	cl := client.New(cfg.ServerURL, cfg.Token)
	if insecureTLS {
		cl.TLSConfig = &tls.Config{InsecureSkipVerify: true}
		cl.HTTPClient = &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
		}
	}
	return cl, cfg, nil
}

// parseHumanDuration parses Go durations ("24h", "30m") plus day suffix ("7d", "30d") and "never".
func parseHumanDuration(raw string) (time.Duration, bool, error) {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return 0, false, nil // use server default
	}
	if s == "never" || s == "none" || s == "0" {
		return 0, true, nil // explicit no expiration
	}
	if strings.HasSuffix(s, "d") {
		daysStr := strings.TrimSuffix(s, "d")
		days, err := strconv.ParseFloat(daysStr, 64)
		if err != nil || days <= 0 {
			return 0, false, fmt.Errorf("invalid duration %q (examples: 24h, 7d, 30d, never)", raw)
		}
		return time.Duration(days * float64(24*time.Hour)), false, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, false, fmt.Errorf("invalid duration %q (examples: 24h, 7d, 30d, never)", raw)
	}
	return d, false, nil
}

func newUpCmd(serverURL *string, insecureTLS *bool) *cobra.Command {
	var (
		filePath        string
		tunnelServerURL string
		noWait          bool
		verifyInterval  time.Duration
		reconnect       bool
	)

	cmd := &cobra.Command{
		Use:   "up",
		Short: "Start your tunnels defined in TunnelFile (verifies domain ownership via TXT if needed)",
		RunE: func(cmd *cobra.Command, args []string) error {
			path, err := tunnelfile.ResolvePath(filePath)
			if err != nil {
				return err
			}
			tf, err := tunnelfile.LoadFile(path)
			if err != nil {
				return err
			}

			cl, cfg, err := resolveClient(*serverURL, *insecureTLS)
			if err != nil {
				return err
			}
			if cfg.Token == "" {
				return fmt.Errorf("not logged in — run `free-tunnel login` first to link your GitHub account")
			}
			if strings.TrimSpace(tunnelServerURL) != "" {
				cl.TunnelServerURL = strings.TrimSpace(tunnelServerURL)
			}
			cl.Logf = func(format string, args ...any) {
				fmt.Printf("[%s] %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
			}

			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			domains := tf.Domains()
			fmt.Printf("Loaded %s (%d domain(s))\n", path, len(domains))

			discoveredTunnelURL, cnameDomain, err := ensureDomainsVerified(ctx, cl, domains, noWait, verifyInterval)
			if err != nil {
				return err
			}
			if cl.TunnelServerURL == "" && discoveredTunnelURL != "" {
				cl.TunnelServerURL = discoveredTunnelURL
			}

			for {
				err := cl.ConnectAndServe(ctx, tf, func() {
					fmt.Println("\nFreeTunnel is live:")
					for _, d := range domains {
						route := tf[d]
						fmt.Printf("  https://%s  (http://%s)  ->  %s://%s\n",
							d, d, route.To.NormalizedScheme(), route.To.Address())
					}
					if cnameDomain != "" {
						fmt.Println("\nRoute DNS traffic with CNAME record(s):")
						for _, d := range domains {
							fmt.Printf("  %s  CNAME  %s\n", d, cnameDomain)
						}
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
	cmd.Flags().StringVar(&tunnelServerURL, "tunnel-server", "", "Optional Tunnel Server URL override (auto-discovered from Controller if omitted)")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Exit immediately if any domain fails TXT verification instead of polling")
	cmd.Flags().DurationVar(&verifyInterval, "verify-interval", 5*time.Second, "Interval between DNS TXT verification retries")
	cmd.Flags().BoolVar(&reconnect, "reconnect", true, "Automatically reconnect if the tunnel drops")

	return cmd
}

func ensureDomainsVerified(ctx context.Context, cl *client.Client, domains []string, noWait bool, interval time.Duration) (string, string, error) {
	printedNotice := false
	for {
		resp, err := cl.VerifyDomains(ctx, domains)
		if err != nil {
			return "", "", fmt.Errorf("verify domains: %w", err)
		}

		var conflicts []string
		var pending []api.DomainVerificationStatus
		for _, r := range resp.Results {
			if r.Conflict {
				conflicts = append(conflicts, fmt.Sprintf("%s: %s", r.Domain, r.Message))
			} else if !r.Verified {
				pending = append(pending, r)
			}
		}

		if len(conflicts) > 0 {
			return "", "", fmt.Errorf("domain ownership conflict:\n  %s", strings.Join(conflicts, "\n  "))
		}

		if len(pending) == 0 && resp.AllVerified {
			for _, r := range resp.Results {
				if r.AlreadyVerified {
					fmt.Printf("  [ok] %s (already verified)\n", r.Domain)
				} else {
					fmt.Printf("  [ok] %s (verified via TXT %s)\n", r.Domain, r.TXTHost)
				}
			}
			return resp.TunnelServerURL, resp.CNAMEDomain, nil
		}

		if !printedNotice {
			fmt.Println("\nDomain ownership verification required.")
			fmt.Println("Add the following DNS TXT record(s) to verify ownership:")
			printTXTInstructions(pending)
			if resp.CNAMEDomain != "" {
				fmt.Printf("And point your domain(s) via CNAME to: %s\n\n", resp.CNAMEDomain)
			}
			printedNotice = true
		}

		if noWait {
			return "", "", fmt.Errorf("one or more domains are not yet verified via TXT record")
		}

		fmt.Printf("Waiting for TXT record propagation (retrying every %s, Ctrl+C to cancel)...\n", interval)
		select {
		case <-ctx.Done():
			return "", "", ctx.Err()
		case <-time.After(interval):
		}
	}
}

func printTXTInstructions(items []api.DomainVerificationStatus) {
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "  DOMAIN\tTYPE\tHOST\tVALUE")
	for _, it := range items {
		_, _ = fmt.Fprintf(tw, "  %s\tTXT\t%s\t%s\n", it.Domain, it.TXTHost, it.TXTValue)
	}
	_ = tw.Flush()
	fmt.Println()
}

func newTokensCmd(serverURL *string, insecureTLS *bool) *cobra.Command {
	tokensCmd := &cobra.Command{
		Use:   "tokens",
		Short: "Create, list, and revoke your own FreeTunnel API tokens",
	}

	var (
		createLabel string
		createTTL   string
	)
	createCmd := &cobra.Command{
		Use:   "create",
		Short: "Issue an additional API token for your account with optional expiration",
		RunE: func(cmd *cobra.Command, args []string) error {
			cl, _, err := resolveClient(*serverURL, *insecureTLS)
			if err != nil {
				return err
			}
			ttl, noExpiry, err := parseHumanDuration(createTTL)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			rawToken, info, err := cl.CreateToken(ctx, createLabel, ttl, noExpiry)
			if err != nil {
				return err
			}
			fmt.Printf("Created token %s (label=%s)\n", info.ID, info.Label)
			if info.ExpiresAt != nil {
				fmt.Printf("Expires at: %s\n", info.ExpiresAt.Format(time.RFC3339))
			} else {
				fmt.Println("Expires at: never")
			}
			fmt.Printf("\nToken (save now — it will not be shown again):\n  %s\n", rawToken)
			return nil
		},
	}
	createCmd.Flags().StringVar(&createLabel, "label", "cli-token", "Human-readable label for this token (e.g. laptop, ci-deploy)")
	createCmd.Flags().StringVar(&createTTL, "ttl", "", "Token lifetime (e.g. 24h, 7d, 30d, never; empty uses server default)")

	tokensCmd.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List all API tokens issued for your account",
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveClient(*serverURL, *insecureTLS)
				if err != nil {
					return err
				}
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				list, err := cl.ListTokens(ctx)
				if err != nil {
					return err
				}
				if len(list) == 0 {
					fmt.Println("No API tokens found.")
					return nil
				}
				tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
				_, _ = fmt.Fprintln(tw, "ID\tLABEL\tHINT\tSTATUS\tEXPIRES AT\tLAST USED")
				for _, t := range list {
					idCol := t.ID
					if t.Current {
						idCol += " *"
					}
					status := "active"
					if t.Expired {
						status = "expired"
					}
					exp := "never"
					if t.ExpiresAt != nil {
						exp = t.ExpiresAt.Format(time.RFC3339)
					}
					lastUsed := "-"
					if !t.LastUsedAt.IsZero() {
						lastUsed = t.LastUsedAt.Format(time.RFC3339)
					}
					_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
						idCol, t.Label, t.TokenHint, status, exp, lastUsed)
				}
				_ = tw.Flush()
				return nil
			},
		},
		createCmd,
		&cobra.Command{
			Use:   "revoke <token-id>",
			Short: "Revoke one of your API tokens by ID",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveClient(*serverURL, *insecureTLS)
				if err != nil {
					return err
				}
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				if err := cl.RevokeTokenByID(ctx, args[0]); err != nil {
					return err
				}
				fmt.Printf("Revoked token %s.\n", args[0])
				return nil
			},
		},
	)

	return tokensCmd
}

func newTunnelsCmd(serverURL *string, insecureTLS *bool) *cobra.Command {
	tunnelsCmd := &cobra.Command{
		Use:   "tunnels",
		Short: "Inspect and stop your own active tunnels",
	}

	tunnelsCmd.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List your currently active tunnels",
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveClient(*serverURL, *insecureTLS)
				if err != nil {
					return err
				}
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				list, err := cl.ListMyTunnels(ctx)
				if err != nil {
					return err
				}
				if len(list) == 0 {
					fmt.Println("No active tunnels.")
					return nil
				}
				tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
				_, _ = fmt.Fprintln(tw, "ID\tNODE\tDOMAINS\tCONNECTED AT")
				for _, t := range list {
					_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n",
						t.ID, t.NodeID, strings.Join(t.Domains, ","), t.ConnectedAt.Format(time.RFC3339))
				}
				_ = tw.Flush()
				return nil
			},
		},
		&cobra.Command{
			Use:   "stop <tunnel-id>",
			Short: "Disconnect one of your active tunnels",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveClient(*serverURL, *insecureTLS)
				if err != nil {
					return err
				}
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				if err := cl.DisconnectMyTunnel(ctx, args[0]); err != nil {
					return err
				}
				fmt.Printf("Disconnected tunnel %s.\n", args[0])
				return nil
			},
		},
	)

	return tunnelsCmd
}

func newLoginCmd(serverURL *string, insecureTLS *bool) *cobra.Command {
	var (
		githubToken string
		apiToken    string
		ttlFlag     string
		noBrowser   bool
	)

	cmd := &cobra.Command{
		Use:   "login",
		Short: "Authenticate and link your GitHub account with FreeTunnel (or configure an issued API token)",
		RunE: func(cmd *cobra.Command, args []string) error {
			cl, cfg, err := resolveClient(*serverURL, *insecureTLS)
			if err != nil {
				return err
			}

			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			if strings.TrimSpace(apiToken) != "" {
				cl.Token = strings.TrimSpace(apiToken)
				user, tok, err := cl.WhoAmIDetail(ctx)
				if err != nil {
					return fmt.Errorf("verify API token: %w", err)
				}
				cfg.ServerURL = cl.ServerURL
				cfg.Token = cl.Token
				cfg.UserID = user.ID
				cfg.GitHubID = user.GitHubID
				cfg.GitHubLogin = user.GitHubLogin
				if err := client.SaveConfig(cfg); err != nil {
					return err
				}
				fmt.Printf("Configured API token %s for GitHub user @%s.\n", tok.ID, user.GitHubLogin)
				return nil
			}

			var res *client.AuthResult
			if strings.TrimSpace(githubToken) != "" {
				ttl, noExpiry, err := parseHumanDuration(ttlFlag)
				if err != nil {
					return err
				}
				fmt.Printf("Linking GitHub account via token against %s...\n", cl.ServerURL)
				res, err = cl.LoginWithGitHubToken(ctx, githubToken, "cli-github-token", ttl, noExpiry)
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

			expStr := "never"
			if res.ExpiresAt != nil {
				expStr = res.ExpiresAt.Format(time.RFC3339)
			}
			fmt.Printf("Logged in as GitHub user @%s (id=%d, token_expires=%s).\n", cfg.GitHubLogin, cfg.GitHubID, expStr)
			return nil
		},
	}

	cmd.Flags().StringVar(&githubToken, "github-token", "", "Link GitHub account directly using a GitHub Personal Access Token instead of browser OAuth")
	cmd.Flags().StringVar(&apiToken, "token", "", "Authenticate directly using a previously issued FreeTunnel API token (ft_...)")
	cmd.Flags().StringVar(&ttlFlag, "ttl", "", "Requested token lifetime when logging in with --github-token (e.g. 24h, 7d, 30d, never)")
	cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "Do not attempt to open the system browser automatically")

	return cmd
}

func newLogoutCmd(serverURL *string, insecureTLS *bool) *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Revoke the local FreeTunnel token and clear saved credentials",
		RunE: func(cmd *cobra.Command, args []string) error {
			cl, cfg, err := resolveClient(*serverURL, *insecureTLS)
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

func newWhoAmICmd(serverURL *string, insecureTLS *bool) *cobra.Command {
	return &cobra.Command{
		Use:   "whoami",
		Short: "Show your linked GitHub account and current token info",
		RunE: func(cmd *cobra.Command, args []string) error {
			cl, _, err := resolveClient(*serverURL, *insecureTLS)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			user, tok, err := cl.WhoAmIDetail(ctx)
			if err != nil {
				return err
			}
			fmt.Printf("Controller: %s\n", cl.ServerURL)
			fmt.Printf("User ID:    %s\n", user.ID)
			fmt.Printf("GitHub:     @%s (ID: %d)\n", user.GitHubLogin, user.GitHubID)
			if user.Email != "" {
				fmt.Printf("Email:      %s\n", user.Email)
			}
			if tok != nil {
				exp := "never"
				if tok.ExpiresAt != nil {
					exp = tok.ExpiresAt.Format(time.RFC3339)
				}
				fmt.Printf("Token:      %s (label=%s, expires=%s)\n", tok.ID, tok.Label, exp)
			}
			return nil
		},
	}
}

func newDomainsCmd(serverURL *string, insecureTLS *bool) *cobra.Command {
	domainsCmd := &cobra.Command{
		Use:   "domains",
		Short: "Manage your own verified domains",
	}

	domainsCmd.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List verified domains owned by your account",
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveClient(*serverURL, *insecureTLS)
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
				_, _ = fmt.Fprintln(tw, "DOMAIN\tVERIFIED AT\tTXT HOST\tTXT VALUE")
				for _, d := range list {
					_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n",
						d.Domain, d.VerifiedAt.Format(time.RFC3339), d.TXTHost, d.TXTValue)
				}
				_ = tw.Flush()
				return nil
			},
		},
		&cobra.Command{
			Use:   "verify <domain...>",
			Short: "Check TXT domain verification status or print required TXT records",
			Args:  cobra.MinimumNArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveClient(*serverURL, *insecureTLS)
				if err != nil {
					return err
				}
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				resp, err := cl.VerifyDomains(ctx, args)
				if err != nil {
					return err
				}
				var pending []api.DomainVerificationStatus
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
					fmt.Println("\nAdd the following TXT record(s):")
					printTXTInstructions(pending)
				}
				if resp.CNAMEDomain != "" {
					fmt.Printf("CNAME target domain: %s\n", resp.CNAMEDomain)
				}
				return nil
			},
		},
		&cobra.Command{
			Use:   "remove <domain>",
			Short: "Remove one of your verified domains",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveClient(*serverURL, *insecureTLS)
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
