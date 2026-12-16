package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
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
	var serverURL string

	rootCmd := &cobra.Command{
		Use:           "free-tunnel",
		Version:       version,
		Short:         "FreeTunnel User CLI — manage your own HTTP(S) tunnels and domains via TunnelFile",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	rootCmd.PersistentFlags().StringVar(&serverURL, "server", "", "FreeTunnel Controller URL (defaults to saved config or http://127.0.0.1:4040)")

	rootCmd.AddCommand(
		newUpCmd(&serverURL),
		newTunnelsCmd(&serverURL),
		newDomainsCmd(&serverURL),
		newLoginCmd(&serverURL),
		newLogoutCmd(&serverURL),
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

func newUpCmd(serverURL *string) *cobra.Command {
	var (
		filePath        string
		tunnelServerURL string
		noWait          bool
		verifyInterval  time.Duration
		reconnect       bool
		insecureTLS     bool
	)

	cmd := &cobra.Command{
		Use:   "up",
		Short: "Start your tunnels defined in TunnelFile (verifies domain ownership via CNAME if needed)",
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
			if strings.TrimSpace(tunnelServerURL) != "" {
				cl.TunnelServerURL = strings.TrimSpace(tunnelServerURL)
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

			discoveredTunnelURL, err := ensureDomainsVerified(ctx, cl, domains, noWait, verifyInterval)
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
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Exit immediately if any domain fails CNAME verification instead of polling")
	cmd.Flags().DurationVar(&verifyInterval, "verify-interval", 5*time.Second, "Interval between DNS CNAME verification retries")
	cmd.Flags().BoolVar(&reconnect, "reconnect", true, "Automatically reconnect if the tunnel drops")
	cmd.Flags().BoolVar(&insecureTLS, "insecure", false, "Skip TLS certificate verification when connecting to the Tunnel Server")

	return cmd
}

func ensureDomainsVerified(ctx context.Context, cl *client.Client, domains []string, noWait bool, interval time.Duration) (string, error) {
	printedNotice := false
	for {
		resp, err := cl.VerifyDomains(ctx, domains)
		if err != nil {
			return "", fmt.Errorf("verify domains: %w", err)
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
			return "", fmt.Errorf("domain ownership conflict:\n  %s", strings.Join(conflicts, "\n  "))
		}

		if len(pending) == 0 && resp.AllVerified {
			for _, r := range resp.Results {
				if r.AlreadyVerified {
					fmt.Printf("  [ok] %s (already verified)\n", r.Domain)
				} else {
					fmt.Printf("  [ok] %s (verified via CNAME %s -> %s)\n", r.Domain, r.CNAMEHost, r.CNAMETarget)
				}
			}
			return resp.TunnelServerURL, nil
		}

		if !printedNotice {
			fmt.Println("\nDomain ownership verification required.")
			fmt.Println("Add the following DNS CNAME record(s) to verify ownership:")
			printCNAMEInstructions(pending)
			printedNotice = true
		}

		if noWait {
			return "", fmt.Errorf("one or more domains are not yet verified via CNAME")
		}

		fmt.Printf("Waiting for CNAME record propagation (retrying every %s, Ctrl+C to cancel)...\n", interval)
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(interval):
		}
	}
}

func printCNAMEInstructions(items []api.DomainVerificationStatus) {
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "  DOMAIN\tTYPE\tHOST\tTARGET")
	for _, it := range items {
		_, _ = fmt.Fprintf(tw, "  %s\tCNAME\t%s\t%s\n", it.Domain, it.CNAMEHost, it.CNAMETarget)
	}
	_ = tw.Flush()
	fmt.Println()
}

func newTunnelsCmd(serverURL *string) *cobra.Command {
	tunnelsCmd := &cobra.Command{
		Use:   "tunnels",
		Short: "Inspect and stop your own active tunnels",
	}

	tunnelsCmd.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List your currently active tunnels",
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveClient(*serverURL)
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
				cl, _, err := resolveClient(*serverURL)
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
				cfg.Role = res.User.Role
			}
			if err := client.SaveConfig(cfg); err != nil {
				return err
			}

			fmt.Printf("Logged in as GitHub user @%s (id=%d, role=%s).\n", cfg.GitHubLogin, cfg.GitHubID, cfg.Role)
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
			cfg.Role = ""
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
		Short: "Show your linked GitHub account and role",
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
			fmt.Printf("Controller: %s\n", cl.ServerURL)
			fmt.Printf("User ID:    %s\n", user.ID)
			fmt.Printf("GitHub:     @%s (ID: %d)\n", user.GitHubLogin, user.GitHubID)
			fmt.Printf("Role:       %s\n", user.Role)
			if user.Email != "" {
				fmt.Printf("Email:      %s\n", user.Email)
			}
			return nil
		},
	}
}

func newDomainsCmd(serverURL *string) *cobra.Command {
	domainsCmd := &cobra.Command{
		Use:   "domains",
		Short: "Manage your own verified domains",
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
					fmt.Println("\nAdd the following CNAME record(s):")
					printCNAMEInstructions(pending)
				}
				return nil
			},
		},
		&cobra.Command{
			Use:   "remove <domain>",
			Short: "Remove one of your verified domains",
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
