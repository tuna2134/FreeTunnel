package main

import (
	"context"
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

	"github.com/tuna2134/FreeTunnel/internal/client"
	"github.com/tuna2134/FreeTunnel/internal/store"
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
		Use:           "free-tunnel-admin",
		Version:       version,
		Short:         "FreeTunnel Admin CLI — manage users, domains, active tunnels, and Tunnel Server nodes via the Controller",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	rootCmd.PersistentFlags().StringVar(&serverURL, "server", "", "FreeTunnel Controller URL (defaults to saved config or http://127.0.0.1:4040)")

	rootCmd.AddCommand(
		newAdminUsersCmd(&serverURL),
		newAdminDomainsCmd(&serverURL),
		newAdminTunnelsCmd(&serverURL),
		newAdminNodesCmd(&serverURL),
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
			Short: "Disable a user account, revoking tokens and disconnecting active tunnels across all nodes",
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
		Short: "Inspect and forcibly disconnect any active tunnel across all nodes (admin only)",
	}

	tunnelsCmd.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List all active tunnels across all users and Tunnel Server nodes",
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
				_, _ = fmt.Fprintln(tw, "ID\tNODE\tOWNER\tDOMAINS\tCONNECTED AT")
				for _, t := range list {
					_, _ = fmt.Fprintf(tw, "%s\t%s\t@%s (%s)\t%s\t%s\n",
						t.ID, t.NodeID, t.GitHubLogin, t.UserID, strings.Join(t.Domains, ","), t.ConnectedAt.Format(time.RFC3339))
				}
				_ = tw.Flush()
				return nil
			},
		},
		&cobra.Command{
			Use:   "disconnect <tunnel-id>",
			Short: "Forcibly disconnect any active tunnel via gRPC",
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

func newAdminNodesCmd(serverURL *string) *cobra.Command {
	nodesCmd := &cobra.Command{
		Use:   "nodes",
		Short: "Inspect Tunnel Server nodes connected to the Controller over gRPC (admin only)",
	}

	nodesCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List connected Tunnel Server nodes",
		RunE: func(cmd *cobra.Command, args []string) error {
			cl, _, err := resolveClient(*serverURL)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			nodes, err := cl.AdminListNodes(ctx)
			if err != nil {
				return err
			}
			if len(nodes) == 0 {
				fmt.Println("No Tunnel Server nodes connected.")
				return nil
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "NODE ID\tTUNNEL PUBLIC URL\tCONNECTED AT")
			for _, n := range nodes {
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\n",
					n.NodeID, n.TunnelPublicURL, n.ConnectedAt.Format(time.RFC3339))
			}
			_ = tw.Flush()
			return nil
		},
	})

	return nodesCmd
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
				fmt.Println("Warning: this account does not have admin privileges. Add this GitHub username to FREETUNNEL_ADMIN_GITHUB_USERS or ask an admin to promote it.")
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
			fmt.Printf("Controller: %s\n", cl.ServerURL)
			fmt.Printf("User ID:    %s\n", user.ID)
			fmt.Printf("GitHub:     @%s (ID: %d)\n", user.GitHubLogin, user.GitHubID)
			fmt.Printf("Role:       %s\n", user.Role)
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
