package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/tuna2134/FreeTunnel/internal/client"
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
		serverURL string
		adminKey  string
	)

	rootCmd := &cobra.Command{
		Use:           "free-tunnel-admin",
		Version:       version,
		Short:         "FreeTunnel Admin CLI — manage administrators, GitHub users, domains, tunnels, and gRPC nodes using independent admin credentials",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	rootCmd.PersistentFlags().StringVar(&serverURL, "server", "", "FreeTunnel Controller URL (defaults to saved admin config or http://127.0.0.1:8000)")
	rootCmd.PersistentFlags().StringVar(&adminKey, "admin-key", "", "Master Admin Key (or FREETUNNEL_ADMIN_KEY env var)")

	rootCmd.AddCommand(
		newLoginCmd(&serverURL, &adminKey),
		newLogoutCmd(&serverURL, &adminKey),
		newWhoAmICmd(&serverURL, &adminKey),
		newAdminsCmd(&serverURL, &adminKey),
		newAdminUsersCmd(&serverURL, &adminKey),
		newAdminDomainsCmd(&serverURL, &adminKey),
		newAdminTunnelsCmd(&serverURL, &adminKey),
		newAdminNodesCmd(&serverURL, &adminKey),
	)

	return rootCmd
}

func resolveAdminClient(serverOverride, keyOverride string) (*client.Client, *client.AdminConfig, error) {
	cfg, err := client.LoadAdminConfig()
	if err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(serverOverride) != "" {
		cfg.ServerURL = strings.TrimSpace(serverOverride)
	}
	effectiveKey := cfg.AdminKey
	if strings.TrimSpace(keyOverride) != "" {
		effectiveKey = strings.TrimSpace(keyOverride)
	}
	cl := client.NewAdmin(cfg.ServerURL, effectiveKey, cfg.AdminToken)
	return cl, cfg, nil
}

func promptPassword(label string) (string, error) {
	fmt.Fprint(os.Stderr, label)
	if term.IsTerminal(int(os.Stdin.Fd())) {
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func newLoginCmd(serverURL, adminKey *string) *cobra.Command {
	var (
		username string
		password string
		ttl      time.Duration
	)

	cmd := &cobra.Command{
		Use:   "login",
		Short: "Authenticate as an independent FreeTunnel administrator (username + password, or --admin-key)",
		RunE: func(cmd *cobra.Command, args []string) error {
			cl, cfg, err := resolveAdminClient(*serverURL, *adminKey)
			if err != nil {
				return err
			}

			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			// Option A: Save & verify static master Admin Key.
			if strings.TrimSpace(*adminKey) != "" {
				principal, err := cl.AdminWhoAmI(ctx)
				if err != nil {
					return fmt.Errorf("admin key verification failed: %w", err)
				}
				cfg.ServerURL = cl.ServerURL
				cfg.AdminKey = strings.TrimSpace(*adminKey)
				cfg.AdminToken = ""
				cfg.Username = principal.Username
				if err := client.SaveAdminConfig(cfg); err != nil {
					return err
				}
				fmt.Printf("Authenticated via Admin Key against %s.\n", cfg.ServerURL)
				return nil
			}

			// Option B: Username + password login.
			if strings.TrimSpace(username) == "" {
				username = "admin"
			}
			if password == "" {
				password, err = promptPassword(fmt.Sprintf("Password for admin %q: ", username))
				if err != nil {
					return err
				}
			}

			res, err := cl.AdminLogin(ctx, username, password, ttl)
			if err != nil {
				return err
			}
			cfg.ServerURL = cl.ServerURL
			cfg.AdminKey = ""
			cfg.AdminToken = res.Token
			cfg.Username = res.Admin.Username
			if err := client.SaveAdminConfig(cfg); err != nil {
				return err
			}
			fmt.Printf("Logged in as admin %q (expires=%s).\n", cfg.Username, res.ExpiresAt.Format(time.RFC3339))
			return nil
		},
	}

	cmd.Flags().StringVarP(&username, "username", "u", "admin", "Administrator username")
	cmd.Flags().StringVarP(&password, "password", "p", "", "Administrator password (prompted securely if omitted)")
	cmd.Flags().DurationVar(&ttl, "ttl", 0, "Admin session lifetime (default: 24h)")
	return cmd
}

func newLogoutCmd(serverURL, adminKey *string) *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Revoke local admin session token and clear saved admin credentials",
		RunE: func(cmd *cobra.Command, args []string) error {
			cl, cfg, err := resolveAdminClient(*serverURL, *adminKey)
			if err != nil {
				return err
			}
			if cfg.AdminToken != "" {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				_ = cl.AdminLogout(ctx)
			}
			cfg.AdminKey = ""
			cfg.AdminToken = ""
			cfg.Username = ""
			if err := client.SaveAdminConfig(cfg); err != nil {
				return err
			}
			fmt.Println("Admin credentials cleared.")
			return nil
		},
	}
}

func newWhoAmICmd(serverURL, adminKey *string) *cobra.Command {
	return &cobra.Command{
		Use:   "whoami",
		Short: "Show current authenticated administrator principal",
		RunE: func(cmd *cobra.Command, args []string) error {
			cl, _, err := resolveAdminClient(*serverURL, *adminKey)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			p, err := cl.AdminWhoAmI(ctx)
			if err != nil {
				return err
			}
			fmt.Printf("Controller:  %s\n", cl.ServerURL)
			fmt.Printf("Admin:       %s\n", p.Username)
			fmt.Printf("Auth Method: %s\n", p.AuthMethod)
			if p.ExpiresAt != nil {
				fmt.Printf("Expires At:  %s\n", p.ExpiresAt.Format(time.RFC3339))
			}
			return nil
		},
	}
}

func newAdminsCmd(serverURL, adminKey *string) *cobra.Command {
	adminsCmd := &cobra.Command{
		Use:   "admins",
		Short: "Manage independent administrator accounts (username + password)",
	}

	var createPassword string
	createCmd := &cobra.Command{
		Use:   "create <username>",
		Short: "Create a new administrator account",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cl, _, err := resolveAdminClient(*serverURL, *adminKey)
			if err != nil {
				return err
			}
			pw := createPassword
			if pw == "" {
				pw, err = promptPassword(fmt.Sprintf("New password for admin %q (min 8 chars): ", args[0]))
				if err != nil {
					return err
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			a, err := cl.AdminCreateAdmin(ctx, args[0], pw)
			if err != nil {
				return err
			}
			fmt.Printf("Created admin account %q.\n", a.Username)
			return nil
		},
	}
	createCmd.Flags().StringVarP(&createPassword, "password", "p", "", "Password for the new admin (prompted if omitted)")

	var newPassword string
	setPwCmd := &cobra.Command{
		Use:   "set-password <username>",
		Short: "Change an administrator's password (revokes their existing sessions)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cl, _, err := resolveAdminClient(*serverURL, *adminKey)
			if err != nil {
				return err
			}
			pw := newPassword
			if pw == "" {
				pw, err = promptPassword(fmt.Sprintf("New password for admin %q (min 8 chars): ", args[0]))
				if err != nil {
					return err
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if err := cl.AdminUpdatePassword(ctx, args[0], pw); err != nil {
				return err
			}
			fmt.Printf("Updated password for admin %q.\n", args[0])
			return nil
		},
	}
	setPwCmd.Flags().StringVarP(&newPassword, "password", "p", "", "New password (prompted if omitted)")

	adminsCmd.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List all administrator accounts",
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveAdminClient(*serverURL, *adminKey)
				if err != nil {
					return err
				}
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				list, err := cl.AdminListAdmins(ctx)
				if err != nil {
					return err
				}
				if len(list) == 0 {
					fmt.Println("No password-based admin accounts registered (using admin key only).")
					return nil
				}
				tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
				_, _ = fmt.Fprintln(tw, "USERNAME\tCREATED AT\tUPDATED AT")
				for _, a := range list {
					_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\n",
						a.Username, a.CreatedAt.Format(time.RFC3339), a.UpdatedAt.Format(time.RFC3339))
				}
				_ = tw.Flush()
				return nil
			},
		},
		createCmd,
		setPwCmd,
		&cobra.Command{
			Use:   "delete <username>",
			Short: "Delete an administrator account",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveAdminClient(*serverURL, *adminKey)
				if err != nil {
					return err
				}
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				if err := cl.AdminDeleteAdmin(ctx, args[0]); err != nil {
					return err
				}
				fmt.Printf("Deleted admin account %q.\n", args[0])
				return nil
			},
		},
	)

	return adminsCmd
}

func newAdminUsersCmd(serverURL, adminKey *string) *cobra.Command {
	usersCmd := &cobra.Command{
		Use:   "users",
		Short: "Inspect and disable/enable GitHub end-user accounts",
	}

	usersCmd.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List all registered GitHub users",
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveAdminClient(*serverURL, *adminKey)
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
				_, _ = fmt.Fprintln(tw, "ID\tGITHUB\tSTATUS\tCREATED AT")
				for _, u := range users {
					status := "active"
					if u.Disabled {
						status = "disabled"
					}
					_, _ = fmt.Fprintf(tw, "%s\t@%s\t%s\t%s\n",
						u.ID, u.GitHubLogin, status, u.CreatedAt.Format(time.RFC3339))
				}
				_ = tw.Flush()
				return nil
			},
		},
		&cobra.Command{
			Use:   "disable <user-id>",
			Short: "Disable a GitHub user account, revoking all tokens and disconnecting active tunnels",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveAdminClient(*serverURL, *adminKey)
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
			Short: "Re-enable a previously disabled GitHub user account",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveAdminClient(*serverURL, *adminKey)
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

func newAdminDomainsCmd(serverURL, adminKey *string) *cobra.Command {
	domainsCmd := &cobra.Command{
		Use:   "domains",
		Short: "Inspect and manage all verified domains across all users",
	}

	domainsCmd.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List all verified domains across all users",
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveAdminClient(*serverURL, *adminKey)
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
				cl, _, err := resolveAdminClient(*serverURL, *adminKey)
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

func newAdminTunnelsCmd(serverURL, adminKey *string) *cobra.Command {
	tunnelsCmd := &cobra.Command{
		Use:   "tunnels",
		Short: "Inspect and forcibly disconnect any active tunnel across all nodes",
	}

	tunnelsCmd.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List all active tunnels across all users and Tunnel Server nodes",
			RunE: func(cmd *cobra.Command, args []string) error {
				cl, _, err := resolveAdminClient(*serverURL, *adminKey)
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
				cl, _, err := resolveAdminClient(*serverURL, *adminKey)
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

func newAdminNodesCmd(serverURL, adminKey *string) *cobra.Command {
	nodesCmd := &cobra.Command{
		Use:   "nodes",
		Short: "Inspect Tunnel Server nodes connected to the Controller over gRPC",
	}

	nodesCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List connected Tunnel Server nodes",
		RunE: func(cmd *cobra.Command, args []string) error {
			cl, _, err := resolveAdminClient(*serverURL, *adminKey)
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
			_, _ = fmt.Fprintln(tw, "NODE ID\tHTTP URL\tGRPC ADDR\tCNAME DOMAIN\tTUNNELS\tLAST HEARTBEAT")
			for _, n := range nodes {
				hb := "-"
				if !n.LastHeartbeatAt.IsZero() {
					hb = n.LastHeartbeatAt.Format(time.RFC3339)
				}
				cname := n.CNAMEDomain
				if cname == "" {
					cname = "-"
				}
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\n",
					n.NodeID, n.TunnelPublicURL, n.GRPCAdvertiseAddr, cname, n.ActiveTunnels, hb)
			}
			_ = tw.Flush()
			return nil
		},
	})

	return nodesCmd
}
