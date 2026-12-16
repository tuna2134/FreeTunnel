package main

import (
	"context"
	"crypto/tls"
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

	"github.com/tuna2134/FreeTunnel/internal/tunnelserver"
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
		nodeID             string
		controllerGRPCAddr string
		internalToken      string
		httpAddr           string
		grpcAddr           string
		grpcAdvertiseAddr  string
		tunnelPublicURL    string
		cnameDomain        string
		publicHTTPAddr     string
		publicHTTPSAddr    string
		autoCert           bool
		autoCertDir        string
		autoCertEmail      string
		selfSigned         bool
		tlsCert            string
		tlsKey             string
	)

	cmd := &cobra.Command{
		Use:           "free-tunnel-server",
		Version:       version,
		Short:         "FreeTunnel Tunnel Server (Data Plane) — HTTP :8000 + gRPC :50051 (+ optional public :80/:443) for multi-server clusters",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if nodeID == "" {
				if env := os.Getenv("FREETUNNEL_NODE_ID"); env != "" {
					nodeID = env
				} else if host, err := os.Hostname(); err == nil && host != "" {
					nodeID = host
				} else {
					nodeID = "edge-1"
				}
			}
			if controllerGRPCAddr == "" {
				if env := os.Getenv("FREETUNNEL_CONTROLLER_GRPC"); env != "" {
					controllerGRPCAddr = env
				} else {
					controllerGRPCAddr = "127.0.0.1:50051"
				}
			}
			if internalToken == "" {
				internalToken = os.Getenv("FREETUNNEL_INTERNAL_TOKEN")
			}
			if tunnelPublicURL == "" {
				tunnelPublicURL = os.Getenv("FREETUNNEL_TUNNEL_PUBLIC_URL")
			}
			if cnameDomain == "" {
				cnameDomain = os.Getenv("FREETUNNEL_CNAME_DOMAIN")
			}
			if grpcAdvertiseAddr == "" {
				if env := os.Getenv("FREETUNNEL_GRPC_ADVERTISE_ADDR"); env != "" {
					grpcAdvertiseAddr = env
				} else if host, port, err := net.SplitHostPort(grpcAddr); err == nil && host != "" {
					grpcAdvertiseAddr = net.JoinHostPort(host, port)
				} else if _, port, err := net.SplitHostPort(grpcAddr); err == nil {
					grpcAdvertiseAddr = net.JoinHostPort(nodeID, port)
				}
			}
			if publicHTTPAddr == "" {
				publicHTTPAddr = os.Getenv("FREETUNNEL_PUBLIC_HTTP_ADDR")
			}
			if publicHTTPSAddr == "" {
				publicHTTPSAddr = os.Getenv("FREETUNNEL_PUBLIC_HTTPS_ADDR")
			}

			logger := log.New(os.Stdout, fmt.Sprintf("[tunnel-server:%s] ", nodeID), log.LstdFlags)

			tsrv, err := tunnelserver.DialAndNew(tunnelserver.Config{
				NodeID:             nodeID,
				TunnelPublicURL:    tunnelPublicURL,
				GRPCAdvertiseAddr:  grpcAdvertiseAddr,
				CNAMEDomain:        cnameDomain,
				ControllerGRPCAddr: controllerGRPCAddr,
				InternalToken:      internalToken,
				Logger:             logger,
			})
			if err != nil {
				return err
			}
			defer tsrv.Close()

			var (
				tlsCfg          *tls.Config
				acmeHTTPHandler http.Handler
			)
			if publicHTTPSAddr != "" {
				tlsCfg, acmeHTTPHandler, err = tunnelserver.BuildTLSConfig(tunnelserver.TLSOptions{
					AutoCert:     autoCert,
					AutoCertDir:  autoCertDir,
					AutoCertMail: autoCertEmail,
					CertFile:     tlsCert,
					KeyFile:      tlsKey,
					SelfSigned:   selfSigned,
				}, tsrv.CheckDomainVerified)
				if err != nil {
					return err
				}
			}

			grpcListener, err := net.Listen("tcp", grpcAddr)
			if err != nil {
				return fmt.Errorf("listen EdgeService gRPC %s: %w", grpcAddr, err)
			}
			grpcSrv := tsrv.NewGRPCServer()

			mainHTTP := &http.Server{
				Addr:              httpAddr,
				Handler:           tsrv.HTTPHandler(),
				ReadHeaderTimeout: 15 * time.Second,
			}

			var publicHTTP *http.Server
			if publicHTTPAddr != "" && publicHTTPAddr != httpAddr {
				var pubHandler http.Handler = tsrv.ProxyHandler()
				if acmeHTTPHandler != nil {
					baseProxy := pubHandler
					pubHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
							acmeHTTPHandler.ServeHTTP(w, r)
							return
						}
						baseProxy.ServeHTTP(w, r)
					})
				}
				publicHTTP = &http.Server{
					Addr:              publicHTTPAddr,
					Handler:           pubHandler,
					ReadHeaderTimeout: 15 * time.Second,
				}
			} else if acmeHTTPHandler != nil {
				// If no separate port 80 listener is configured, still serve ACME HTTP-01 on mainHTTP.
				baseMain := mainHTTP.Handler
				mainHTTP.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
						acmeHTTPHandler.ServeHTTP(w, r)
						return
					}
					baseMain.ServeHTTP(w, r)
				})
			}

			var publicHTTPS *http.Server
			if publicHTTPSAddr != "" {
				publicHTTPS = &http.Server{
					Addr:              publicHTTPSAddr,
					Handler:           tsrv.ProxyHandler(),
					TLSConfig:         tlsCfg,
					ReadHeaderTimeout: 15 * time.Second,
				}
			}

			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			go func() {
				_ = tsrv.RunNodeChannel(ctx)
			}()

			errCh := make(chan error, 4)
			go func() {
				logger.Printf("gRPC EdgeService listening on %s (advertise=%s)", grpcAddr, grpcAdvertiseAddr)
				if err := grpcSrv.Serve(grpcListener); err != nil {
					errCh <- fmt.Errorf("edge gRPC server: %w", err)
				}
			}()
			go func() {
				logger.Printf("HTTP server (tunnel connect + health + proxy) listening on %s (controller_grpc=%s)", httpAddr, controllerGRPCAddr)
				if err := mainHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
					errCh <- fmt.Errorf("main HTTP server: %w", err)
				}
			}()
			if publicHTTP != nil {
				go func() {
					logger.Printf("public HTTP proxy listening on %s", publicHTTPAddr)
					if err := publicHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
						errCh <- fmt.Errorf("public HTTP server: %w", err)
					}
				}()
			}
			if publicHTTPS != nil {
				go func() {
					logger.Printf("public HTTPS proxy listening on %s", publicHTTPSAddr)
					if err := publicHTTPS.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
						errCh <- fmt.Errorf("public HTTPS server: %w", err)
					}
				}()
			}

			select {
			case err := <-errCh:
				return err
			case <-ctx.Done():
				logger.Printf("shutting down tunnel-server...")
			}

			grpcSrv.GracefulStop()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = mainHTTP.Shutdown(shutdownCtx)
			if publicHTTP != nil {
				_ = publicHTTP.Shutdown(shutdownCtx)
			}
			if publicHTTPS != nil {
				_ = publicHTTPS.Shutdown(shutdownCtx)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&nodeID, "node-id", "", "Unique identifier for this Tunnel Server node (or FREETUNNEL_NODE_ID)")
	cmd.Flags().StringVar(&controllerGRPCAddr, "controller-grpc", "", "Controller gRPC address (default: 127.0.0.1:50051 or FREETUNNEL_CONTROLLER_GRPC)")
	cmd.Flags().StringVar(&internalToken, "internal-token", "", "Shared secret for Controller & peer Tunnel Server gRPC auth (or FREETUNNEL_INTERNAL_TOKEN)")
	cmd.Flags().StringVar(&httpAddr, "http-addr", ":8000", "Main HTTP listen address for tunnel connect, healthz, and HTTP proxy (port 8000)")
	cmd.Flags().StringVar(&grpcAddr, "grpc-addr", ":50051", "Internal gRPC EdgeService listen address for cross-node forwarding")
	cmd.Flags().StringVar(&grpcAdvertiseAddr, "grpc-advertise-addr", "", "Reachable host:port of this node's gRPC EdgeService for peer Tunnel Server VMs (or FREETUNNEL_GRPC_ADVERTISE_ADDR)")
	cmd.Flags().StringVar(&tunnelPublicURL, "tunnel-public-url", "", "Externally reachable URL of this Tunnel Server advertised to Controller (or FREETUNNEL_TUNNEL_PUBLIC_URL)")
	cmd.Flags().StringVar(&cnameDomain, "cname-domain", "", "Public domain that users point their CNAME records to (or FREETUNNEL_CNAME_DOMAIN)")
	cmd.Flags().StringVar(&publicHTTPAddr, "public-http-addr", "", "Optional public HTTP proxy listen address (e.g. :80 or FREETUNNEL_PUBLIC_HTTP_ADDR)")
	cmd.Flags().StringVar(&publicHTTPSAddr, "public-https-addr", "", "Optional public HTTPS proxy listen address (e.g. :443 or FREETUNNEL_PUBLIC_HTTPS_ADDR)")
	cmd.Flags().BoolVar(&autoCert, "autocert", false, "Enable automatic Let's Encrypt TLS certificates on --public-https-addr (verified via Controller gRPC)")
	cmd.Flags().StringVar(&autoCertDir, "autocert-dir", "./freetunnel-certs", "Directory to cache Let's Encrypt certificates")
	cmd.Flags().StringVar(&autoCertEmail, "autocert-email", "", "Contact email for Let's Encrypt ACME registration")
	cmd.Flags().BoolVar(&selfSigned, "self-signed", false, "Generate dynamic self-signed TLS certificates on --public-https-addr")
	cmd.Flags().StringVar(&tlsCert, "tls-cert", "", "Path to custom TLS certificate file")
	cmd.Flags().StringVar(&tlsKey, "tls-key", "", "Path to custom TLS private key file")

	return cmd
}
