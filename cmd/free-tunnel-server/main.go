package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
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
		tunnelAddr         string
		tunnelPublicURL    string
		httpAddr           string
		httpsAddr          string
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
		Short:         "FreeTunnel Tunnel Server (Data Plane) — connects to Controller via gRPC, terminates yamux tunnels, and proxies HTTP/HTTPS",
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

			logger := log.New(os.Stdout, fmt.Sprintf("[tunnel-server:%s] ", nodeID), log.LstdFlags)

			tsrv, err := tunnelserver.DialAndNew(tunnelserver.Config{
				NodeID:             nodeID,
				TunnelPublicURL:    tunnelPublicURL,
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
			if httpsAddr != "" {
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

			tunnelHTTP := &http.Server{
				Addr:              tunnelAddr,
				Handler:           tsrv.TunnelHandler(),
				ReadHeaderTimeout: 15 * time.Second,
			}

			var publicHandler http.Handler = tsrv.ProxyHandler()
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

			errCh := make(chan error, 3)
			go func() {
				logger.Printf("tunnel connect endpoint listening on %s (controller_grpc=%s)", tunnelAddr, controllerGRPCAddr)
				if err := tunnelHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
					errCh <- fmt.Errorf("tunnel connect server: %w", err)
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

			select {
			case err := <-errCh:
				return err
			case <-ctx.Done():
				logger.Printf("shutting down tunnel-server...")
			}

			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = tunnelHTTP.Shutdown(shutdownCtx)
			if httpAddr != "" {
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
	cmd.Flags().StringVar(&internalToken, "internal-token", "", "Shared secret for authenticating to Controller gRPC (or FREETUNNEL_INTERNAL_TOKEN)")
	cmd.Flags().StringVar(&tunnelAddr, "tunnel-addr", ":4041", "Listen address for client yamux tunnel upgrade connections")
	cmd.Flags().StringVar(&tunnelPublicURL, "tunnel-public-url", "", "Externally reachable URL of this tunnel endpoint advertised to Controller")
	cmd.Flags().StringVar(&httpAddr, "http-addr", ":8080", "Listen address for public HTTP proxy")
	cmd.Flags().StringVar(&httpsAddr, "https-addr", "", "Optional listen address for public HTTPS proxy")
	cmd.Flags().BoolVar(&autoCert, "autocert", false, "Enable automatic Let's Encrypt TLS certificates (verified via Controller gRPC)")
	cmd.Flags().StringVar(&autoCertDir, "autocert-dir", "./freetunnel-certs", "Directory to cache Let's Encrypt certificates")
	cmd.Flags().StringVar(&autoCertEmail, "autocert-email", "", "Contact email for Let's Encrypt ACME registration")
	cmd.Flags().BoolVar(&selfSigned, "self-signed", false, "Generate dynamic self-signed TLS certificates for HTTPS testing")
	cmd.Flags().StringVar(&tlsCert, "tls-cert", "", "Path to custom TLS certificate file")
	cmd.Flags().StringVar(&tlsKey, "tls-key", "", "Path to custom TLS private key file")

	return cmd
}
