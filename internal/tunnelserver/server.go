package tunnelserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	controlv1 "github.com/tuna2134/FreeTunnel/gen/control/v1"
	"github.com/tuna2134/FreeTunnel/internal/api"
	"github.com/tuna2134/FreeTunnel/internal/controller"
	"github.com/tuna2134/FreeTunnel/internal/tunnel"
)

// Config configures a FreeTunnel Data-Plane Tunnel Server node.
type Config struct {
	// NodeID uniquely identifies this Tunnel Server node to the Controller.
	NodeID string
	// TunnelPublicURL is advertised to the Controller so clients know where to open yamux tunnels.
	TunnelPublicURL string
	// ControllerGRPCAddr is the gRPC address of the Controller (e.g. "controller:50051").
	ControllerGRPCAddr string
	// InternalToken is the optional shared secret sent via gRPC metadata x-internal-token.
	InternalToken string
	Logger        *log.Logger
}

// Server is the Data-Plane Tunnel Server.
// It terminates client yamux connections and serves public HTTP/HTTPS traffic, delegating
// authentication, domain verification, and cluster state management to the Controller over gRPC.
type Server struct {
	cfg      Config
	conn     *grpc.ClientConn
	ctrl     controlv1.ControlServiceClient
	registry *Registry
	logger   *log.Logger
	mux      *http.ServeMux
	proxy    *ProxyHandler

	eventMu sync.Mutex
	eventCh chan *controlv1.NodeEvent
}

// DialAndNew establishes a gRPC client connection to the Controller and constructs a Tunnel Server.
func DialAndNew(cfg Config) (*Server, error) {
	if strings.TrimSpace(cfg.ControllerGRPCAddr) == "" {
		return nil, fmt.Errorf("controller gRPC address is required")
	}
	conn, err := grpc.NewClient(
		cfg.ControllerGRPCAddr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		return nil, fmt.Errorf("create controller gRPC client: %w", err)
	}
	return New(cfg, conn), nil
}

// New constructs a Tunnel Server backed by an existing gRPC ClientConn.
func New(cfg Config, conn *grpc.ClientConn) *Server {
	if cfg.NodeID == "" {
		cfg.NodeID = "edge-1"
	}
	if cfg.Logger == nil {
		cfg.Logger = log.Default()
	}
	reg := NewRegistry(cfg.NodeID)
	s := &Server{
		cfg:      cfg,
		conn:     conn,
		ctrl:     controlv1.NewControlServiceClient(conn),
		registry: reg,
		logger:   cfg.Logger,
		mux:      http.NewServeMux(),
		proxy: &ProxyHandler{
			Registry: reg,
			Logger:   cfg.Logger,
		},
		eventCh: make(chan *controlv1.NodeEvent, 128),
	}
	s.registerRoutes()
	return s
}

// Close closes the gRPC connection to the Controller.
func (s *Server) Close() error {
	if s.conn != nil {
		return s.conn.Close()
	}
	return nil
}

// TunnelHandler returns the HTTP handler for client tunnel upgrade requests (/api/v1/tunnel/connect, /healthz).
func (s *Server) TunnelHandler() http.Handler {
	return s.mux
}

// ProxyHandler returns the HTTP handler for public incoming HTTP/HTTPS traffic.
func (s *Server) ProxyHandler() http.Handler {
	return s.proxy
}

// Registry returns the node-local tunnel registry.
func (s *Server) Registry() *Registry {
	return s.registry
}

// CheckDomainVerified queries the Controller over gRPC (used by autocert HostPolicy).
func (s *Server) CheckDomainVerified(ctx context.Context, domain string) (bool, error) {
	rpcCtx, cancel := context.WithTimeout(s.withInternalAuth(ctx), 5*time.Second)
	defer cancel()
	resp, err := s.ctrl.CheckDomainVerified(rpcCtx, &controlv1.CheckDomainVerifiedRequest{
		Domain: domain,
	})
	if err != nil {
		return false, err
	}
	return resp.GetVerified(), nil
}

// RunNodeChannel maintains the persistent bidirectional gRPC stream to the Controller,
// automatically reconnecting on transient failures until ctx is cancelled.
func (s *Server) RunNodeChannel(ctx context.Context) error {
	backoff := 500 * time.Millisecond
	for {
		err := s.runSingleNodeChannel(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			s.logger.Printf("controller gRPC NodeChannel dropped (%v); reconnecting in %s...", err, backoff)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < 5*time.Second {
			backoff *= 2
		}
	}
}

func (s *Server) runSingleNodeChannel(ctx context.Context) error {
	streamCtx, cancel := context.WithCancel(s.withInternalAuth(ctx))
	defer cancel()

	stream, err := s.ctrl.NodeChannel(streamCtx)
	if err != nil {
		return err
	}

	// 1. Register this Tunnel Server node with the Controller.
	if err := stream.Send(&controlv1.NodeEvent{
		Event: &controlv1.NodeEvent_Hello{
			Hello: &controlv1.NodeHello{
				NodeId:          s.cfg.NodeID,
				TunnelPublicUrl: s.cfg.TunnelPublicURL,
			},
		},
	}); err != nil {
		return err
	}

	// 2. Re-sync any tunnels that are already live on this node (in case Controller restarted).
	for _, info := range s.registry.Snapshot() {
		if err := stream.Send(&controlv1.NodeEvent{
			Event: &controlv1.NodeEvent_TunnelConnected{
				TunnelConnected: &controlv1.TunnelConnected{
					TunnelId:        info.ID,
					NodeId:          s.cfg.NodeID,
					UserId:          info.UserID,
					GithubLogin:     info.GitHubLogin,
					Domains:         info.Domains,
					ConnectedAtUnix: info.ConnectedAt.Unix(),
				},
			},
		}); err != nil {
			return err
		}
	}

	s.logger.Printf("connected to controller gRPC NodeChannel (%s) as node=%s", s.cfg.ControllerGRPCAddr, s.cfg.NodeID)

	sendErrCh := make(chan error, 1)
	go func() {
		for {
			select {
			case <-streamCtx.Done():
				sendErrCh <- streamCtx.Err()
				return
			case ev := <-s.eventCh:
				if err := stream.Send(ev); err != nil {
					sendErrCh <- err
					return
				}
			}
		}
	}()

	recvErrCh := make(chan error, 1)
	go func() {
		for {
			cmd, err := stream.Recv()
			if err != nil {
				recvErrCh <- err
				return
			}
			s.handleControllerCommand(cmd)
		}
	}()

	select {
	case err := <-recvErrCh:
		if errors.Is(err, io.EOF) {
			return errors.New("stream closed by controller")
		}
		return err
	case err := <-sendErrCh:
		return err
	}
}

func (s *Server) handleControllerCommand(cmd *controlv1.ControllerCommand) {
	switch c := cmd.Command.(type) {
	case *controlv1.ControllerCommand_DisconnectTunnel:
		tid := c.DisconnectTunnel.GetTunnelId()
		if s.registry.DisconnectTunnel(tid) {
			s.logger.Printf("disconnected tunnel %s per controller command", tid)
		}
	case *controlv1.ControllerCommand_DisconnectUser:
		uid := c.DisconnectUser.GetUserId()
		n := s.registry.DisconnectUser(uid)
		s.logger.Printf("disconnected %d tunnel(s) for user %s per controller command", n, uid)
	case *controlv1.ControllerCommand_RemoveDomain:
		d := c.RemoveDomain.GetDomain()
		s.registry.RemoveDomain(d)
		s.logger.Printf("detached domain %s per controller command", d)
	}
}

func (s *Server) emitEvent(ev *controlv1.NodeEvent) {
	select {
	case s.eventCh <- ev:
	default:
		s.logger.Printf("warning: node event channel full, dropping event")
	}
}

func (s *Server) withInternalAuth(ctx context.Context) context.Context {
	if s.cfg.InternalToken == "" {
		return ctx
	}
	return metadata.AppendToOutgoingContext(ctx, controller.InternalTokenHeader, s.cfg.InternalToken)
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("/healthz", s.handleHealthz)
	s.mux.HandleFunc("/api/v1/tunnel/connect", s.handleTunnelConnect)
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":    "ok",
		"component": "tunnel-server",
		"node_id":   s.cfg.NodeID,
	})
}

func (s *Server) handleTunnelConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	rawToken := extractBearerToken(r.Header.Get("Authorization"))
	if rawToken == "" {
		writeError(w, http.StatusUnauthorized, "missing or invalid Authorization bearer token")
		return
	}

	rawDomains := strings.Split(r.Header.Get(tunnel.HeaderDomains), ",")
	domains := make([]string, 0, len(rawDomains))
	for _, d := range rawDomains {
		if trimmed := strings.TrimSpace(d); trimmed != "" {
			domains = append(domains, trimmed)
		}
	}
	if len(domains) == 0 {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("missing %s header", tunnel.HeaderDomains))
		return
	}

	// Ask the Controller over gRPC to authenticate the user and verify CNAME domain ownership.
	rpcCtx, cancel := context.WithTimeout(s.withInternalAuth(r.Context()), 15*time.Second)
	authResp, err := s.ctrl.AuthorizeTunnel(rpcCtx, &controlv1.AuthorizeTunnelRequest{
		BearerToken: rawToken,
		Domains:     domains,
	})
	cancel()
	if err != nil {
		s.logger.Printf("controller AuthorizeTunnel gRPC error: %v", err)
		writeError(w, http.StatusBadGateway, "controller unavailable")
		return
	}

	if !authResp.GetAllowed() {
		statusCode := int(authResp.GetHttpStatus())
		if statusCode == 0 {
			statusCode = http.StatusForbidden
		}
		if len(authResp.GetUnverifiedDomains()) > 0 {
			unverified := make([]api.DomainVerificationStatus, 0, len(authResp.GetUnverifiedDomains()))
			for _, u := range authResp.GetUnverifiedDomains() {
				unverified = append(unverified, api.DomainVerificationStatus{
					Domain:          u.GetDomain(),
					Verified:        u.GetVerified(),
					AlreadyVerified: u.GetAlreadyVerified(),
					Conflict:        u.GetConflict(),
					CNAMEHost:       u.GetCnameHost(),
					CNAMETarget:     u.GetCnameTarget(),
					ObservedCNAME:   u.GetObservedCname(),
					Message:         u.GetMessage(),
				})
			}
			writeJSON(w, statusCode, map[string]any{
				"error":              authResp.GetErrorMessage(),
				"unverified_domains": unverified,
			})
			return
		}
		writeError(w, statusCode, authResp.GetErrorMessage())
		return
	}

	if !strings.EqualFold(r.Header.Get("Upgrade"), tunnel.UpgradeProtocol) {
		writeError(w, http.StatusUpgradeRequired, fmt.Sprintf("expected Upgrade: %s", tunnel.UpgradeProtocol))
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		writeError(w, http.StatusInternalServerError, "server does not support connection hijacking")
		return
	}

	conn, rw, err := hijacker.Hijack()
	if err != nil {
		s.logger.Printf("hijack failed: %v", err)
		return
	}

	resp := fmt.Sprintf("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", tunnel.UpgradeProtocol)
	if _, err := rw.WriteString(resp); err != nil {
		_ = conn.Close()
		return
	}
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		return
	}

	bconn := tunnel.NewBufferedConn(conn, rw.Reader)
	ymCfg := yamux.DefaultConfig()
	ymCfg.EnableKeepAlive = true
	ymCfg.KeepAliveInterval = 20 * time.Second
	ymCfg.LogOutput = io.Discard

	session, err := yamux.Client(bconn, ymCfg)
	if err != nil {
		s.logger.Printf("yamux init failed: %v", err)
		_ = conn.Close()
		return
	}

	active := s.registry.Register(authResp.GetUserId(), authResp.GetGithubLogin(), authResp.GetDomains(), session)
	s.logger.Printf("tunnel connected on node=%s: user=@%s role=%s domains=%v id=%s",
		s.cfg.NodeID, authResp.GetGithubLogin(), authResp.GetRole(), authResp.GetDomains(), active.ID)

	s.emitEvent(&controlv1.NodeEvent{
		Event: &controlv1.NodeEvent_TunnelConnected{
			TunnelConnected: &controlv1.TunnelConnected{
				TunnelId:        active.ID,
				NodeId:          s.cfg.NodeID,
				UserId:          active.UserID,
				GithubLogin:     active.GitHubLogin,
				Domains:         active.Domains,
				ConnectedAtUnix: active.ConnectedAt.Unix(),
			},
		},
	})

	<-session.CloseChan()
	s.registry.Unregister(active)
	s.emitEvent(&controlv1.NodeEvent{
		Event: &controlv1.NodeEvent_TunnelDisconnected{
			TunnelDisconnected: &controlv1.TunnelDisconnected{
				TunnelId: active.ID,
				NodeId:   s.cfg.NodeID,
			},
		},
	})
	s.logger.Printf("tunnel disconnected on node=%s: user=@%s domains=%v id=%s",
		s.cfg.NodeID, active.GitHubLogin, active.Domains, active.ID)
}

func extractBearerToken(header string) string {
	h := strings.TrimSpace(header)
	if !strings.HasPrefix(strings.ToLower(h), "bearer ") {
		return ""
	}
	return strings.TrimSpace(h[len("bearer "):])
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{"error": message})
}
