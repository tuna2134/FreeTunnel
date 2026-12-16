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
	// TunnelPublicURL is advertised to the Controller so clients know where to open yamux tunnels (port 8000 / LB URL).
	TunnelPublicURL string
	// GRPCAdvertiseAddr is the internal host:port where peer Tunnel Servers can reach this node's EdgeService gRPC port.
	GRPCAdvertiseAddr string
	// CNAMEDomain is the public hostname users point their domain's CNAME record to (configured via FREETUNNEL_CNAME_DOMAIN).
	CNAMEDomain string
	// ControllerGRPCAddr is the gRPC address of the Controller (e.g. "controller:50051").
	ControllerGRPCAddr string
	// InternalToken is the optional shared secret sent via gRPC metadata x-internal-token.
	InternalToken string
	// HeartbeatInterval controls how often this node sends NodeHeartbeat events to the Controller (default 10s).
	HeartbeatInterval time.Duration
	Logger            *log.Logger
}

// Server is a FreeTunnel Data-Plane Tunnel Server node.
// It exposes HTTP on port 8000 (tunnel upgrades + health + HTTP proxy), optional public HTTP/HTTPS on 80/443,
// and internal gRPC EdgeService on port 50051 for cross-node tunnel forwarding.
type Server struct {
	cfg      Config
	conn     *grpc.ClientConn
	ctrl     controlv1.ControlServiceClient
	registry *Registry
	routes   *RouteTable
	peers    *PeerPool
	logger   *log.Logger
	proxy    *ProxyHandler
	eventCh  chan *controlv1.NodeEvent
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
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 10 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = log.Default()
	}

	reg := NewRegistry(cfg.NodeID)
	rt := newRouteTable()
	peers := newPeerPool(cfg.InternalToken)

	s := &Server{
		cfg:      cfg,
		conn:     conn,
		ctrl:     controlv1.NewControlServiceClient(conn),
		registry: reg,
		routes:   rt,
		peers:    peers,
		logger:   cfg.Logger,
		eventCh:  make(chan *controlv1.NodeEvent, 256),
	}
	s.proxy = &ProxyHandler{
		NodeID:       cfg.NodeID,
		Registry:     reg,
		Peers:        peers,
		ResolveRoute: s.resolveClusterRoute,
		Logger:       cfg.Logger,
	}
	return s
}

// Close closes the gRPC connections to the Controller and any peer Tunnel Server nodes.
func (s *Server) Close() error {
	if s.peers != nil {
		s.peers.Close()
	}
	if s.conn != nil {
		return s.conn.Close()
	}
	return nil
}

// HTTPHandler returns the unified HTTP handler for port 8000 (handles tunnel upgrades on
// /api/v1/tunnel/connect, /healthz when Host is not an active tunnel, and public HTTP reverse proxy).
func (s *Server) HTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/tunnel/connect" {
			s.handleTunnelConnect(w, r)
			return
		}
		if r.URL.Path == "/healthz" {
			domain := extractHost(r.Host)
			if _, local := s.registry.Lookup(domain); !local {
				if _, remote := s.routes.Lookup(domain); !remote {
					s.handleHealthz(w, r)
					return
				}
			}
		}
		s.proxy.ServeHTTP(w, r)
	})
}

// PublicHTTPHandler returns the handler for public ports 80 and 443.
// In addition to reverse-proxying public HTTP(S) traffic, it also accepts authenticated
// `Upgrade: freetunnel` connections on /api/v1/tunnel/connect so end users behind restrictive
// firewalls (allowing only outbound 80/443) can run `free-tunnel up` over standard HTTPS/443.
func (s *Server) PublicHTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/tunnel/connect" && strings.EqualFold(r.Header.Get("Upgrade"), tunnel.UpgradeProtocol) {
			s.handleTunnelConnect(w, r)
			return
		}
		s.proxy.ServeHTTP(w, r)
	})
}

// ProxyHandler returns the pure public HTTP/HTTPS reverse proxy handler.
func (s *Server) ProxyHandler() http.Handler {
	return s.proxy
}

// Registry returns the node-local tunnel registry.
func (s *Server) Registry() *Registry {
	return s.registry
}

// CheckDomainVerified queries the Controller over gRPC.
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

// CheckTLSAllowedDomain checks whether autocert may issue a certificate for domain on this Tunnel Server:
// allows this node's own CNAMEDomain / TunnelPublicURL hostname as well as any user-verified domain in Controller bbolt.
func (s *Server) CheckTLSAllowedDomain(ctx context.Context, domain string) (bool, error) {
	d := extractHost(domain)
	if d != "" {
		if cname := extractHost(s.cfg.CNAMEDomain); cname != "" && d == cname {
			return true, nil
		}
		if s.cfg.TunnelPublicURL != "" {
			if raw := strings.TrimPrefix(strings.TrimPrefix(s.cfg.TunnelPublicURL, "https://"), "http://"); raw != "" {
				if idx := strings.IndexByte(raw, '/'); idx >= 0 {
					raw = raw[:idx]
				}
				if pubHost := extractHost(raw); pubHost != "" && d == pubHost {
					return true, nil
				}
			}
		}
	}
	return s.CheckDomainVerified(ctx, domain)
}

func (s *Server) resolveClusterRoute(ctx context.Context, domain string) (*controlv1.RouteEntry, bool) {
	if route, ok := s.routes.Lookup(domain); ok {
		return route, true
	}
	rpcCtx, cancel := context.WithTimeout(s.withInternalAuth(ctx), 3*time.Second)
	defer cancel()
	resp, err := s.ctrl.ResolveRoute(rpcCtx, &controlv1.ResolveRouteRequest{Domain: domain})
	if err != nil || !resp.GetFound() || resp.GetRoute() == nil {
		return nil, false
	}
	s.routes.Upsert(resp.GetRoute())
	return resp.GetRoute(), true
}

// RunNodeChannel maintains the persistent bidirectional gRPC stream to the Controller,
// sending heartbeats & tunnel events and applying cluster route & revocation commands.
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
				NodeId:            s.cfg.NodeID,
				TunnelPublicUrl:   s.cfg.TunnelPublicURL,
				GrpcAdvertiseAddr: s.cfg.GRPCAdvertiseAddr,
				CnameDomain:       s.cfg.CNAMEDomain,
			},
		},
	}); err != nil {
		return err
	}

	// 2. Re-sync any tunnels that are already live on this node (e.g., after Controller restart).
	for _, info := range s.registry.Snapshot() {
		if err := stream.Send(&controlv1.NodeEvent{
			Event: &controlv1.NodeEvent_TunnelConnected{
				TunnelConnected: &controlv1.TunnelConnected{
					TunnelId:        info.ID,
					NodeId:          s.cfg.NodeID,
					UserId:          info.UserID,
					GithubLogin:     info.GitHubLogin,
					TokenId:         info.TokenID,
					Domains:         info.Domains,
					ConnectedAtUnix: info.ConnectedAt.Unix(),
				},
			},
		}); err != nil {
			return err
		}
	}

	s.logger.Printf("connected to controller gRPC NodeChannel (%s) as node=%s (grpc_advertise=%s)",
		s.cfg.ControllerGRPCAddr, s.cfg.NodeID, s.cfg.GRPCAdvertiseAddr)

	sendErrCh := make(chan error, 1)
	go func() {
		hbTicker := time.NewTicker(s.cfg.HeartbeatInterval)
		defer hbTicker.Stop()
		for {
			select {
			case <-streamCtx.Done():
				sendErrCh <- streamCtx.Err()
				return
			case <-hbTicker.C:
				if err := stream.Send(&controlv1.NodeEvent{
					Event: &controlv1.NodeEvent_Heartbeat{
						Heartbeat: &controlv1.NodeHeartbeat{
							NodeId:        s.cfg.NodeID,
							ActiveTunnels: int32(s.registry.ActiveCount()),
							TimestampUnix: time.Now().UTC().Unix(),
						},
					},
				}); err != nil {
					sendErrCh <- err
					return
				}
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
	case *controlv1.ControllerCommand_DisconnectToken:
		tokID := c.DisconnectToken.GetTokenId()
		n := s.registry.DisconnectToken(tokID)
		if n > 0 {
			s.logger.Printf("disconnected %d tunnel(s) for revoked token %s per controller command", n, tokID)
		}
	case *controlv1.ControllerCommand_RemoveDomain:
		d := c.RemoveDomain.GetDomain()
		s.registry.RemoveDomain(d)
		s.logger.Printf("detached domain %s per controller command", d)
	case *controlv1.ControllerCommand_RouteSnapshot:
		s.routes.ReplaceAll(c.RouteSnapshot.GetRoutes())
	case *controlv1.ControllerCommand_RouteUpsert:
		s.routes.Upsert(c.RouteUpsert.GetRoute())
	case *controlv1.ControllerCommand_RouteDelete:
		s.routes.Delete(c.RouteDelete.GetDomain(), c.RouteDelete.GetTunnelId())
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

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"component":      "tunnel-server",
		"node_id":        s.cfg.NodeID,
		"active_tunnels": s.registry.ActiveCount(),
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

	// Ask the Controller over gRPC to authenticate the user token (with TTL) and verify CNAME ownership.
	rpcCtx, cancel := context.WithTimeout(s.withInternalAuth(r.Context()), 15*time.Second)
	authResp, err := s.ctrl.AuthorizeTunnel(rpcCtx, &controlv1.AuthorizeTunnelRequest{
		BearerToken: rawToken,
		Domains:     domains,
		NodeId:      s.cfg.NodeID,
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
					TXTHost:         u.GetTxtHost(),
					TXTValue:        u.GetTxtValue(),
					ObservedTXT:     u.GetObservedTxt(),
					CNAMEDomain:     u.GetCnameDomain(),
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

	var tokenExpiresAt time.Time
	if exp := authResp.GetTokenExpiresAtUnix(); exp > 0 {
		tokenExpiresAt = time.Unix(exp, 0).UTC()
	}

	active := s.registry.Register(
		authResp.GetUserId(),
		authResp.GetGithubLogin(),
		authResp.GetTokenId(),
		tokenExpiresAt,
		authResp.GetDomains(),
		session,
	)
	s.logger.Printf("tunnel connected on node=%s: user=@%s token=%s domains=%v id=%s",
		s.cfg.NodeID, authResp.GetGithubLogin(), authResp.GetTokenId(), authResp.GetDomains(), active.ID)

	// Automatically disconnect the tunnel if its authenticating user token expires while connected.
	var expiryTimer *time.Timer
	if !tokenExpiresAt.IsZero() {
		wait := time.Until(tokenExpiresAt)
		if wait <= 0 {
			_ = session.Close()
		} else {
			expiryTimer = time.AfterFunc(wait, func() {
				s.logger.Printf("disconnecting tunnel %s on node=%s: authenticating token %s expired",
					active.ID, s.cfg.NodeID, active.TokenID)
				s.registry.DisconnectTunnel(active.ID)
			})
		}
	}

	s.emitEvent(&controlv1.NodeEvent{
		Event: &controlv1.NodeEvent_TunnelConnected{
			TunnelConnected: &controlv1.TunnelConnected{
				TunnelId:           active.ID,
				NodeId:             s.cfg.NodeID,
				UserId:             active.UserID,
				GithubLogin:        active.GitHubLogin,
				TokenId:            active.TokenID,
				TokenExpiresAtUnix: authResp.GetTokenExpiresAtUnix(),
				Domains:            active.Domains,
				ConnectedAtUnix:    active.ConnectedAt.Unix(),
			},
		},
	})

	<-session.CloseChan()
	if expiryTimer != nil {
		expiryTimer.Stop()
	}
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
