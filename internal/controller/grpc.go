package controller

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	controlv1 "github.com/tuna2134/FreeTunnel/gen/control/v1"
	"github.com/tuna2134/FreeTunnel/internal/api"
	"github.com/tuna2134/FreeTunnel/internal/store"
	"github.com/tuna2134/FreeTunnel/internal/tunnelfile"
)

const InternalTokenHeader = "x-internal-token"

var (
	ErrTunnelNotFound  = errors.New("tunnel not found")
	ErrTunnelForbidden = errors.New("tunnel belongs to another user")
)

type connectedNode struct {
	id              string
	tunnelPublicURL string
	connectedAt     time.Time
	cmdCh           chan *controlv1.ControllerCommand
}

// ClusterState tracks connected Tunnel Server nodes and live tunnels reported over gRPC.
type ClusterState struct {
	mu      sync.RWMutex
	nodes   map[string]*connectedNode
	tunnels map[string]api.TunnelInfo
}

func newClusterState() *ClusterState {
	return &ClusterState{
		nodes:   make(map[string]*connectedNode),
		tunnels: make(map[string]api.TunnelInfo),
	}
}

func (c *ClusterState) registerNode(nodeID, publicURL string) *connectedNode {
	n := &connectedNode{
		id:              nodeID,
		tunnelPublicURL: strings.TrimRight(strings.TrimSpace(publicURL), "/"),
		connectedAt:     time.Now().UTC(),
		cmdCh:           make(chan *controlv1.ControllerCommand, 64),
	}
	c.mu.Lock()
	c.nodes[nodeID] = n
	c.mu.Unlock()
	return n
}

func (c *ClusterState) unregisterNode(n *connectedNode) {
	c.mu.Lock()
	if current, ok := c.nodes[n.id]; ok && current == n {
		delete(c.nodes, n.id)
		for tid, t := range c.tunnels {
			if t.NodeID == n.id {
				delete(c.tunnels, tid)
			}
		}
	}
	c.mu.Unlock()
}

func (c *ClusterState) upsertTunnel(info api.TunnelInfo) {
	c.mu.Lock()
	c.tunnels[info.ID] = info
	c.mu.Unlock()
}

func (c *ClusterState) removeTunnel(tunnelID string) {
	c.mu.Lock()
	delete(c.tunnels, tunnelID)
	c.mu.Unlock()
}

// DefaultTunnelServerURL returns the public tunnel URL advertised by any connected Tunnel Server node.
func (c *ClusterState) DefaultTunnelServerURL() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var urls []string
	for _, n := range c.nodes {
		if n.tunnelPublicURL != "" {
			urls = append(urls, n.tunnelPublicURL)
		}
	}
	sort.Strings(urls)
	if len(urls) > 0 {
		return urls[0]
	}
	return ""
}

// ListNodes returns all Tunnel Server nodes currently connected over gRPC.
func (c *ClusterState) ListNodes() []api.NodeInfo {
	c.mu.RLock()
	out := make([]api.NodeInfo, 0, len(c.nodes))
	for _, n := range c.nodes {
		out = append(out, api.NodeInfo{
			NodeID:          n.id,
			TunnelPublicURL: n.tunnelPublicURL,
			ConnectedAt:     n.connectedAt,
		})
	}
	c.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

// ListTunnelsByUser returns live tunnels owned strictly by userID.
func (c *ClusterState) ListTunnelsByUser(userID string) []api.TunnelInfo {
	c.mu.RLock()
	out := make([]api.TunnelInfo, 0)
	for _, t := range c.tunnels {
		if t.UserID == userID {
			out = append(out, t)
		}
	}
	c.mu.RUnlock()
	sortTunnels(out)
	return out
}

// ListAllTunnels returns all live tunnels across all Tunnel Server nodes.
func (c *ClusterState) ListAllTunnels() []api.TunnelInfo {
	c.mu.RLock()
	out := make([]api.TunnelInfo, 0, len(c.tunnels))
	for _, t := range c.tunnels {
		out = append(out, t)
	}
	c.mu.RUnlock()
	sortTunnels(out)
	return out
}

// DisconnectTunnelByUser checks ownership and pushes a DisconnectTunnel command to the owning Tunnel Server node.
func (c *ClusterState) DisconnectTunnelByUser(userID, tunnelID string) error {
	c.mu.Lock()
	t, ok := c.tunnels[tunnelID]
	if !ok {
		c.mu.Unlock()
		return ErrTunnelNotFound
	}
	if t.UserID != userID {
		c.mu.Unlock()
		return ErrTunnelForbidden
	}
	node := c.nodes[t.NodeID]
	delete(c.tunnels, tunnelID)
	c.mu.Unlock()

	if node != nil {
		sendCommandNonBlocking(node.cmdCh, &controlv1.ControllerCommand{
			Command: &controlv1.ControllerCommand_DisconnectTunnel{
				DisconnectTunnel: &controlv1.DisconnectTunnelCommand{TunnelId: tunnelID},
			},
		})
	}
	return nil
}

// DisconnectTunnelAdmin forcibly disconnects any tunnel across the cluster.
func (c *ClusterState) DisconnectTunnelAdmin(tunnelID string) error {
	c.mu.Lock()
	t, ok := c.tunnels[tunnelID]
	if !ok {
		c.mu.Unlock()
		return ErrTunnelNotFound
	}
	node := c.nodes[t.NodeID]
	delete(c.tunnels, tunnelID)
	c.mu.Unlock()

	if node != nil {
		sendCommandNonBlocking(node.cmdCh, &controlv1.ControllerCommand{
			Command: &controlv1.ControllerCommand_DisconnectTunnel{
				DisconnectTunnel: &controlv1.DisconnectTunnelCommand{TunnelId: tunnelID},
			},
		})
	}
	return nil
}

// BroadcastDisconnectUser tells every connected Tunnel Server node to close all tunnels owned by userID.
func (c *ClusterState) BroadcastDisconnectUser(userID string) {
	c.mu.Lock()
	for tid, t := range c.tunnels {
		if t.UserID == userID {
			delete(c.tunnels, tid)
		}
	}
	nodes := make([]*connectedNode, 0, len(c.nodes))
	for _, n := range c.nodes {
		nodes = append(nodes, n)
	}
	c.mu.Unlock()

	cmd := &controlv1.ControllerCommand{
		Command: &controlv1.ControllerCommand_DisconnectUser{
			DisconnectUser: &controlv1.DisconnectUserCommand{UserId: userID},
		},
	}
	for _, n := range nodes {
		sendCommandNonBlocking(n.cmdCh, cmd)
	}
}

// BroadcastRemoveDomain tells every connected Tunnel Server node to detach domain from active routes.
func (c *ClusterState) BroadcastRemoveDomain(domain string) {
	c.mu.RLock()
	nodes := make([]*connectedNode, 0, len(c.nodes))
	for _, n := range c.nodes {
		nodes = append(nodes, n)
	}
	c.mu.RUnlock()

	cmd := &controlv1.ControllerCommand{
		Command: &controlv1.ControllerCommand_RemoveDomain{
			RemoveDomain: &controlv1.RemoveDomainCommand{Domain: domain},
		},
	}
	for _, n := range nodes {
		sendCommandNonBlocking(n.cmdCh, cmd)
	}
}

func sendCommandNonBlocking(ch chan *controlv1.ControllerCommand, cmd *controlv1.ControllerCommand) {
	select {
	case ch <- cmd:
	default:
	}
}

func sortTunnels(list []api.TunnelInfo) {
	sort.Slice(list, func(i, j int) bool {
		if list[i].ConnectedAt.Equal(list[j].ConnectedAt) {
			return list[i].ID < list[j].ID
		}
		return list[i].ConnectedAt.Before(list[j].ConnectedAt)
	})
}

// NewGRPCServer builds a configured *grpc.Server serving ControlService (with optional shared-secret auth).
func (c *Controller) NewGRPCServer() *grpc.Server {
	var opts []grpc.ServerOption
	if c.cfg.InternalToken != "" {
		opts = append(opts,
			grpc.UnaryInterceptor(c.unaryInternalAuthInterceptor),
			grpc.StreamInterceptor(c.streamInternalAuthInterceptor),
		)
	}
	gs := grpc.NewServer(opts...)
	controlv1.RegisterControlServiceServer(gs, &grpcService{ctrl: c})
	return gs
}

func (c *Controller) verifyInternalMetadata(ctx context.Context) error {
	if c.cfg.InternalToken == "" {
		return nil
	}
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, "missing internal auth metadata")
	}
	vals := md.Get(InternalTokenHeader)
	if len(vals) == 0 || vals[0] != c.cfg.InternalToken {
		return status.Error(codes.PermissionDenied, "invalid internal token")
	}
	return nil
}

func (c *Controller) unaryInternalAuthInterceptor(
	ctx context.Context,
	req any,
	_ *grpc.UnaryServerInfo,
	handler grpc.UnaryHandler,
) (any, error) {
	if err := c.verifyInternalMetadata(ctx); err != nil {
		return nil, err
	}
	return handler(ctx, req)
}

func (c *Controller) streamInternalAuthInterceptor(
	srv any,
	ss grpc.ServerStream,
	_ *grpc.StreamServerInfo,
	handler grpc.StreamHandler,
) error {
	if err := c.verifyInternalMetadata(ss.Context()); err != nil {
		return err
	}
	return handler(srv, ss)
}

type grpcService struct {
	controlv1.UnimplementedControlServiceServer
	ctrl *Controller
}

func (g *grpcService) AuthorizeTunnel(ctx context.Context, req *controlv1.AuthorizeTunnelRequest) (*controlv1.AuthorizeTunnelResponse, error) {
	rawToken := strings.TrimSpace(req.GetBearerToken())
	if rawToken == "" {
		return &controlv1.AuthorizeTunnelResponse{
			Allowed:      false,
			HttpStatus:   http.StatusUnauthorized,
			ErrorMessage: "missing bearer token",
		}, nil
	}

	user, _, err := g.ctrl.store.AuthenticateToken(rawToken)
	if errors.Is(err, store.ErrTokenExpired) {
		return &controlv1.AuthorizeTunnelResponse{
			Allowed:      false,
			HttpStatus:   http.StatusUnauthorized,
			ErrorMessage: "token expired",
		}, nil
	}
	if errors.Is(err, store.ErrUserDisabled) {
		return &controlv1.AuthorizeTunnelResponse{
			Allowed:      false,
			HttpStatus:   http.StatusForbidden,
			ErrorMessage: "account is disabled by an administrator",
		}, nil
	}
	if err != nil {
		return &controlv1.AuthorizeTunnelResponse{
			Allowed:      false,
			HttpStatus:   http.StatusUnauthorized,
			ErrorMessage: "invalid or revoked token",
		}, nil
	}

	domains := make([]string, 0, len(req.GetDomains()))
	seen := make(map[string]struct{})
	for _, raw := range req.GetDomains() {
		d := tunnelfile.NormalizeDomain(raw)
		if d == "" {
			continue
		}
		if err := tunnelfile.ValidateDomain(d); err != nil {
			return &controlv1.AuthorizeTunnelResponse{
				Allowed:      false,
				HttpStatus:   http.StatusBadRequest,
				ErrorMessage: err.Error(),
			}, nil
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		domains = append(domains, d)
	}
	if len(domains) == 0 {
		return &controlv1.AuthorizeTunnelResponse{
			Allowed:      false,
			HttpStatus:   http.StatusBadRequest,
			ErrorMessage: "at least one domain is required",
		}, nil
	}

	var unverified []*controlv1.DomainVerificationItem
	for _, d := range domains {
		st, err := g.ctrl.verifyOrChallengeDomain(ctx, user.ID, d)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "verify domain %s: %v", d, err)
		}
		if !st.Verified {
			unverified = append(unverified, &controlv1.DomainVerificationItem{
				Domain:          st.Domain,
				Verified:        st.Verified,
				AlreadyVerified: st.AlreadyVerified,
				Conflict:        st.Conflict,
				CnameHost:       st.CNAMEHost,
				CnameTarget:     st.CNAMETarget,
				ObservedCname:   st.ObservedCNAME,
				Message:         st.Message,
			})
		}
	}

	if len(unverified) > 0 {
		return &controlv1.AuthorizeTunnelResponse{
			Allowed:           false,
			HttpStatus:        http.StatusForbidden,
			ErrorMessage:      "domain ownership verification required",
			UnverifiedDomains: unverified,
		}, nil
	}

	return &controlv1.AuthorizeTunnelResponse{
		Allowed:     true,
		HttpStatus:  http.StatusOK,
		UserId:      user.ID,
		GithubLogin: user.GitHubLogin,
		Role:        "user",
		Domains:     domains,
	}, nil
}

func (g *grpcService) CheckDomainVerified(_ context.Context, req *controlv1.CheckDomainVerifiedRequest) (*controlv1.CheckDomainVerifiedResponse, error) {
	domain := tunnelfile.NormalizeDomain(req.GetDomain())
	verified, err := g.ctrl.store.IsDomainVerified(domain)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "check domain verified: %v", err)
	}
	return &controlv1.CheckDomainVerifiedResponse{Verified: verified}, nil
}

func (g *grpcService) NodeChannel(stream controlv1.ControlService_NodeChannelServer) error {
	firstEvent, err := stream.Recv()
	if err != nil {
		return err
	}
	hello := firstEvent.GetHello()
	if hello == nil || strings.TrimSpace(hello.GetNodeId()) == "" {
		return status.Error(codes.InvalidArgument, "first NodeChannel event must be NodeHello with node_id")
	}

	node := g.ctrl.cluster.registerNode(hello.GetNodeId(), hello.GetTunnelPublicUrl())
	g.ctrl.logger.Printf("gRPC tunnel-server connected: node=%s tunnel_url=%s", node.id, node.tunnelPublicURL)
	defer func() {
		g.ctrl.cluster.unregisterNode(node)
		g.ctrl.logger.Printf("gRPC tunnel-server disconnected: node=%s", node.id)
	}()

	ctx := stream.Context()
	sendErrCh := make(chan error, 1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				sendErrCh <- ctx.Err()
				return
			case cmd := <-node.cmdCh:
				if err := stream.Send(cmd); err != nil {
					sendErrCh <- err
					return
				}
			}
		}
	}()

	recvErrCh := make(chan error, 1)
	go func() {
		for {
			ev, err := stream.Recv()
			if err != nil {
				recvErrCh <- err
				return
			}
			switch e := ev.Event.(type) {
			case *controlv1.NodeEvent_TunnelConnected:
				tc := e.TunnelConnected
				connectedAt := time.Unix(tc.GetConnectedAtUnix(), 0).UTC()
				if tc.GetConnectedAtUnix() == 0 {
					connectedAt = time.Now().UTC()
				}
				g.ctrl.cluster.upsertTunnel(api.TunnelInfo{
					ID:          tc.GetTunnelId(),
					NodeID:      node.id,
					UserID:      tc.GetUserId(),
					GitHubLogin: tc.GetGithubLogin(),
					Domains:     append([]string(nil), tc.GetDomains()...),
					ConnectedAt: connectedAt,
				})
			case *controlv1.NodeEvent_TunnelDisconnected:
				g.ctrl.cluster.removeTunnel(e.TunnelDisconnected.GetTunnelId())
			case *controlv1.NodeEvent_Hello:
				// Ignore repeated hellos.
			}
		}
	}()

	select {
	case err := <-recvErrCh:
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	case err := <-sendErrCh:
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return fmt.Errorf("send controller command to %s: %w", node.id, err)
	}
}
