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
	id                string
	tunnelPublicURL   string
	grpcAdvertiseAddr string
	cnameDomain       string
	activeTunnels     int
	connectedAt       time.Time
	lastHeartbeatAt   time.Time
	cmdCh             chan *controlv1.ControllerCommand
}

// ClusterState tracks all connected Tunnel Server nodes, live tunnels, and the cluster-wide
// domain routing table synchronized over gRPC NodeChannel.
type ClusterState struct {
	mu      sync.RWMutex
	nodes   map[string]*connectedNode
	tunnels map[string]api.TunnelInfo
	routes  map[string]*controlv1.RouteEntry // domain -> current owning Tunnel Server route
}

func newClusterState() *ClusterState {
	return &ClusterState{
		nodes:   make(map[string]*connectedNode),
		tunnels: make(map[string]api.TunnelInfo),
		routes:  make(map[string]*controlv1.RouteEntry),
	}
}

func (c *ClusterState) registerNode(nodeID, publicURL, grpcAdvertiseAddr, cnameDomain string) (*connectedNode, []*controlv1.RouteEntry) {
	now := time.Now().UTC()
	n := &connectedNode{
		id:                nodeID,
		tunnelPublicURL:   strings.TrimRight(strings.TrimSpace(publicURL), "/"),
		grpcAdvertiseAddr: strings.TrimSpace(grpcAdvertiseAddr),
		cnameDomain:       tunnelfile.NormalizeDomain(cnameDomain),
		connectedAt:       now,
		lastHeartbeatAt:   now,
		cmdCh:             make(chan *controlv1.ControllerCommand, 256),
	}
	c.mu.Lock()
	c.nodes[nodeID] = n
	snapshot := make([]*controlv1.RouteEntry, 0, len(c.routes))
	for _, r := range c.routes {
		snapshot = append(snapshot, cloneRoute(r))
	}
	c.mu.Unlock()
	return n, snapshot
}

func (c *ClusterState) unregisterNode(n *connectedNode) {
	c.mu.Lock()
	var deletedRoutes []*controlv1.RouteDeleteCommand
	var remainingNodes []*connectedNode

	if current, ok := c.nodes[n.id]; ok && current == n {
		delete(c.nodes, n.id)
		for tid, t := range c.tunnels {
			if t.NodeID == n.id {
				delete(c.tunnels, tid)
			}
		}
		for domain, r := range c.routes {
			if r.GetNodeId() == n.id {
				deletedRoutes = append(deletedRoutes, &controlv1.RouteDeleteCommand{
					Domain:   domain,
					TunnelId: r.GetTunnelId(),
				})
				delete(c.routes, domain)
			}
		}
	}
	for _, node := range c.nodes {
		remainingNodes = append(remainingNodes, node)
	}
	c.mu.Unlock()

	for _, del := range deletedRoutes {
		cmd := &controlv1.ControllerCommand{
			Command: &controlv1.ControllerCommand_RouteDelete{RouteDelete: del},
		}
		for _, node := range remainingNodes {
			sendCommandNonBlocking(node.cmdCh, cmd)
		}
	}
}

func (c *ClusterState) recordHeartbeat(nodeID string, activeTunnels int, ts time.Time) {
	c.mu.Lock()
	if n, ok := c.nodes[nodeID]; ok {
		n.activeTunnels = activeTunnels
		n.lastHeartbeatAt = ts
	}
	c.mu.Unlock()
}

func (c *ClusterState) upsertTunnel(info api.TunnelInfo) {
	c.mu.Lock()
	c.tunnels[info.ID] = info
	if n, ok := c.nodes[info.NodeID]; ok {
		n.activeTunnels = c.countNodeTunnelsLocked(info.NodeID)
	}

	nodeGRPCAddr := ""
	if n, ok := c.nodes[info.NodeID]; ok {
		nodeGRPCAddr = n.grpcAdvertiseAddr
	}

	type staleDetach struct {
		node   *connectedNode
		domain string
	}
	var staleDetaches []staleDetach
	var upserted []*controlv1.RouteEntry

	for _, domain := range info.Domains {
		if prev, exists := c.routes[domain]; exists && prev.GetTunnelId() != info.ID {
			if prev.GetNodeId() != info.NodeID {
				if prevNode, ok := c.nodes[prev.GetNodeId()]; ok {
					staleDetaches = append(staleDetaches, staleDetach{node: prevNode, domain: domain})
				}
			}
		}
		entry := &controlv1.RouteEntry{
			Domain:       domain,
			TunnelId:     info.ID,
			NodeId:       info.NodeID,
			NodeGrpcAddr: nodeGRPCAddr,
			UserId:       info.UserID,
		}
		c.routes[domain] = entry
		upserted = append(upserted, cloneRoute(entry))
	}

	allNodes := make([]*connectedNode, 0, len(c.nodes))
	for _, n := range c.nodes {
		allNodes = append(allNodes, n)
	}
	c.mu.Unlock()

	for _, sd := range staleDetaches {
		sendCommandNonBlocking(sd.node.cmdCh, &controlv1.ControllerCommand{
			Command: &controlv1.ControllerCommand_RemoveDomain{
				RemoveDomain: &controlv1.RemoveDomainCommand{Domain: sd.domain},
			},
		})
	}
	for _, r := range upserted {
		cmd := &controlv1.ControllerCommand{
			Command: &controlv1.ControllerCommand_RouteUpsert{
				RouteUpsert: &controlv1.RouteUpsertCommand{Route: r},
			},
		}
		for _, n := range allNodes {
			sendCommandNonBlocking(n.cmdCh, cmd)
		}
	}
}

func (c *ClusterState) removeTunnel(tunnelID string) {
	c.mu.Lock()
	t, existed := c.tunnels[tunnelID]
	delete(c.tunnels, tunnelID)
	if existed {
		if n, ok := c.nodes[t.NodeID]; ok {
			n.activeTunnels = c.countNodeTunnelsLocked(t.NodeID)
		}
	}

	var deletedRoutes []*controlv1.RouteDeleteCommand
	for domain, r := range c.routes {
		if r.GetTunnelId() == tunnelID {
			deletedRoutes = append(deletedRoutes, &controlv1.RouteDeleteCommand{
				Domain:   domain,
				TunnelId: tunnelID,
			})
			delete(c.routes, domain)
		}
	}
	allNodes := make([]*connectedNode, 0, len(c.nodes))
	for _, n := range c.nodes {
		allNodes = append(allNodes, n)
	}
	c.mu.Unlock()

	for _, del := range deletedRoutes {
		cmd := &controlv1.ControllerCommand{
			Command: &controlv1.ControllerCommand_RouteDelete{RouteDelete: del},
		}
		for _, n := range allNodes {
			sendCommandNonBlocking(n.cmdCh, cmd)
		}
	}
}

func (c *ClusterState) countNodeTunnelsLocked(nodeID string) int {
	n := 0
	for _, t := range c.tunnels {
		if t.NodeID == nodeID {
			n++
		}
	}
	return n
}

// ResolveRoute returns the current global route entry for domain.
func (c *ClusterState) ResolveRoute(domain string) (*controlv1.RouteEntry, bool) {
	c.mu.RLock()
	r, ok := c.routes[domain]
	c.mu.RUnlock()
	if !ok || r == nil {
		return nil, false
	}
	return cloneRoute(r), true
}

// ListTunnelServerEndpoints returns all connected Tunnel Server nodes with a public URL,
// sorted by fewest active tunnels first for balanced multi-server placement & client failover.
func (c *ClusterState) ListTunnelServerEndpoints() []api.TunnelServerEndpoint {
	c.mu.RLock()
	out := make([]api.TunnelServerEndpoint, 0, len(c.nodes))
	for _, n := range c.nodes {
		if n.tunnelPublicURL != "" {
			out = append(out, api.TunnelServerEndpoint{
				NodeID:        n.id,
				URL:           n.tunnelPublicURL,
				CNAMEDomain:   n.cnameDomain,
				ActiveTunnels: n.activeTunnels,
			})
		}
	}
	c.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].ActiveTunnels != out[j].ActiveTunnels {
			return out[i].ActiveTunnels < out[j].ActiveTunnels
		}
		return out[i].NodeID < out[j].NodeID
	})
	return out
}

// PickLeastLoadedTunnelServerURL returns the URL of the least-loaded connected Tunnel Server node.
func (c *ClusterState) PickLeastLoadedTunnelServerURL() string {
	endpoints := c.ListTunnelServerEndpoints()
	if len(endpoints) == 0 {
		return ""
	}
	return endpoints[0].URL
}

// PickCNAMEDomain returns the CNAME target domain advertised by connected Tunnel Server nodes (least-loaded first).
func (c *ClusterState) PickCNAMEDomain() string {
	for _, ep := range c.ListTunnelServerEndpoints() {
		if ep.CNAMEDomain != "" {
			return ep.CNAMEDomain
		}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	var domains []string
	for _, n := range c.nodes {
		if n.cnameDomain != "" {
			domains = append(domains, n.cnameDomain)
		}
	}
	sort.Strings(domains)
	if len(domains) > 0 {
		return domains[0]
	}
	return ""
}

// ListNodes returns all Tunnel Server nodes currently connected over gRPC.
func (c *ClusterState) ListNodes() []api.NodeInfo {
	c.mu.RLock()
	out := make([]api.NodeInfo, 0, len(c.nodes))
	for _, n := range c.nodes {
		out = append(out, api.NodeInfo{
			NodeID:            n.id,
			TunnelPublicURL:   n.tunnelPublicURL,
			GRPCAdvertiseAddr: n.grpcAdvertiseAddr,
			CNAMEDomain:       n.cnameDomain,
			ActiveTunnels:     n.activeTunnels,
			ConnectedAt:       n.connectedAt,
			LastHeartbeatAt:   n.lastHeartbeatAt,
		})
	}
	c.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

// ListTunnelsByUser returns live tunnels owned strictly by userID across all Tunnel Server nodes.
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
	c.mu.Unlock()

	c.removeTunnel(tunnelID)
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
	c.mu.Unlock()

	c.removeTunnel(tunnelID)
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
	var tunnelIDs []string
	for tid, t := range c.tunnels {
		if t.UserID == userID {
			tunnelIDs = append(tunnelIDs, tid)
		}
	}
	nodes := make([]*connectedNode, 0, len(c.nodes))
	for _, n := range c.nodes {
		nodes = append(nodes, n)
	}
	c.mu.Unlock()

	for _, tid := range tunnelIDs {
		c.removeTunnel(tid)
	}
	cmd := &controlv1.ControllerCommand{
		Command: &controlv1.ControllerCommand_DisconnectUser{
			DisconnectUser: &controlv1.DisconnectUserCommand{UserId: userID},
		},
	}
	for _, n := range nodes {
		sendCommandNonBlocking(n.cmdCh, cmd)
	}
}

// BroadcastDisconnectToken tells every connected Tunnel Server node to close tunnels authenticated with tokenID.
func (c *ClusterState) BroadcastDisconnectToken(tokenID string) {
	if tokenID == "" {
		return
	}
	c.mu.Lock()
	var tunnelIDs []string
	for tid, t := range c.tunnels {
		if t.TokenID == tokenID {
			tunnelIDs = append(tunnelIDs, tid)
		}
	}
	nodes := make([]*connectedNode, 0, len(c.nodes))
	for _, n := range c.nodes {
		nodes = append(nodes, n)
	}
	c.mu.Unlock()

	for _, tid := range tunnelIDs {
		c.removeTunnel(tid)
	}
	cmd := &controlv1.ControllerCommand{
		Command: &controlv1.ControllerCommand_DisconnectToken{
			DisconnectToken: &controlv1.DisconnectTokenCommand{TokenId: tokenID},
		},
	}
	for _, n := range nodes {
		sendCommandNonBlocking(n.cmdCh, cmd)
	}
}

// BroadcastRemoveDomain tells every connected Tunnel Server node to detach domain from active routes.
func (c *ClusterState) BroadcastRemoveDomain(domain string) {
	c.mu.Lock()
	delete(c.routes, domain)
	nodes := make([]*connectedNode, 0, len(c.nodes))
	for _, n := range c.nodes {
		nodes = append(nodes, n)
	}
	c.mu.Unlock()

	rmCmd := &controlv1.ControllerCommand{
		Command: &controlv1.ControllerCommand_RemoveDomain{
			RemoveDomain: &controlv1.RemoveDomainCommand{Domain: domain},
		},
	}
	delRouteCmd := &controlv1.ControllerCommand{
		Command: &controlv1.ControllerCommand_RouteDelete{
			RouteDelete: &controlv1.RouteDeleteCommand{Domain: domain},
		},
	}
	for _, n := range nodes {
		sendCommandNonBlocking(n.cmdCh, rmCmd)
		sendCommandNonBlocking(n.cmdCh, delRouteCmd)
	}
}

func cloneRoute(r *controlv1.RouteEntry) *controlv1.RouteEntry {
	if r == nil {
		return nil
	}
	return &controlv1.RouteEntry{
		Domain:       r.GetDomain(),
		TunnelId:     r.GetTunnelId(),
		NodeId:       r.GetNodeId(),
		NodeGrpcAddr: r.GetNodeGrpcAddr(),
		UserId:       r.GetUserId(),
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

	user, tok, err := g.ctrl.store.AuthenticateToken(rawToken)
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
				TxtHost:         st.TXTHost,
				TxtValue:        st.TXTValue,
				ObservedTxt:     st.ObservedTXT,
				CnameDomain:     st.CNAMEDomain,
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

	var expUnix int64
	if tok != nil && tok.ExpiresAt != nil {
		expUnix = tok.ExpiresAt.Unix()
	}

	return &controlv1.AuthorizeTunnelResponse{
		Allowed:            true,
		HttpStatus:         http.StatusOK,
		UserId:             user.ID,
		GithubLogin:        user.GitHubLogin,
		TokenId:            tok.ID,
		TokenExpiresAtUnix: expUnix,
		Domains:            domains,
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

func (g *grpcService) ResolveRoute(_ context.Context, req *controlv1.ResolveRouteRequest) (*controlv1.ResolveRouteResponse, error) {
	domain := tunnelfile.NormalizeDomain(req.GetDomain())
	route, ok := g.ctrl.cluster.ResolveRoute(domain)
	if !ok {
		return &controlv1.ResolveRouteResponse{Found: false}, nil
	}
	return &controlv1.ResolveRouteResponse{Found: true, Route: route}, nil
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

	node, snapshot := g.ctrl.cluster.registerNode(
		hello.GetNodeId(),
		hello.GetTunnelPublicUrl(),
		hello.GetGrpcAdvertiseAddr(),
		hello.GetCnameDomain(),
	)
	g.ctrl.logger.Printf("gRPC tunnel-server connected: node=%s http_url=%s grpc_addr=%s cname_domain=%s",
		node.id, node.tunnelPublicURL, node.grpcAdvertiseAddr, node.cnameDomain)
	defer func() {
		g.ctrl.cluster.unregisterNode(node)
		g.ctrl.logger.Printf("gRPC tunnel-server disconnected: node=%s", node.id)
	}()

	// Push current cluster routing snapshot to the newly joined node.
	sendCommandNonBlocking(node.cmdCh, &controlv1.ControllerCommand{
		Command: &controlv1.ControllerCommand_RouteSnapshot{
			RouteSnapshot: &controlv1.RouteSnapshotCommand{Routes: snapshot},
		},
	})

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
			case *controlv1.NodeEvent_Heartbeat:
				hb := e.Heartbeat
				ts := time.Unix(hb.GetTimestampUnix(), 0).UTC()
				if hb.GetTimestampUnix() == 0 {
					ts = time.Now().UTC()
				}
				g.ctrl.cluster.recordHeartbeat(node.id, int(hb.GetActiveTunnels()), ts)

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
					TokenID:     tc.GetTokenId(),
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
