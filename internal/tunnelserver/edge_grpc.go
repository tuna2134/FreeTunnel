package tunnelserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	controlv1 "github.com/tuna2134/FreeTunnel/gen/control/v1"
	"github.com/tuna2134/FreeTunnel/internal/controller"
	"github.com/tuna2134/FreeTunnel/internal/tunnel"
	"github.com/tuna2134/FreeTunnel/internal/tunnelfile"
)

const proxyChunkSize = 32 * 1024

// RouteTable stores the cluster-wide domain -> Tunnel Server route map synchronized from the Controller.
type RouteTable struct {
	mu     sync.RWMutex
	routes map[string]*controlv1.RouteEntry
}

func newRouteTable() *RouteTable {
	return &RouteTable{
		routes: make(map[string]*controlv1.RouteEntry),
	}
}

func (rt *RouteTable) ReplaceAll(entries []*controlv1.RouteEntry) {
	next := make(map[string]*controlv1.RouteEntry, len(entries))
	for _, e := range entries {
		if e == nil || e.GetDomain() == "" {
			continue
		}
		next[tunnelfile.NormalizeDomain(e.GetDomain())] = e
	}
	rt.mu.Lock()
	rt.routes = next
	rt.mu.Unlock()
}

func (rt *RouteTable) Upsert(entry *controlv1.RouteEntry) {
	if entry == nil || entry.GetDomain() == "" {
		return
	}
	rt.mu.Lock()
	rt.routes[tunnelfile.NormalizeDomain(entry.GetDomain())] = entry
	rt.mu.Unlock()
}

func (rt *RouteTable) Delete(domain, tunnelID string) {
	d := tunnelfile.NormalizeDomain(domain)
	rt.mu.Lock()
	if cur, ok := rt.routes[d]; ok {
		if tunnelID == "" || cur.GetTunnelId() == tunnelID {
			delete(rt.routes, d)
		}
	}
	rt.mu.Unlock()
}

func (rt *RouteTable) Lookup(domain string) (*controlv1.RouteEntry, bool) {
	rt.mu.RLock()
	r, ok := rt.routes[tunnelfile.NormalizeDomain(domain)]
	rt.mu.RUnlock()
	return r, ok
}

// PeerPool caches outbound gRPC connections to peer Tunnel Server nodes for cross-node proxy forwarding.
type PeerPool struct {
	internalToken string
	mu            sync.RWMutex
	conns         map[string]*grpc.ClientConn
}

func newPeerPool(internalToken string) *PeerPool {
	return &PeerPool{
		internalToken: internalToken,
		conns:         make(map[string]*grpc.ClientConn),
	}
}

func (p *PeerPool) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for addr, conn := range p.conns {
		_ = conn.Close()
		delete(p.conns, addr)
	}
}

func (p *PeerPool) getConn(addr string) (*grpc.ClientConn, error) {
	p.mu.RLock()
	conn, ok := p.conns[addr]
	p.mu.RUnlock()
	if ok {
		return conn, nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if conn, ok := p.conns[addr]; ok {
		return conn, nil
	}
	newConn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, err
	}
	p.conns[addr] = newConn
	return newConn, nil
}

// DialDomain opens an EdgeService.ProxyStream gRPC stream to peerAddr for domain and wraps it as a net.Conn.
func (p *PeerPool) DialDomain(ctx context.Context, peerAddr, domain string) (net.Conn, error) {
	conn, err := p.getConn(peerAddr)
	if err != nil {
		return nil, fmt.Errorf("dial peer tunnel-server %s: %w", peerAddr, err)
	}

	streamCtx, cancel := context.WithCancel(ctx)
	if p.internalToken != "" {
		streamCtx = metadata.AppendToOutgoingContext(streamCtx, controller.InternalTokenHeader, p.internalToken)
	}

	edgeClient := controlv1.NewEdgeServiceClient(conn)
	stream, err := edgeClient.ProxyStream(streamCtx)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("open EdgeService.ProxyStream to %s: %w", peerAddr, err)
	}

	if err := stream.Send(&controlv1.ProxyChunk{Domain: domain}); err != nil {
		cancel()
		return nil, fmt.Errorf("send domain preamble to peer %s: %w", peerAddr, err)
	}

	return &grpcStreamConn{
		stream:   stream,
		cancel:   cancel,
		peerAddr: peerAddr,
	}, nil
}

// grpcStreamConn adapts a client EdgeService_ProxyStreamClient into a net.Conn for httputil.ReverseProxy.
type grpcStreamConn struct {
	stream   controlv1.EdgeService_ProxyStreamClient
	cancel   context.CancelFunc
	peerAddr string

	readMu  sync.Mutex
	readBuf []byte

	writeMu   sync.Mutex
	closeOnce sync.Once
}

func (c *grpcStreamConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for len(c.readBuf) == 0 {
		chunk, err := c.stream.Recv()
		if err != nil {
			return 0, err
		}
		if len(chunk.GetData()) > 0 {
			c.readBuf = chunk.GetData()
		}
	}

	n := copy(p, c.readBuf)
	c.readBuf = c.readBuf[n:]
	return n, nil
}

func (c *grpcStreamConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > proxyChunkSize {
			n = proxyChunkSize
		}
		data := append([]byte(nil), p[:n]...)
		if err := c.stream.Send(&controlv1.ProxyChunk{Data: data}); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (c *grpcStreamConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.stream.CloseSend()
}

func (c *grpcStreamConn) Close() error {
	c.closeOnce.Do(func() {
		c.writeMu.Lock()
		_ = c.stream.CloseSend()
		c.writeMu.Unlock()
		c.cancel()
	})
	return nil
}

func (c *grpcStreamConn) LocalAddr() net.Addr                { return dummyAddr("edge-local") }
func (c *grpcStreamConn) RemoteAddr() net.Addr               { return dummyAddr(c.peerAddr) }
func (c *grpcStreamConn) SetDeadline(time.Time) error        { return nil }
func (c *grpcStreamConn) SetReadDeadline(time.Time) error    { return nil }
func (c *grpcStreamConn) SetWriteDeadline(time.Time) error   { return nil }

type dummyAddr string

func (d dummyAddr) Network() string { return "grpc" }
func (d dummyAddr) String() string  { return string(d) }

// NewGRPCServer builds the Tunnel Server's internal gRPC server implementing EdgeService.
func (s *Server) NewGRPCServer() *grpc.Server {
	var opts []grpc.ServerOption
	if s.cfg.InternalToken != "" {
		opts = append(opts,
			grpc.UnaryInterceptor(s.unaryInternalAuthInterceptor),
			grpc.StreamInterceptor(s.streamInternalAuthInterceptor),
		)
	}
	gs := grpc.NewServer(opts...)
	controlv1.RegisterEdgeServiceServer(gs, &edgeGRPCService{srv: s})
	return gs
}

func (s *Server) verifyInternalMetadata(ctx context.Context) error {
	if s.cfg.InternalToken == "" {
		return nil
	}
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, "missing internal auth metadata")
	}
	vals := md.Get(controller.InternalTokenHeader)
	if len(vals) == 0 || vals[0] != s.cfg.InternalToken {
		return status.Error(codes.PermissionDenied, "invalid internal token")
	}
	return nil
}

func (s *Server) unaryInternalAuthInterceptor(
	ctx context.Context,
	req any,
	_ *grpc.UnaryServerInfo,
	handler grpc.UnaryHandler,
) (any, error) {
	if err := s.verifyInternalMetadata(ctx); err != nil {
		return nil, err
	}
	return handler(ctx, req)
}

func (s *Server) streamInternalAuthInterceptor(
	srv any,
	ss grpc.ServerStream,
	_ *grpc.StreamServerInfo,
	handler grpc.StreamHandler,
) error {
	if err := s.verifyInternalMetadata(ss.Context()); err != nil {
		return err
	}
	return handler(srv, ss)
}

type edgeGRPCService struct {
	controlv1.UnimplementedEdgeServiceServer
	srv *Server
}

// ProxyStream accepts forwarded HTTP bytes from a peer Tunnel Server node and bridges them
// into the local yamux tunnel stream for the requested domain.
func (e *edgeGRPCService) ProxyStream(stream controlv1.EdgeService_ProxyStreamServer) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	domain := tunnelfile.NormalizeDomain(first.GetDomain())
	if domain == "" {
		return status.Error(codes.InvalidArgument, "missing domain in ProxyStream preamble")
	}

	at, ok := e.srv.registry.Lookup(domain)
	if !ok {
		return status.Errorf(codes.NotFound, "no local active tunnel for %s on node %s", domain, e.srv.cfg.NodeID)
	}

	yamuxStream, err := at.Session.OpenStream()
	if err != nil {
		return status.Errorf(codes.Unavailable, "open local yamux stream for %s: %v", domain, err)
	}
	defer yamuxStream.Close()

	if err := tunnel.WriteStreamHeader(yamuxStream, domain); err != nil {
		return status.Errorf(codes.Unavailable, "write stream header: %v", err)
	}

	if len(first.GetData()) > 0 {
		if _, err := yamuxStream.Write(first.GetData()); err != nil {
			return err
		}
	}

	var wg sync.WaitGroup
	wg.Add(1)
	recvErrCh := make(chan error, 1)

	// Peer gRPC -> local yamux stream
	go func() {
		defer wg.Done()
		for {
			chunk, err := stream.Recv()
			if err != nil {
				if errors.Is(err, io.EOF) {
					recvErrCh <- nil
					return
				}
				recvErrCh <- err
				return
			}
			if data := chunk.GetData(); len(data) > 0 {
				if _, werr := yamuxStream.Write(data); werr != nil {
					recvErrCh <- werr
					return
				}
			}
		}
	}()

	// Local yamux stream -> peer gRPC
	buf := make([]byte, proxyChunkSize)
	for {
		n, rerr := yamuxStream.Read(buf)
		if n > 0 {
			payload := append([]byte(nil), buf[:n]...)
			if serr := stream.Send(&controlv1.ProxyChunk{Data: payload}); serr != nil {
				_ = yamuxStream.Close()
				wg.Wait()
				return serr
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) || strings.Contains(rerr.Error(), "closed") {
				break
			}
			_ = yamuxStream.Close()
			wg.Wait()
			return rerr
		}
	}

	_ = yamuxStream.Close()
	wg.Wait()
	return <-recvErrCh
}
