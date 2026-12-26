package localapi

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
)

const (
	defaultMaxReadBytes  = 1 << 20 // 1 MiB ConnectRPC message limit
	defaultReadHeaderTTL = 5 * time.Second
	defaultReadTTL       = 15 * time.Second
	defaultWriteTTL      = 30 * time.Second
	defaultIdleTTL       = 60 * time.Second
)

// Role defines the LocalAPI RBAC level granted to a caller.
type Role uint8

const (
	RoleNone Role = iota
	RoleReadOnly
	RoleAdmin
)

// PeerCred captures OS IPC credentials (SO_PEERCRED / LOCAL_PEERCRED / Windows DACL)
// and optional Bearer token for LocalAPI RBAC and per-mesh scoping.
type PeerCred struct {
	HasOSCred bool
	UID       uint32
	GID       uint32
	PID       int32
	Token     string
}

type peerCredCtxKey struct{}

// PeerCredFromContext extracts the authenticated local IPC caller credentials.
func PeerCredFromContext(ctx context.Context) (PeerCred, bool) {
	c, ok := ctx.Value(peerCredCtxKey{}).(PeerCred)
	return c, ok
}

// WithPeerCred returns a derived context carrying cred.
func WithPeerCred(ctx context.Context, cred PeerCred) context.Context {
	return context.WithValue(ctx, peerCredCtxKey{}, cred)
}

// MeshScope defines per-mesh UID/GID/token access control rules.
type MeshScope struct {
	AllowedUIDs   map[uint32]bool
	AllowedGIDs   map[uint32]bool
	AllowedTokens []string
}

// AuthPolicy defines LocalAPI RBAC and per-mesh scoping rules.
type AuthPolicy struct {
	AdminUIDs    map[uint32]bool
	AdminGIDs    map[uint32]bool
	AdminTokens  []string
	ReadUIDs     map[uint32]bool
	ReadGIDs     map[uint32]bool
	ReadTokens   []string
	MeshScopes   map[string]MeshScope // mesh name -> allowed callers
	AllowSameUID bool                 // allow process running as same UID as ivmeshd as Admin
	DaemonUID    uint32
}

// Authorize checks whether cred has the required RBAC role and optional per-mesh scope.
func (p *AuthPolicy) Authorize(cred PeerCred, required Role, mesh string) error {
	if p == nil {
		return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("localapi: auth policy not configured"))
	}
	role := p.resolveRole(cred)
	if role < required {
		return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("localapi: insufficient RBAC role"))
	}
	if mesh != "" && len(p.MeshScopes) > 0 {
		scope, scoped := p.MeshScopes[mesh]
		if scoped && !p.matchesMeshScope(cred, scope, role) {
			return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("localapi: caller not authorized for mesh %q", mesh))
		}
	}
	return nil
}

func (p *AuthPolicy) resolveRole(cred PeerCred) Role {
	if p == nil {
		return RoleNone
	}
	// Root (UID 0) or daemon's own UID (when AllowSameUID is true) holds Admin role.
	if cred.HasOSCred {
		if cred.UID == 0 || (p.AllowSameUID && cred.UID == p.DaemonUID) {
			return RoleAdmin
		}
		if p.AdminUIDs[cred.UID] || p.AdminGIDs[cred.GID] {
			return RoleAdmin
		}
	}
	if matchesAnyToken(cred.Token, p.AdminTokens) {
		return RoleAdmin
	}
	if cred.HasOSCred && (p.ReadUIDs[cred.UID] || p.ReadGIDs[cred.GID]) {
		return RoleReadOnly
	}
	if matchesAnyToken(cred.Token, p.ReadTokens) {
		return RoleReadOnly
	}
	return RoleNone
}

func (p *AuthPolicy) matchesMeshScope(cred PeerCred, scope MeshScope, _ Role) bool {
	if cred.HasOSCred && cred.UID == 0 {
		return true
	}
	if len(scope.AllowedUIDs) == 0 && len(scope.AllowedGIDs) == 0 && len(scope.AllowedTokens) == 0 {
		return false
	}
	if cred.HasOSCred {
		if scope.AllowedUIDs[cred.UID] || scope.AllowedGIDs[cred.GID] {
			return true
		}
	}
	if matchesAnyToken(cred.Token, scope.AllowedTokens) {
		return true
	}
	return false
}

func matchesAnyToken(tok string, allowed []string) bool {
	if tok == "" {
		return false
	}
	tb := []byte(tok)
	for _, cand := range allowed {
		if cand != "" && subtle.ConstantTimeCompare(tb, []byte(cand)) == 1 {
			return true
		}
	}
	return false
}

// Service defines the 7 ivmeshd LocalAPI RPC methods exposed over ConnectRPC.
type Service interface {
	Status(ctx context.Context, req *v1alpha1.StatusRequest) (*v1alpha1.StatusResponse, error)
	Up(ctx context.Context, req *v1alpha1.UpRequest) (*v1alpha1.UpResponse, error)
	Down(ctx context.Context, req *v1alpha1.DownRequest) (*v1alpha1.DownResponse, error)
	Ping(ctx context.Context, req *v1alpha1.PingRequest) (*v1alpha1.PingResponse, error)
	Netcheck(ctx context.Context, req *v1alpha1.NetcheckRequest) (*v1alpha1.NetcheckResponse, error)
	Pair(ctx context.Context, req *v1alpha1.PairRequest) (*v1alpha1.PairResponse, error)
	PairConfirm(ctx context.Context, req *v1alpha1.PairConfirmRequest) (*v1alpha1.PairConfirmResponse, error)
}

// PairSessionMeshResolver optionally resolves the mesh owning a pending pair
// session so LocalAPI can enforce per-mesh authorization before PairConfirm runs.
type PairSessionMeshResolver interface {
	ResolvePairSessionMesh(sessionID string) (string, bool)
}

// Server serves the ConnectRPC LocalAPI over a local IPC listener with OS peer credentials,
// RBAC, and per-mesh scoping.
type Server struct {
	svc  Service
	auth *AuthPolicy
	mu   sync.RWMutex
}

// NewServer constructs a LocalAPI ConnectRPC server.
func NewServer(svc Service, auth *AuthPolicy) *Server {
	return &Server{svc: svc, auth: auth}
}

// Handler returns the ConnectRPC http.Handler mounting all 7 LocalAPI procedures with VTProtoCodec.
func (s *Server) Handler() http.Handler {
	opts := []connect.HandlerOption{
		connect.WithCodec(v1alpha1.VTProtoCodec{}),
		connect.WithReadMaxBytes(defaultMaxReadBytes),
	}
	mux := http.NewServeMux()

	mux.Handle(v1alpha1.ProcedureLocalAPIStatus, connect.NewUnaryHandler(
		v1alpha1.ProcedureLocalAPIStatus,
		func(ctx context.Context, req *connect.Request[v1alpha1.StatusRequest]) (*connect.Response[v1alpha1.StatusResponse], error) {
			ctx, err := s.authorize(ctx, req.Header(), RoleReadOnly, req.Msg.GetMesh())
			if err != nil {
				return nil, err
			}
			resp, err := s.svc.Status(ctx, req.Msg)
			if err != nil {
				return nil, err
			}
			return connect.NewResponse(resp), nil
		},
		opts...,
	))

	mux.Handle(v1alpha1.ProcedureLocalAPIUp, connect.NewUnaryHandler(
		v1alpha1.ProcedureLocalAPIUp,
		func(ctx context.Context, req *connect.Request[v1alpha1.UpRequest]) (*connect.Response[v1alpha1.UpResponse], error) {
			ctx, err := s.authorize(ctx, req.Header(), RoleAdmin, req.Msg.GetMesh())
			if err != nil {
				return nil, err
			}
			resp, err := s.svc.Up(ctx, req.Msg)
			if err != nil {
				return nil, err
			}
			return connect.NewResponse(resp), nil
		},
		opts...,
	))

	mux.Handle(v1alpha1.ProcedureLocalAPIDown, connect.NewUnaryHandler(
		v1alpha1.ProcedureLocalAPIDown,
		func(ctx context.Context, req *connect.Request[v1alpha1.DownRequest]) (*connect.Response[v1alpha1.DownResponse], error) {
			ctx, err := s.authorize(ctx, req.Header(), RoleAdmin, req.Msg.GetMesh())
			if err != nil {
				return nil, err
			}
			resp, err := s.svc.Down(ctx, req.Msg)
			if err != nil {
				return nil, err
			}
			return connect.NewResponse(resp), nil
		},
		opts...,
	))

	mux.Handle(v1alpha1.ProcedureLocalAPIPing, connect.NewUnaryHandler(
		v1alpha1.ProcedureLocalAPIPing,
		func(ctx context.Context, req *connect.Request[v1alpha1.PingRequest]) (*connect.Response[v1alpha1.PingResponse], error) {
			ctx, err := s.authorize(ctx, req.Header(), RoleReadOnly, req.Msg.GetMesh())
			if err != nil {
				return nil, err
			}
			resp, err := s.svc.Ping(ctx, req.Msg)
			if err != nil {
				return nil, err
			}
			return connect.NewResponse(resp), nil
		},
		opts...,
	))

	mux.Handle(v1alpha1.ProcedureLocalAPINetcheck, connect.NewUnaryHandler(
		v1alpha1.ProcedureLocalAPINetcheck,
		func(ctx context.Context, req *connect.Request[v1alpha1.NetcheckRequest]) (*connect.Response[v1alpha1.NetcheckResponse], error) {
			ctx, err := s.authorize(ctx, req.Header(), RoleReadOnly, req.Msg.GetMesh())
			if err != nil {
				return nil, err
			}
			resp, err := s.svc.Netcheck(ctx, req.Msg)
			if err != nil {
				return nil, err
			}
			return connect.NewResponse(resp), nil
		},
		opts...,
	))

	mux.Handle(v1alpha1.ProcedureLocalAPIPair, connect.NewUnaryHandler(
		v1alpha1.ProcedureLocalAPIPair,
		func(ctx context.Context, req *connect.Request[v1alpha1.PairRequest]) (*connect.Response[v1alpha1.PairResponse], error) {
			ctx, err := s.authorize(ctx, req.Header(), RoleAdmin, req.Msg.GetMesh())
			if err != nil {
				return nil, err
			}
			resp, err := s.svc.Pair(ctx, req.Msg)
			if err != nil {
				return nil, err
			}
			return connect.NewResponse(resp), nil
		},
		opts...,
	))

	mux.Handle(v1alpha1.ProcedureLocalAPIPairConfirm, connect.NewUnaryHandler(
		v1alpha1.ProcedureLocalAPIPairConfirm,
		func(ctx context.Context, req *connect.Request[v1alpha1.PairConfirmRequest]) (*connect.Response[v1alpha1.PairConfirmResponse], error) {
			targetMesh := ""
			if resolver, ok := s.svc.(PairSessionMeshResolver); ok {
				if mesh, found := resolver.ResolvePairSessionMesh(req.Msg.GetPairSessionId()); found {
					targetMesh = mesh
				}
			}
			ctx, err := s.authorize(ctx, req.Header(), RoleAdmin, targetMesh)
			if err != nil {
				return nil, err
			}
			resp, err := s.svc.PairConfirm(ctx, req.Msg)
			if err != nil {
				return nil, err
			}
			return connect.NewResponse(resp), nil
		},
		opts...,
	))

	return mux
}

// NewHTTPServer builds an *http.Server whose ConnContext automatically extracts
// OS peer credentials (SO_PEERCRED on Linux, LOCAL_PEERCRED on macOS) from each IPC connection.
func (s *Server) NewHTTPServer() *http.Server {
	return &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: defaultReadHeaderTTL,
		ReadTimeout:       defaultReadTTL,
		WriteTimeout:      defaultWriteTTL,
		IdleTimeout:       defaultIdleTTL,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if cred, ok := extractPeerCred(c); ok {
				return WithPeerCred(ctx, cred)
			}
			return ctx
		},
	}
}

func (s *Server) authorize(ctx context.Context, hdr http.Header, required Role, mesh string) (context.Context, error) {
	s.mu.RLock()
	policy := s.auth
	s.mu.RUnlock()

	cred, _ := PeerCredFromContext(ctx)
	if authHdr := strings.TrimSpace(hdr.Get("Authorization")); strings.HasPrefix(authHdr, "Bearer ") {
		cred.Token = strings.TrimPrefix(authHdr, "Bearer ")
	}
	if err := policy.Authorize(cred, required, mesh); err != nil {
		return ctx, err
	}
	return WithPeerCred(ctx, cred), nil
}

// Client calls ivmeshd LocalAPI over Unix domain socket or Windows Named Pipe via ConnectRPC.
type Client struct {
	baseURL string
	token   string
	httpCli *http.Client
	opts    []connect.ClientOption
}

// NewClient creates a ConnectRPC LocalAPI client dialing addr (Unix socket path or Windows pipe).
func NewClient(addr string, token string) *Client {
	if addr == "" {
		addr = DefaultSocketPath()
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return DialIPC(ctx, addr)
		},
	}
	return &Client{
		baseURL: "http://local-ivmeshd.sock",
		token:   token,
		httpCli: &http.Client{Transport: tr, Timeout: 30 * time.Second},
		opts:    []connect.ClientOption{connect.WithCodec(v1alpha1.VTProtoCodec{})},
	}
}

func (c *Client) withAuth(hdr http.Header) {
	if c.token != "" {
		hdr.Set("Authorization", "Bearer "+c.token)
	}
}

func callUnary[Req, Resp any](ctx context.Context, c *Client, proc string, msg *Req) (*Resp, error) {
	cli := connect.NewClient[Req, Resp](c.httpCli, c.baseURL+proc, c.opts...)
	req := connect.NewRequest(msg)
	c.withAuth(req.Header())
	resp, err := cli.CallUnary(ctx, req)
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func (c *Client) Status(ctx context.Context, req *v1alpha1.StatusRequest) (*v1alpha1.StatusResponse, error) {
	return callUnary[v1alpha1.StatusRequest, v1alpha1.StatusResponse](ctx, c, v1alpha1.ProcedureLocalAPIStatus, req)
}

func (c *Client) Up(ctx context.Context, req *v1alpha1.UpRequest) (*v1alpha1.UpResponse, error) {
	return callUnary[v1alpha1.UpRequest, v1alpha1.UpResponse](ctx, c, v1alpha1.ProcedureLocalAPIUp, req)
}

func (c *Client) Down(ctx context.Context, req *v1alpha1.DownRequest) (*v1alpha1.DownResponse, error) {
	return callUnary[v1alpha1.DownRequest, v1alpha1.DownResponse](ctx, c, v1alpha1.ProcedureLocalAPIDown, req)
}

func (c *Client) Ping(ctx context.Context, req *v1alpha1.PingRequest) (*v1alpha1.PingResponse, error) {
	return callUnary[v1alpha1.PingRequest, v1alpha1.PingResponse](ctx, c, v1alpha1.ProcedureLocalAPIPing, req)
}

func (c *Client) Netcheck(ctx context.Context, req *v1alpha1.NetcheckRequest) (*v1alpha1.NetcheckResponse, error) {
	return callUnary[v1alpha1.NetcheckRequest, v1alpha1.NetcheckResponse](ctx, c, v1alpha1.ProcedureLocalAPINetcheck, req)
}

func (c *Client) Pair(ctx context.Context, req *v1alpha1.PairRequest) (*v1alpha1.PairResponse, error) {
	return callUnary[v1alpha1.PairRequest, v1alpha1.PairResponse](ctx, c, v1alpha1.ProcedureLocalAPIPair, req)
}

func (c *Client) PairConfirm(ctx context.Context, req *v1alpha1.PairConfirmRequest) (*v1alpha1.PairConfirmResponse, error) {
	return callUnary[v1alpha1.PairConfirmRequest, v1alpha1.PairConfirmResponse](ctx, c, v1alpha1.ProcedureLocalAPIPairConfirm, req)
}

// IsPermissionDenied reports whether err is a ConnectRPC PermissionDenied error.
func IsPermissionDenied(err error) bool {
	var ce *connect.Error
	return errors.As(err, &ce) && ce.Code() == connect.CodePermissionDenied
}
