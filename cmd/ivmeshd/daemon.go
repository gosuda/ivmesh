package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/config"
	ctrlclient "gosuda.org/ivmesh/internal/control/client"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/keystore"
	"gosuda.org/ivmesh/internal/dataplane/device"
	"gosuda.org/ivmesh/internal/dataplane/engine"
	"gosuda.org/ivmesh/internal/localapi"
	"gosuda.org/ivmesh/internal/overlay/dns"
	"gosuda.org/ivmesh/internal/overlay/interop"
	"gosuda.org/ivmesh/internal/overlay/ipam"
	"gosuda.org/ivmesh/internal/overlay/multimesh"
	"gosuda.org/ivmesh/internal/overlay/osnet"
	"gosuda.org/ivmesh/internal/overlay/routing"
)

const (
	daemonVersion   = "0.1.0"
	maxPairSessions = 64
	pairSessionTTL  = 5 * time.Minute
)

type meshRuntime struct {
	name             string
	meshID           string
	tunMTU           uint32
	kemSuiteID       uint32
	classicalAllowed bool
	outboundOnly     bool
	configuredExit   string
	pool             *ipam.Pool
	lpm              *routing.LPMTable[string]
	failover         *routing.SubnetRouterSelector
	profile          *v1alpha1.MeshProfileSpec

	// opMu serializes mesh lifecycle transitions (Up/Down/Shutdown) without
	// holding Daemon.mu across network, osnet, or engine I/O.
	opMu sync.Mutex

	// stateMu protects fast snapshot fields read by Status, /metrics, Ping, and Netcheck,
	// including live eng and ivnpDest handles.
	stateMu          sync.RWMutex
	tunName          string
	selfIPv4         netip.Addr
	selfIPv6         netip.Addr
	selfNodeID       [cert.NodeIDSize]byte
	ivnpDestB32      string
	rootEpoch        uint64
	policyEpoch      uint64
	crlEpoch         uint64
	up               bool
	controlConnected bool
	acceptDNS        bool
	desiredExitNode  string
	activeExitNode   string
	activeExitNodeID [cert.NodeIDSize]byte
	dns              *dns.Responder
	peerMeta         map[[cert.NodeIDSize]byte]peerDirectoryEntry
	eng              *engine.Engine
	ivnpDest         *ivnp.Destination

	// Connected-Mode lifecycle handles (owned exclusively under opMu).
	identity        *meshIdentity
	sockCtrlPtr     atomic.Pointer[routing.SocketControlConfig]
	pathSwap        atomic.Pointer[func(ivnp.PeerRouteInfo)]
	exitRoutesReady atomic.Bool
	ivnpRouter      *ivnp.Router
	ctrlClient      *ctrlclient.Client
	dev             device.PacketDevice
	netstackDev     *device.NetstackDevice
	dnsInt          *dns.AsyncPacketInterceptor
	pskCache        *pskCache
	runCtx          context.Context
	runCancel       context.CancelFunc
	runWG           sync.WaitGroup
	epSeq           atomic.Uint64
}

type pairSession struct {
	id        string
	mesh      string
	sasCode   string
	peerAddr  string
	confirmed bool
	epoch     uint64
	createdAt time.Time
}

// Daemon is the core ivmeshd multi-mesh daemon implementing localapi.Service.
type Daemon struct {
	cfg          *v1alpha1.NodeConfig
	logger       *slog.Logger
	mm           *multimesh.Manager
	ks           keystore.KeyStore
	closeKS      func() error
	osnetCfg     osnet.Configurator
	authPolicy   *localapi.AuthPolicy
	hostRoutesFn func() ([]ipam.RouteEntry, error)
	nowFn        func() time.Time

	mu           sync.RWMutex
	meshes       map[string]*meshRuntime
	pairSessions map[string]*pairSession
	reqCounter   atomic.Uint64

	ipcListener   net.Listener
	ipcServer     *http.Server
	metricsLn     net.Listener
	metricsServer *http.Server
}

// NewDaemon initializes an ivmeshd Daemon from a validated v1alpha1.NodeConfig.
func NewDaemon(cfg *v1alpha1.NodeConfig, logger *slog.Logger) (*Daemon, error) {
	return newDaemonWithDeps(cfg, logger, ipam.LocalInterfaceRoutes, time.Now)
}

func newDaemonWithDeps(
	cfg *v1alpha1.NodeConfig,
	logger *slog.Logger,
	hostRoutesFn func() ([]ipam.RouteEntry, error),
	nowFn func() time.Time,
) (*Daemon, error) {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	if cfg == nil {
		cfg = defaultNodeConfig()
	}
	config.ApplyNodeConfigDefaults(cfg)
	if err := config.ValidateNodeConfig(cfg); err != nil {
		return nil, err
	}
	if cfg.Spec.MetricsListenAddr != "" {
		if err := validateLoopbackListenAddr(cfg.Spec.MetricsListenAddr); err != nil {
			return nil, err
		}
	}
	if hostRoutesFn == nil {
		hostRoutesFn = ipam.LocalInterfaceRoutes
	}
	if nowFn == nil {
		nowFn = time.Now
	}

	ks, closeKS, err := openDaemonKeyStore(cfg.Spec)
	if err != nil {
		return nil, err
	}
	var osnetCfg osnet.Configurator
	if cfg.Spec.UserspaceMode {
		osnetCfg = osnet.NewNoopConfigurator()
	} else {
		osnetCfg = osnet.New(osnet.Options{
			StateDir: cfg.Spec.StateDir,
			Logger:   logger,
		})
	}

	d := &Daemon{
		cfg:          cfg,
		logger:       logger,
		mm:           multimesh.NewManager("tailscale0", "wt0"),
		ks:           ks,
		closeKS:      closeKS,
		osnetCfg:     osnetCfg,
		meshes:       make(map[string]*meshRuntime),
		pairSessions: make(map[string]*pairSession),
		hostRoutesFn: hostRoutesFn,
		nowFn:        nowFn,
		authPolicy: &localapi.AuthPolicy{
			AllowSameUID: true,
			DaemonUID:    uint32(os.Getuid()),
			MeshScopes:   make(map[string]localapi.MeshScope),
		},
	}

	for i, mount := range cfg.Spec.Meshes {
		if err := d.mountMeshLocked(i, mount); err != nil {
			_ = closeKS()
			return nil, err
		}
	}
	return d, nil
}

func validateLoopbackListenAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("ivmeshd: invalid metricsListenAddr %q: %w", addr, err)
	}
	h := strings.TrimSpace(host)
	if h == "" {
		return fmt.Errorf("ivmeshd: metricsListenAddr %q must bind a loopback address", addr)
	}
	if strings.EqualFold(h, "localhost") {
		return nil
	}
	ip, err := netip.ParseAddr(h)
	if err != nil || !ip.IsLoopback() {
		return fmt.Errorf("ivmeshd: metricsListenAddr %q must bind a loopback address", addr)
	}
	return nil
}

func extractMeshRootCAPubKey(prof *v1alpha1.MeshProfileSpec) ([]byte, error) {
	if prof == nil || prof.TrustBundle == nil || len(prof.TrustBundle.BodyBytes) == 0 {
		return nil, nil
	}
	var body v1alpha1.ReplicaTrustBundleBody
	if err := body.UnmarshalVT(prof.TrustBundle.BodyBytes); err != nil {
		return nil, fmt.Errorf("ivmeshd: decode trustBundle body: %w", err)
	}
	if len(body.RootPublicKey) == 0 {
		return nil, fmt.Errorf("ivmeshd: trustBundle body missing rootPublicKey")
	}
	return body.RootPublicKey, nil
}

func defaultNodeConfig() *v1alpha1.NodeConfig {
	return &v1alpha1.NodeConfig{
		ApiVersion: v1alpha1.APIVersion,
		Kind:       v1alpha1.KindNodeConfig,
		Metadata:   &v1alpha1.ObjectMeta{Name: "local-node"},
		Spec: &v1alpha1.NodeConfigSpec{
			UserspaceMode:     true,
			StrictCoexistence: true,
			AllowLanAccess:    true,
			LinuxRoutingTable: v1alpha1.DefaultLinuxRoutingTable,
			LinuxFwmark:       v1alpha1.DefaultLinuxFWMark,
		},
	}
}

func resolveMeshProfile(mount *v1alpha1.MeshMount) (*v1alpha1.MeshProfileSpec, error) {
	if mount.InlineProfile != nil {
		return mount.InlineProfile, nil
	}
	if mount.ProfilePath != "" {
		loaded, err := config.LoadMeshProfileFile(mount.ProfilePath)
		if err != nil {
			return nil, err
		}
		return loaded.Spec, nil
	}
	return &v1alpha1.MeshProfileSpec{
		MeshId:      mount.Name,
		IvnpNetId:   v1alpha1.DefaultIVNPNetID,
		Ipv4Cidr:    v1alpha1.DefaultIPv4CIDR,
		Ipv6Enabled: true,
		TunMtu:      v1alpha1.DefaultTUNMTU,
		KemSuiteId:  uint32(v1alpha1.KEMSuiteP521MLKEM1024),
		SignSuiteId: uint32(v1alpha1.SignSuiteMLDSA87Ed448),
	}, nil
}

func initMeshIPAM(meshName, meshID string, prof *v1alpha1.MeshProfileSpec) (*ipam.Pool, error) {
	var v4Pfx netip.Prefix
	if prof.Ipv4Cidr != "" {
		var err error
		v4Pfx, err = netip.ParsePrefix(prof.Ipv4Cidr)
		if err != nil {
			return nil, fmt.Errorf("ivmeshd: invalid IPv4 CIDR %q: %w", prof.Ipv4Cidr, err)
		}
	}
	var v6Pfx netip.Prefix
	if prof.Ipv6UlaPrefix != "" {
		var err error
		v6Pfx, err = netip.ParsePrefix(prof.Ipv6UlaPrefix)
		if err != nil {
			return nil, fmt.Errorf("ivmeshd: invalid IPv6 ULA prefix %q: %w", prof.Ipv6UlaPrefix, err)
		}
	}
	ipv4Only := prof.StrictCamouflage || !prof.Ipv6Enabled
	var rootCAPubKey []byte
	if !ipv4Only && !v6Pfx.IsValid() {
		var err error
		rootCAPubKey, err = extractMeshRootCAPubKey(prof)
		if err != nil {
			return nil, fmt.Errorf("ivmeshd: mesh %q: %w", meshName, err)
		}
		if len(rootCAPubKey) == 0 {
			return nil, fmt.Errorf("ivmeshd: mesh %q requires trustBundle rootPublicKey or explicit ipv6UlaPrefix when IPv6 is enabled", meshName)
		}
	}
	pool, err := ipam.NewPool(ipam.Config{
		IPv4Prefix:       v4Pfx,
		IPv6Prefix:       v6Pfx,
		IPv4Only:         ipv4Only,
		MeshRootCAPubKey: rootCAPubKey,
		MeshUUID:         []byte(meshID),
	})
	if err != nil {
		return nil, fmt.Errorf("ivmeshd: init IPAM for %q: %w", meshName, err)
	}
	return pool, nil
}

func buildSubnetRouteSpecs(mount *v1alpha1.MeshMount) ([]multimesh.SubnetRouteSpec, error) {
	if mount.RoutePriority > math.MaxInt32 {
		return nil, fmt.Errorf("ivmeshd: mesh %q routePriority %d exceeds int32 maximum", mount.Name, mount.RoutePriority)
	}
	subSpecs := make([]multimesh.SubnetRouteSpec, 0, len(mount.AdvertiseRoutes))
	for _, r := range mount.AdvertiseRoutes {
		p, err := netip.ParsePrefix(r)
		if err != nil {
			return nil, fmt.Errorf("ivmeshd: mesh %q invalid advertiseRoute %q: %w", mount.Name, r, err)
		}
		np, ok := routing.NormalizePrefix(p)
		if !ok {
			return nil, fmt.Errorf("ivmeshd: mesh %q invalid advertiseRoute %q", mount.Name, r)
		}
		subSpecs = append(subSpecs, multimesh.SubnetRouteSpec{
			Prefix:        np,
			HasPriority:   true,
			RoutePriority: int32(mount.RoutePriority),
		})
	}
	return subSpecs, nil
}

func (d *Daemon) registerMeshScopeLocked(mount *v1alpha1.MeshMount) {
	if len(mount.AllowedUids) == 0 && len(mount.AllowedGids) == 0 {
		return
	}
	scope := localapi.MeshScope{
		AllowedUIDs: make(map[uint32]bool, len(mount.AllowedUids)),
		AllowedGIDs: make(map[uint32]bool, len(mount.AllowedGids)),
	}
	for _, u := range mount.AllowedUids {
		scope.AllowedUIDs[u] = true
	}
	for _, g := range mount.AllowedGids {
		scope.AllowedGIDs[g] = true
	}
	d.authPolicy.MeshScopes[mount.Name] = scope
}

func newMeshRuntime(mount *v1alpha1.MeshMount, meshID, tunName string, prof *v1alpha1.MeshProfileSpec, pool *ipam.Pool, selfAlloc ipam.Allocation) *meshRuntime {
	mtu := prof.TunMtu
	if mtu == 0 {
		mtu = v1alpha1.DefaultTUNMTU
	}
	connectedCapable := hasVotingTrustBundle(prof)
	rt := &meshRuntime{
		name:             mount.Name,
		meshID:           meshID,
		tunName:          tunName,
		tunMTU:           mtu,
		kemSuiteID:       prof.KemSuiteId,
		classicalAllowed: prof.AllowClassicalDowngrade,
		outboundOnly:     mount.OutboundOnly,
		configuredExit:   strings.TrimSpace(mount.ExitNode),
		acceptDNS:        mount.AcceptDns || prof.Dns != nil,
		selfIPv4:         selfAlloc.IPv4,
		selfIPv6:         selfAlloc.IPv6,
		up:               !connectedCapable,
		controlConnected: !connectedCapable,
		activeExitNode: func() string {
			if connectedCapable {
				return ""
			}
			return mount.ExitNode
		}(),
		pool: pool,
		dns: dns.NewResponder(dns.Config{
			MeshSlug:     mount.Name,
			DomainSuffix: dnsDomainSuffix(prof.Dns),
			ServiceIPv4:  pool.ServiceIPv4(),
			ServiceIPv6:  pool.ServiceIPv6(),
			IPv4Only:     prof.StrictCamouflage || !prof.Ipv6Enabled,
		}),
		lpm:      routing.NewLPMTable[string](),
		failover: routing.NewSubnetRouterSelector(),
		profile:  prof,
		peerMeta: make(map[[cert.NodeIDSize]byte]peerDirectoryEntry),
	}
	if selfAlloc.IPv4.IsValid() {
		rt.lpm.Insert(netip.PrefixFrom(selfAlloc.IPv4, 32), "self")
	}
	if selfAlloc.IPv6.IsValid() {
		rt.lpm.Insert(netip.PrefixFrom(selfAlloc.IPv6, 128), "self")
	}
	return rt
}

func (d *Daemon) mountMeshLocked(idx int, mount *v1alpha1.MeshMount) error {
	prof, err := resolveMeshProfile(mount)
	if err != nil {
		return err
	}
	tunName := mount.TunName
	if tunName == "" {
		tunName = fmt.Sprintf("ivm%d", idx)
	}
	meshID := prof.MeshId
	if meshID == "" {
		meshID = mount.Name
	}

	pool, err := initMeshIPAM(mount.Name, meshID, prof)
	if err != nil {
		return err
	}
	hostRoutes, err := d.hostRoutesFn()
	if err != nil {
		return fmt.Errorf("ivmeshd: enumerate host routes for %q: %w", mount.Name, err)
	}

	coex := interop.CheckLevel1Coexistence(interop.CoexistenceCheckInput{
		MeshTUNName:          tunName,
		MeshPrefixes:         pool.Prefixes(),
		LinuxRoutingTable:    int(d.cfg.Spec.LinuxRoutingTable),
		LinuxFwMark:          d.cfg.Spec.LinuxFwmark,
		StrictCoexistence:    d.cfg.Spec.StrictCoexistence,
		IVMeshExitNodeActive: mount.ExitNode != "",
		ExistingHostRoutes:   hostRoutes,
		DomainSuffix:         dnsDomainSuffix(prof.Dns),
	})
	if !coex.OK() {
		return coex.Err()
	}

	subSpecs, err := buildSubnetRouteSpecs(mount)
	if err != nil {
		return err
	}
	if err := d.mm.Mount(multimesh.MeshMount{
		MeshID:         meshID,
		Slug:           mount.Name,
		TUNName:        tunName,
		PrimaryCIDRs:   pool.Prefixes(),
		SubnetRoutes:   subSpecs,
		ExitNodeActive: mount.ExitNode != "",
	}); err != nil {
		return err
	}

	selfAlloc, err := pool.Allocate("self")
	if err != nil {
		return err
	}
	d.meshes[mount.Name] = newMeshRuntime(mount, meshID, tunName, prof, pool, selfAlloc)
	d.registerMeshScopeLocked(mount)
	return nil
}

func dnsDomainSuffix(cfg *v1alpha1.DnsConfig) string {
	if cfg != nil && cfg.DomainSuffix != "" {
		return cfg.DomainSuffix
	}
	return v1alpha1.DefaultDomainSuffix
}

// Start binds the LocalAPI IPC listener and optional loopback Prometheus /metrics server.
func (d *Daemon) Start(socketPath string) error {
	if socketPath == "" {
		socketPath = d.cfg.Spec.LocalApiSocket
	}
	if socketPath == "" {
		socketPath = localapi.DefaultSocketPath()
	}
	ln, err := localapi.ListenIPC(socketPath)
	if err != nil {
		return fmt.Errorf("ivmeshd: listen LocalAPI %q: %w", socketPath, err)
	}
	srv := localapi.NewServer(d, d.authPolicy).NewHTTPServer()
	d.ipcListener = ln
	d.ipcServer = srv
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			d.logger.Error("LocalAPI server error", "err", err)
		}
	}()

	if metricsAddr := d.cfg.Spec.MetricsListenAddr; metricsAddr != "" {
		if err := validateLoopbackListenAddr(metricsAddr); err != nil {
			_ = d.Shutdown(context.Background())
			return err
		}
		mln, err := net.Listen("tcp", metricsAddr)
		if err != nil {
			_ = d.Shutdown(context.Background())
			return fmt.Errorf("ivmeshd: listen metrics %q: %w", metricsAddr, err)
		}
		mux := http.NewServeMux()
		mux.HandleFunc("GET /metrics", d.handleMetrics)
		msrv := &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		d.metricsLn = mln
		d.metricsServer = msrv
		go func() {
			_ = msrv.Serve(mln)
		}()
	}
	return nil
}

// MetricsAddr returns the bound metrics listener address (or empty if disabled).
func (d *Daemon) MetricsAddr() string {
	if d.metricsLn == nil {
		return ""
	}
	return d.metricsLn.Addr().String()
}

// Shutdown stops LocalAPI and metrics listeners first, then performs strict
// reverse teardown across all connected meshes, OSNet rollback, and KeyStore close.
func (d *Daemon) Shutdown(ctx context.Context) error {
	var firstErr error
	recordErr := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	if d.ipcServer != nil {
		recordErr(d.ipcServer.Shutdown(ctx))
	}
	if d.metricsServer != nil {
		recordErr(d.metricsServer.Shutdown(ctx))
	}

	d.mu.RLock()
	meshes := make([]*meshRuntime, 0, len(d.meshes))
	for _, m := range d.meshes {
		meshes = append(meshes, m)
	}
	d.mu.RUnlock()

	for _, m := range meshes {
		m.opMu.Lock()
		d.deactivateConnectedMeshLocked(ctx, m)
		m.opMu.Unlock()
	}
	if d.osnetCfg != nil {
		recordErr(d.osnetCfg.Close(ctx))
	}
	if d.closeKS != nil {
		recordErr(d.closeKS())
	}
	return firstErr
}

func (d *Daemon) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	d.mu.RLock()
	meshes := make([]*meshRuntime, 0, len(d.meshes))
	for _, m := range d.meshes {
		meshes = append(meshes, m)
	}
	d.mu.RUnlock()

	meshCount := len(meshes)
	upCount := 0
	var totalPeers, activeSessions int
	var hsOK, rekeysOK, aclDrops, authDrops, spoofDrops uint64
	for _, m := range meshes {
		m.stateMu.RLock()
		isUp := m.up
		eng := m.eng
		m.stateMu.RUnlock()
		if isUp {
			upCount++
		}
		if eng != nil {
			st := eng.Stats()
			hsOK += st.HandshakesOK
			rekeysOK += st.RekeysOK
			aclDrops += st.ACLDrops
			authDrops += st.AuthDrops
			spoofDrops += st.SpoofDrops
			for _, ps := range eng.ListPeerStats() {
				totalPeers++
				if ps.HasSession && !ps.Revoked {
					activeSessions++
				}
			}
		}
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "# HELP ivmesh_meshes_mounted Number of mounted meshes\n")
	fmt.Fprintf(w, "# TYPE ivmesh_meshes_mounted gauge\nivmesh_meshes_mounted %d\n", meshCount)
	fmt.Fprintf(w, "# HELP ivmesh_meshes_up Number of active meshes\n")
	fmt.Fprintf(w, "# TYPE ivmesh_meshes_up gauge\nivmesh_meshes_up %d\n", upCount)
	fmt.Fprintf(w, "# HELP ivmesh_localapi_requests_total Total LocalAPI RPC calls\n")
	fmt.Fprintf(w, "# TYPE ivmesh_localapi_requests_total counter\nivmesh_localapi_requests_total %d\n", d.reqCounter.Load())
	fmt.Fprintf(w, "# HELP ivmesh_peers_total Total registered mesh peers\n")
	fmt.Fprintf(w, "# TYPE ivmesh_peers_total gauge\nivmesh_peers_total %d\n", totalPeers)
	fmt.Fprintf(w, "# HELP ivmesh_peers_active_sessions Active Cat-5 peer sessions\n")
	fmt.Fprintf(w, "# TYPE ivmesh_peers_active_sessions gauge\nivmesh_peers_active_sessions %d\n", activeSessions)
	fmt.Fprintf(w, "# HELP ivmesh_engine_handshakes_ok_total Successful Cat-5 peer handshakes\n")
	fmt.Fprintf(w, "# TYPE ivmesh_engine_handshakes_ok_total counter\nivmesh_engine_handshakes_ok_total %d\n", hsOK)
	fmt.Fprintf(w, "# HELP ivmesh_engine_rekeys_ok_total Successful Cat-5 soft rekeys\n")
	fmt.Fprintf(w, "# TYPE ivmesh_engine_rekeys_ok_total counter\nivmesh_engine_rekeys_ok_total %d\n", rekeysOK)
	fmt.Fprintf(w, "# HELP ivmesh_engine_acl_drops_total Data-plane packets dropped by ACL\n")
	fmt.Fprintf(w, "# TYPE ivmesh_engine_acl_drops_total counter\nivmesh_engine_acl_drops_total %d\n", aclDrops)
	fmt.Fprintf(w, "# HELP ivmesh_engine_auth_drops_total Data-plane packets dropped by AEAD authentication\n")
	fmt.Fprintf(w, "# TYPE ivmesh_engine_auth_drops_total counter\nivmesh_engine_auth_drops_total %d\n", authDrops)
	fmt.Fprintf(w, "# HELP ivmesh_engine_spoof_drops_total Data-plane packets dropped for source IP spoofing\n")
	fmt.Fprintf(w, "# TYPE ivmesh_engine_spoof_drops_total counter\nivmesh_engine_spoof_drops_total %d\n", spoofDrops)
}

// localapi.Service implementation.

func (d *Daemon) authorizeMesh(ctx context.Context, required localapi.Role, mesh string) error {
	cred, _ := localapi.PeerCredFromContext(ctx)
	return d.authPolicy.Authorize(cred, required, mesh)
}

func (d *Daemon) resolveMountedMeshLocked(ctx context.Context, required localapi.Role, meshName string) (*meshRuntime, error) {
	if meshName == "" {
		meshName = d.firstMeshNameLocked()
	}
	if err := d.authorizeMesh(ctx, required, meshName); err != nil {
		return nil, err
	}
	m, ok := d.meshes[meshName]
	if !ok {
		return nil, fmt.Errorf("ivmeshd: mesh %q not mounted", meshName)
	}
	return m, nil
}

// ResolvePairSessionMesh implements localapi.PairSessionMeshResolver so LocalAPI
// can authorize PairConfirm against the session's owning mesh.
func (d *Daemon) ResolvePairSessionMesh(sessionID string) (string, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	ps, ok := d.pairSessions[sessionID]
	if !ok {
		return "", false
	}
	if d.nowFn().Sub(ps.createdAt) > pairSessionTTL {
		return "", false
	}
	return ps.mesh, true
}

func (d *Daemon) prunePairSessionsLocked(now time.Time) {
	for id, ps := range d.pairSessions {
		if now.Sub(ps.createdAt) > pairSessionTTL {
			delete(d.pairSessions, id)
		}
	}
}

func (d *Daemon) Status(ctx context.Context, req *v1alpha1.StatusRequest) (*v1alpha1.StatusResponse, error) {
	d.reqCounter.Add(1)
	d.mu.RLock()
	filter := req.GetMesh()
	if filter != "" {
		if err := d.authorizeMesh(ctx, localapi.RoleReadOnly, filter); err != nil {
			d.mu.RUnlock()
			return nil, err
		}
	}
	names := make([]string, 0, len(d.meshes))
	for name := range d.meshes {
		if filter != "" && filter != name {
			continue
		}
		if d.authorizeMesh(ctx, localapi.RoleReadOnly, name) != nil {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	ordered := make([]*meshRuntime, 0, len(names))
	for _, name := range names {
		ordered = append(ordered, d.meshes[name])
	}
	d.mu.RUnlock()

	resp := &v1alpha1.StatusResponse{
		DaemonVersion: daemonVersion,
		UserspaceMode: d.cfg.Spec.UserspaceMode,
	}
	for _, m := range ordered {
		resp.Meshes = append(resp.Meshes, snapshotMeshStatus(m))
	}
	return resp, nil
}

func snapshotMeshStatus(m *meshRuntime) *v1alpha1.MeshStatus {
	m.stateMu.RLock()
	ms := &v1alpha1.MeshStatus{
		Mesh:                     m.name,
		MeshId:                   m.meshID,
		TunName:                  m.tunName,
		TunMtu:                   m.tunMTU,
		KemSuiteId:               m.kemSuiteID,
		ClassicalDowngradeActive: m.classicalAllowed && m.kemSuiteID == uint32(v1alpha1.KEMSuiteP521Classical),
		RootEpoch:                m.rootEpoch,
		PolicyEpoch:              m.policyEpoch,
		CrlEpoch:                 m.crlEpoch,
		ActiveExitNode:           m.activeExitNode,
		ControlConnected:         m.controlConnected,
		IvnpDestB32:              m.ivnpDestB32,
	}
	if m.selfNodeID != ([cert.NodeIDSize]byte{}) {
		ms.SelfNodeId = bytes.Clone(m.selfNodeID[:])
	}
	if m.selfIPv4.IsValid() {
		ms.SelfIpv4 = m.selfIPv4.String()
	}
	if m.selfIPv6.IsValid() {
		ms.SelfIpv6 = m.selfIPv6.String()
	}
	eng := m.eng
	metaSnap := make(map[[cert.NodeIDSize]byte]peerDirectoryEntry, len(m.peerMeta))
	maps.Copy(metaSnap, m.peerMeta)
	m.stateMu.RUnlock()

	if eng != nil {
		statsByID := make(map[[cert.NodeIDSize]byte]engine.PeerStats)
		for _, ps := range eng.ListPeerStats() {
			statsByID[ps.NodeID] = ps
		}
		peerIDs := make([][cert.NodeIDSize]byte, 0, len(metaSnap))
		for id := range metaSnap {
			peerIDs = append(peerIDs, id)
		}
		sort.Slice(peerIDs, func(i, j int) bool {
			return bytes.Compare(peerIDs[i][:], peerIDs[j][:]) < 0
		})
		for _, id := range peerIDs {
			pe := metaSnap[id]
			ps := statsByID[id]
			isRelayed := ps.Path.Route.OutboundHops > 0
			item := &v1alpha1.PeerStatus{
				NodeId:         bytes.Clone(id[:]),
				Hostname:       pe.hostname,
				Tags:           append([]string(nil), pe.tags...),
				KemSuiteId:     m.kemSuiteID,
				Direct:         ps.HasSession && !isRelayed,
				Relayed:        ps.HasSession && isRelayed,
				SrttMillis:     ps.Path.Route.SRTT.Milliseconds(),
				EffectiveL3Mtu: uint32(max(0, ps.Path.EffectiveBudget)),
				RxBytes:        ps.RxBytes,
				TxBytes:        ps.TxBytes,
			}
			if pe.meshIPv4.IsValid() {
				item.MeshIpv4 = pe.meshIPv4.String()
			}
			if pe.meshIPv6.IsValid() {
				item.MeshIpv6 = pe.meshIPv6.String()
			}
			ms.Peers = append(ms.Peers, item)
		}
	}
	return ms
}

func (d *Daemon) Up(ctx context.Context, req *v1alpha1.UpRequest) (*v1alpha1.UpResponse, error) {
	d.reqCounter.Add(1)
	d.mu.RLock()
	m, err := d.resolveMountedMeshLocked(ctx, localapi.RoleAdmin, req.GetMesh())
	d.mu.RUnlock()
	if err != nil {
		return nil, err
	}

	if hasVotingTrustBundle(m.profile) {
		return d.activateConnectedMesh(ctx, m, req)
	}

	// Standalone / offline mode preserves existing LocalAPI behavior.
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if req.GetExitNode() != "" {
		if err := d.mm.SetExitNode(m.meshID, true); err != nil {
			return nil, err
		}
		m.stateMu.Lock()
		m.activeExitNode = req.GetExitNode()
		m.stateMu.Unlock()
	}
	m.stateMu.Lock()
	m.up = true
	m.controlConnected = true
	tun := m.tunName
	m.stateMu.Unlock()
	return &v1alpha1.UpResponse{
		Ok:      true,
		Message: fmt.Sprintf("mesh %s is up (%s)", m.name, tun),
	}, nil
}

func (d *Daemon) Down(ctx context.Context, req *v1alpha1.DownRequest) (*v1alpha1.DownResponse, error) {
	d.reqCounter.Add(1)
	d.mu.RLock()
	m, err := d.resolveMountedMeshLocked(ctx, localapi.RoleAdmin, req.GetMesh())
	d.mu.RUnlock()
	if err != nil {
		return nil, err
	}

	m.opMu.Lock()
	defer m.opMu.Unlock()
	if hasVotingTrustBundle(m.profile) || m.eng != nil || m.ivnpRouter != nil {
		d.deactivateConnectedMeshLocked(ctx, m)
		return &v1alpha1.DownResponse{Ok: true}, nil
	}

	m.stateMu.Lock()
	m.up = false
	m.controlConnected = false
	hadExit := m.activeExitNode != ""
	m.activeExitNode = ""
	m.stateMu.Unlock()
	if hadExit {
		_ = d.mm.SetExitNode(m.meshID, false)
	}
	return &v1alpha1.DownResponse{Ok: true}, nil
}

func (d *Daemon) Pair(ctx context.Context, req *v1alpha1.PairRequest) (*v1alpha1.PairResponse, error) {
	d.reqCounter.Add(1)

	d.mu.Lock()
	defer d.mu.Unlock()

	m, err := d.resolveMountedMeshLocked(ctx, localapi.RoleAdmin, req.GetMesh())
	if err != nil {
		return nil, err
	}
	meshName := m.name

	now := d.nowFn()
	d.prunePairSessionsLocked(now)
	if len(d.pairSessions) >= maxPairSessions {
		return nil, fmt.Errorf("ivmeshd: too many pending pair sessions")
	}

	var raw [20]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, fmt.Errorf("ivmeshd: generate pair session entropy: %w", err)
	}
	sessID := hex.EncodeToString(raw[:16]) // 128-bit hex session ID
	sas := hex.EncodeToString(raw[16:20])

	d.pairSessions[sessID] = &pairSession{
		id:        sessID,
		mesh:      meshName,
		sasCode:   sas,
		peerAddr:  req.GetPeerAddr(),
		createdAt: now,
	}

	return &v1alpha1.PairResponse{
		PairSessionId: sessID,
		SasCode:       sas,
		Confirmed:     false,
	}, nil
}

func (d *Daemon) PairConfirm(ctx context.Context, req *v1alpha1.PairConfirmRequest) (*v1alpha1.PairConfirmResponse, error) {
	d.reqCounter.Add(1)
	d.mu.Lock()
	defer d.mu.Unlock()

	d.prunePairSessionsLocked(d.nowFn())
	ps, ok := d.pairSessions[req.GetPairSessionId()]
	if !ok {
		return nil, fmt.Errorf("ivmeshd: unknown pair session %q", req.GetPairSessionId())
	}
	if err := d.authorizeMesh(ctx, localapi.RoleAdmin, ps.mesh); err != nil {
		return nil, err
	}
	delete(d.pairSessions, ps.id)
	if !req.GetAccept() {
		return &v1alpha1.PairConfirmResponse{Ok: false}, nil
	}
	return &v1alpha1.PairConfirmResponse{Ok: true, PskEpoch: 1}, nil
}

func (d *Daemon) firstMeshNameLocked() string {
	names := make([]string, 0, len(d.meshes))
	for k := range d.meshes {
		names = append(names, k)
	}
	sort.Strings(names)
	if len(names) == 0 {
		return ""
	}
	return names[0]
}
