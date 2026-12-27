package interop

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"gosuda.org/ivmesh/internal/dataplane/acl"
	"gosuda.org/ivmesh/internal/dataplane/l3"
	"gosuda.org/ivmesh/internal/overlay/multimesh"
	"gosuda.org/ivmesh/internal/overlay/routing"
)

const (
	defaultMaxInboundConns = 256
	defaultBridgeDialTTL   = 10 * time.Second
	defaultBridgeIdleTTL   = 2 * time.Minute
)

var (
	ErrSourceOutsideInteropCIDR = errors.New("interop/bridge: remote address outside approved interop zone CIDR")
	ErrInteropDowngradeDenied   = errors.New("interop/bridge: ACL denied flow (allowInteropDowngrade required)")
	ErrUnsupportedProtocol      = errors.New("interop/bridge: unsupported transport protocol")
)

// BridgeConfig configures a Level 2 dual-homed gateway bridge between an ivmesh mesh
// and a legacy Tailscale or NetBird Interop Zone.
type BridgeConfig struct {
	ZoneName         string // e.g. "zone:interop-ts"
	LegacyInterface  string // e.g. "tailscale0" or "wt0"
	MeshInterface    string // e.g. "ivm0"
	InteropZoneCIDRs []netip.Prefix
	MeshCIDRs        []netip.Prefix
	// NonSNATOutbound enables symmetric routing (when ivmesh CIDRs are advertised back to legacy).
	NonSNATOutbound bool
	Policy          *acl.CompiledPolicy
	// DialLegacy dials the legacy network (gvisor egress -> host socket bound to LegacyInterface).
	DialLegacy func(ctx context.Context, network, address string) (net.Conn, error)
	// DialMesh dials the ivmesh overlay target carrying the legacy RemoteAddr principal.
	DialMesh func(ctx context.Context, srcIP netip.Addr, dstAddr netip.AddrPort) (net.Conn, error)
	// MaxInboundConns caps concurrent ServeInboundForwarder connections (default 256).
	MaxInboundConns int
	// DialTimeout bounds inbound DialMesh attempts (default 10s).
	DialTimeout time.Duration
	// IdleTimeout bounds per-connection read/write idle periods (default 2m).
	IdleTimeout time.Duration
}

// GatewayBridge implements Level 2 cross-platform gvisor/explicit-listener bridging
// enforcing Interop Zone CIDR containment, allowInteropDowngrade ACLs, and pre-connect
// egress filtering.
type GatewayBridge struct {
	cfg          BridgeConfig
	egressFilter *routing.EgressFilter
	mu           sync.RWMutex
	policy       *acl.CompiledPolicy
}

// NewGatewayBridge creates a Level 2 GatewayBridge.
func NewGatewayBridge(cfg BridgeConfig) (*GatewayBridge, error) {
	if cfg.ZoneName == "" {
		return nil, fmt.Errorf("interop/bridge: ZoneName is required")
	}
	if len(cfg.InteropZoneCIDRs) == 0 {
		return nil, fmt.Errorf("interop/bridge: at least one approved InteropZoneCIDR is required")
	}
	normInterop := make([]netip.Prefix, 0, len(cfg.InteropZoneCIDRs))
	for _, p := range cfg.InteropZoneCIDRs {
		np, ok := routing.NormalizePrefix(p)
		if !ok {
			return nil, fmt.Errorf("interop/bridge: invalid InteropZoneCIDR %q", p)
		}
		normInterop = append(normInterop, np)
	}
	cfg.InteropZoneCIDRs = normInterop
	if len(cfg.MeshCIDRs) > 0 {
		normMesh := make([]netip.Prefix, 0, len(cfg.MeshCIDRs))
		for _, p := range cfg.MeshCIDRs {
			np, ok := routing.NormalizePrefix(p)
			if !ok {
				return nil, fmt.Errorf("interop/bridge: invalid MeshCIDR %q", p)
			}
			normMesh = append(normMesh, np)
		}
		cfg.MeshCIDRs = normMesh
	}
	if cfg.MaxInboundConns <= 0 {
		cfg.MaxInboundConns = defaultMaxInboundConns
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = defaultBridgeDialTTL
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = defaultBridgeIdleTTL
	}
	if cfg.DialLegacy == nil {
		var d net.Dialer
		cfg.DialLegacy = d.DialContext
	}
	ef := routing.NewEgressFilter(routing.EgressFilterConfig{
		Mode:                 routing.EgressModeInteropZone,
		ApprovedInteropCIDRs: cfg.InteropZoneCIDRs,
		BindInterface:        cfg.LegacyInterface,
	})
	return &GatewayBridge{
		cfg:          cfg,
		egressFilter: ef,
		policy:       cfg.Policy,
	}, nil
}

// UpdatePolicy atomically updates the compiled MeshPolicy used for Interop Zone checks.
func (b *GatewayBridge) UpdatePolicy(p *acl.CompiledPolicy) {
	b.mu.Lock()
	b.policy = p
	b.mu.Unlock()
}

// DialOutbound handles an ivmesh -> legacy flow:
//  1. Verifies ACL allows srcPrincipal -> zone:<name> with allowInteropDowngrade: true.
//  2. Verifies destination IP passes the pre-connect EgressFilter (addr.Unmap + InteropZoneCIDR).
//  3. Dials the legacy endpoint (SNATed by gvisor/host socket unless NonSNATOutbound is enabled).
func (b *GatewayBridge) DialOutbound(ctx context.Context, src acl.Principal, proto routing.EgressProto, dst netip.AddrPort) (net.Conn, error) {
	var ipProto uint8
	var netName string
	switch proto {
	case routing.EgressProtoTCP:
		ipProto = l3.ProtoTCP
		netName = "tcp"
	case routing.EgressProtoUDP:
		ipProto = l3.ProtoUDP
		netName = "udp"
	case routing.EgressProtoICMP:
		return nil, fmt.Errorf("%w: %s not supported by GatewayBridge.DialOutbound", ErrUnsupportedProtocol, proto)
	default:
		return nil, fmt.Errorf("%w: %d", ErrUnsupportedProtocol, proto)
	}

	if err := b.egressFilter.Check(proto, dst.Addr()); err != nil {
		return nil, err
	}
	dstIP := dst.Addr().WithZone("").Unmap()

	b.mu.RLock()
	pol := b.policy
	b.mu.RUnlock()

	if pol == nil {
		return nil, ErrInteropDowngradeDenied
	}
	dstPrincipal := acl.Principal{
		IP:   dstIP,
		Zone: b.cfg.ZoneName,
	}
	dec := pol.Evaluate(src, dstPrincipal, ipProto, dst.Port())
	if !dec.Allowed {
		return nil, fmt.Errorf("%w: rule=%s", ErrInteropDowngradeDenied, dec.MatchedRuleID)
	}

	return b.cfg.DialLegacy(ctx, netName, netip.AddrPortFrom(dstIP, dst.Port()).String())
}

// AuthorizeInbound validates a legacy -> ivmesh flow arriving on an explicit bridge listener:
//   - Verifies RemoteAddr lies inside the approved Interop Zone CIDR (unmapped).
//   - Strips any host tags and classifies source strictly as zone:<name>.
//   - Enforces allowInteropDowngrade: true against target MeshPrincipal.
func (b *GatewayBridge) AuthorizeInbound(remoteIP netip.Addr, target acl.Principal, ipProto uint8, dstPort uint16) error {
	if !remoteIP.IsValid() || remoteIP.Zone() != "" {
		return ErrSourceOutsideInteropCIDR
	}
	remoteIP = remoteIP.WithZone("").Unmap()
	inZone := false
	for _, pfx := range b.cfg.InteropZoneCIDRs {
		if pfx.Contains(remoteIP) {
			inZone = true
			break
		}
	}
	if !inZone {
		return fmt.Errorf("%w: %s", ErrSourceOutsideInteropCIDR, remoteIP)
	}

	b.mu.RLock()
	pol := b.policy
	b.mu.RUnlock()
	if pol == nil {
		return ErrInteropDowngradeDenied
	}

	// Never masquerade as the bridge's Cat-5 host IP or tags; principal is strictly zone:<name>.
	srcPrincipal := acl.Principal{
		IP:   remoteIP,
		Zone: b.cfg.ZoneName,
	}
	dec := pol.Evaluate(srcPrincipal, target, ipProto, dstPort)
	if !dec.Allowed {
		return fmt.Errorf("%w: rule=%s", ErrInteropDowngradeDenied, dec.MatchedRuleID)
	}
	return nil
}

// ServeInboundForwarder runs an explicit cross-platform bridge TCP listener forwarding
// legacy -> ivmesh connections after verifying RemoteAddr CIDR containment and ACLs.
func (b *GatewayBridge) ServeInboundForwarder(ctx context.Context, ln net.Listener, target acl.Principal, targetAddr netip.AddrPort) error {
	if b.cfg.DialMesh == nil {
		return fmt.Errorf("interop/bridge: DialMesh callback is required")
	}
	sem := make(chan struct{}, b.cfg.MaxInboundConns)
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if cerr := ctx.Err(); cerr != nil {
				return cerr
			}
			return err
		}
		select {
		case sem <- struct{}{}:
			go func(c net.Conn) {
				defer func() { <-sem }()
				b.handleInboundConn(ctx, c, target, targetAddr)
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}

func (b *GatewayBridge) handleInboundConn(ctx context.Context, client net.Conn, target acl.Principal, targetAddr netip.AddrPort) {
	defer client.Close()

	tcpAddr, ok := client.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return
	}
	remoteIP, ok := netip.AddrFromSlice(tcpAddr.IP)
	if !ok {
		return
	}
	remoteIP = remoteIP.WithZone("").Unmap()
	if err := b.AuthorizeInbound(remoteIP, target, l3.ProtoTCP, targetAddr.Port()); err != nil {
		return
	}
	dialCtx, cancel := context.WithTimeout(ctx, b.cfg.DialTimeout)
	defer cancel()
	meshConn, err := b.cfg.DialMesh(dialCtx, remoteIP, targetAddr)
	if err != nil {
		return
	}
	defer meshConn.Close()
	relayBidirectionalWithTimeout(ctx, client, meshConn, b.cfg.IdleTimeout)
}

// BuildLinuxBridgeNftables generates the paired Linux `table inet ivmesh` stateful return
// rules (for IPv4 `ip` and, when present, IPv6 `ip6`) alongside default-drop isolation.
func (b *GatewayBridge) BuildLinuxBridgeNftables() (multimesh.NftablesPlan, error) {
	var specs []multimesh.BridgeRuleSpec
	for _, ic := range b.cfg.InteropZoneCIDRs {
		for _, mc := range b.cfg.MeshCIDRs {
			if ic.Addr().Is4() != mc.Addr().Is4() {
				continue
			}
			specs = append(specs, multimesh.BridgeRuleSpec{
				LegacyInterface: b.cfg.LegacyInterface,
				MeshInterface:   b.cfg.MeshInterface,
				InteropCIDR:     ic,
				MeshCIDR:        mc,
				NonSNATOutbound: b.cfg.NonSNATOutbound,
			})
		}
	}
	return multimesh.BuildIsolationNftables([]string{b.cfg.LegacyInterface}, specs)
}

func relayBidirectional(a, b net.Conn) {
	relayBidirectionalWithTimeout(context.Background(), a, b, defaultBridgeIdleTTL)
}

func relayBidirectionalWithTimeout(ctx context.Context, a, b net.Conn, idleTimeout time.Duration) {
	if idleTimeout <= 0 {
		idleTimeout = defaultBridgeIdleTTL
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = a.Close()
			_ = b.Close()
		case <-done:
		}
	}()
	defer close(done)

	copyLoop := func(dst, src net.Conn) {
		buf := make([]byte, 32*1024)
		for {
			_ = src.SetReadDeadline(time.Now().Add(idleTimeout))
			n, rerr := src.Read(buf)
			if n > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(idleTimeout))
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		copyLoop(b, a)
	}()
	go func() {
		defer wg.Done()
		copyLoop(a, b)
	}()
	wg.Wait()
}
