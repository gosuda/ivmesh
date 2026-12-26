package interop

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"

	"gosuda.org/ivmesh/internal/dataplane/acl"
	"gosuda.org/ivmesh/internal/dataplane/l3"
	"gosuda.org/ivmesh/internal/overlay/multimesh"
	"gosuda.org/ivmesh/internal/overlay/routing"
)

var (
	ErrSourceOutsideInteropCIDR = errors.New("interop/bridge: remote address outside approved interop zone CIDR")
	ErrInteropDowngradeDenied   = errors.New("interop/bridge: ACL denied flow (allowInteropDowngrade required)")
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
	ipProto := l3.ProtoTCP
	netName := "tcp"
	if proto == routing.EgressProtoUDP {
		ipProto = l3.ProtoUDP
		netName = "udp"
	}

	dstIP := dst.Addr().Unmap()
	if err := b.egressFilter.Check(proto, dstIP); err != nil {
		return nil, err
	}

	b.mu.RLock()
	pol := b.policy
	b.mu.RUnlock()

	if pol != nil {
		dstPrincipal := acl.Principal{
			IP:   dstIP,
			Zone: b.cfg.ZoneName,
		}
		dec := pol.Evaluate(src, dstPrincipal, ipProto, dst.Port())
		if !dec.Allowed {
			return nil, fmt.Errorf("%w: rule=%s", ErrInteropDowngradeDenied, dec.MatchedRuleID)
		}
	}

	return b.cfg.DialLegacy(ctx, netName, netip.AddrPortFrom(dstIP, dst.Port()).String())
}

// AuthorizeInbound validates a legacy -> ivmesh flow arriving on an explicit bridge listener:
//   - Verifies RemoteAddr lies inside the approved Interop Zone CIDR (unmapped).
//   - Strips any host tags and classifies source strictly as zone:<name>.
//   - Enforces allowInteropDowngrade: true against target MeshPrincipal.
func (b *GatewayBridge) AuthorizeInbound(remoteIP netip.Addr, target acl.Principal, ipProto uint8, dstPort uint16) error {
	if !remoteIP.IsValid() {
		return ErrSourceOutsideInteropCIDR
	}
	remoteIP = remoteIP.Unmap()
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
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go b.handleInboundConn(ctx, conn, target, targetAddr)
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
	remoteIP = remoteIP.Unmap()
	if err := b.AuthorizeInbound(remoteIP, target, l3.ProtoTCP, targetAddr.Port()); err != nil {
		return
	}
	meshConn, err := b.cfg.DialMesh(ctx, remoteIP, targetAddr)
	if err != nil {
		return
	}
	defer meshConn.Close()
	relayBidirectional(client, meshConn)
}

// BuildLinuxBridgeNftables generates the paired Linux `table inet ivmesh` stateful return
// rules (for IPv4 `ip` and, when present, IPv6 `ip6`) alongside default-drop isolation.
func (b *GatewayBridge) BuildLinuxBridgeNftables() multimesh.NftablesPlan {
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
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		if cw, ok := b.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		if cw, ok := a.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()
}
