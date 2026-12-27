package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strings"

	"gosuda.org/ivnp"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/dataplane/cryptokey"
	"gosuda.org/ivmesh/internal/dataplane/engine"
	"gosuda.org/ivmesh/internal/overlay/multimesh"
	"gosuda.org/ivmesh/internal/overlay/osnet"
	"gosuda.org/ivmesh/internal/overlay/routing"
)

func (d *Daemon) applyMeshOSDNSLocked(ctx context.Context, m *meshRuntime, exitActive bool) error {
	var splitDomains []string
	var overrideLocal bool
	if m.profile.Dns != nil {
		for _, sf := range m.profile.Dns.SplitForwarders {
			if sf != nil && sf.Domain != "" {
				splitDomains = append(splitDomains, sf.Domain)
			}
		}
		overrideLocal = m.profile.Dns.OverrideLocalDns
	}
	m.stateMu.RLock()
	tunName := m.tunName
	m.stateMu.RUnlock()
	return d.osnetCfg.ApplyDNS(ctx, osnet.DNSConfig{
		MeshSlug:         m.name,
		TUNName:          tunName,
		DomainSuffix:     dnsDomainSuffix(m.profile.Dns),
		ServiceIPv4:      m.pool.ServiceIPv4(),
		ServiceIPv6:      m.pool.ServiceIPv6(),
		SplitDomains:     splitDomains,
		GlobalOverride:   exitActive || overrideLocal,
		StrictCamouflage: m.profile.StrictCamouflage,
	})
}

func (d *Daemon) collectAllMountedMeshRoutes() []routing.MountedMeshRoute {
	d.mu.RLock()
	meshes := make([]*meshRuntime, 0, len(d.meshes))
	for _, item := range d.meshes {
		meshes = append(meshes, item)
	}
	d.mu.RUnlock()
	sort.Slice(meshes, func(i, j int) bool { return meshes[i].name < meshes[j].name })

	var out []routing.MountedMeshRoute
	for _, item := range meshes {
		item.stateMu.RLock()
		tun := item.tunName
		isUp := item.up
		item.stateMu.RUnlock()
		if !isUp || tun == "" {
			continue
		}
		for _, p := range item.pool.Prefixes() {
			out = append(out, routing.MountedMeshRoute{Prefix: p, Device: tun})
		}
	}
	return out
}

func (d *Daemon) applyMeshExitNodeLocked(ctx context.Context, m *meshRuntime, exitTarget string) error {
	exitNodeID, ok := m.resolvePeerNodeID(exitTarget)
	if !ok {
		return fmt.Errorf("ivmeshd: exit node target %q is not a known peer in mesh %q", exitTarget, m.name)
	}

	m.stateMu.RLock()
	prevExit := m.activeExitNode
	prevExitID := m.activeExitNodeID
	tunName := m.tunName
	dnsResp := m.dns
	selfV4 := m.selfIPv4
	selfV6 := m.selfIPv6
	eng := m.eng
	m.stateMu.RUnlock()

	if prevExit == "" {
		if err := d.mm.SetExitNode(m.meshID, true); err != nil {
			return err
		}
	}

	if eng != nil {
		updateEngineLocalContextExit(eng, selfV4, selfV6, exitNodeID)
	}

	var prevSockCtrl *routing.SocketControlConfig
	if !d.cfg.Spec.UserspaceMode {
		prevSockCtrl = m.sockCtrlPtr.Load()
		if err := d.installKernelExitNodeLocked(ctx, m, tunName, selfV4, selfV6); err != nil {
			d.rollbackFailedExitNodeLocked(ctx, m, exitNodeRollbackState{
				prevExit:     prevExit,
				prevExitID:   prevExitID,
				prevSockCtrl: prevSockCtrl,
				eng:          eng,
				selfV4:       selfV4,
				selfV6:       selfV6,
				tunName:      tunName,
			})
			return err
		}
	}

	// Commit active exit state and enable exit-node DNS forwarding ONLY AFTER
	// kernel exit routes, OS DNS, and nftables/firewall leak guards are installed.
	m.stateMu.Lock()
	m.activeExitNode = exitTarget
	m.desiredExitNode = exitTarget
	m.activeExitNodeID = exitNodeID
	m.stateMu.Unlock()
	m.exitRoutesReady.Store(true)

	if dnsResp != nil {
		var upstreams []string
		if m.profile.Dns != nil {
			upstreams = m.profile.Dns.GlobalNameservers
		}
		dnsResp.SetExitNodeOverride(true, upstreams)
	}
	if !d.cfg.Spec.UserspaceMode {
		_ = d.reconcileKernelIsolation(ctx)
		if eng != nil {
			_ = eng.NotifyNetworkChange(ctx, ivnp.NetworkChangeTopology)
		}
		if m.ctrlClient != nil {
			m.ctrlClient.CloseIdleConnections()
		}
	}
	return nil
}

func updateEngineLocalContextExit(eng *engine.Engine, selfV4, selfV6 netip.Addr, exitNodeID [cert.NodeIDSize]byte) {
	var lc cryptokey.LocalContext
	if curCert := eng.LocalCert(); curCert != nil {
		lc.LocalNodeID = curCert.NodeID
		lc.LocalTags = append([]string(nil), curCert.Tags...)
	}
	lc.LocalMeshIPv4 = selfV4
	lc.LocalMeshIPv6 = selfV6
	lc.ActiveExitNodeID = exitNodeID
	eng.UpdateLocalContext(lc)
}

func (d *Daemon) installKernelExitNodeLocked(ctx context.Context, m *meshRuntime, tunName string, selfV4, selfV6 netip.Addr) error {
	hasV4 := selfV4.IsValid()
	hasV6 := !m.profile.StrictCamouflage && m.profile.Ipv6Enabled && selfV6.IsValid()
	uplink, _ := d.osnetCfg.DetectUplink(ctx, d.cfg.Spec.LinuxFwmark)
	m.sockCtrlPtr.Store(&routing.SocketControlConfig{
		LinuxFwMark:    d.cfg.Spec.LinuxFwmark,
		ExitNodeActive: true,
		UplinkIndex:    uplink.InterfaceIdx,
	})
	if err := d.osnetCfg.ApplyExitNode(ctx, routing.ExitNodeConfig{
		MeshSlug:          m.name,
		TUNName:           tunName,
		HasIPv4:           hasV4,
		HasIPv6:           hasV6,
		AllowLANAccess:    d.cfg.Spec.AllowLanAccess,
		LinuxTable:        int(d.cfg.Spec.LinuxRoutingTable),
		LinuxFwMark:       d.cfg.Spec.LinuxFwmark,
		MountedMeshRoutes: d.collectAllMountedMeshRoutes(),
		MountedMeshCIDRs:  m.pool.Prefixes(),
		UplinkInterface:   uplink.InterfaceName,
		UplinkIndex:       uplink.InterfaceIdx,
	}, true); err != nil {
		return err
	}
	_ = d.applyMeshOSDNSLocked(ctx, m, true)
	return nil
}

type exitNodeRollbackState struct {
	prevExit     string
	prevExitID   [cert.NodeIDSize]byte
	prevSockCtrl *routing.SocketControlConfig
	eng          *engine.Engine
	selfV4       netip.Addr
	selfV6       netip.Addr
	tunName      string
}

func (d *Daemon) rollbackFailedExitNodeLocked(ctx context.Context, m *meshRuntime, rb exitNodeRollbackState) {
	m.exitRoutesReady.Store(rb.prevExit != "")
	m.sockCtrlPtr.Store(rb.prevSockCtrl)
	if rb.eng != nil {
		updateEngineLocalContextExit(rb.eng, rb.selfV4, rb.selfV6, rb.prevExitID)
	}
	if rb.prevExit == "" {
		_ = d.mm.SetExitNode(m.meshID, false)
		if rb.tunName != "" {
			_ = d.osnetCfg.ClearExitNode(ctx, rb.tunName, int(d.cfg.Spec.LinuxRoutingTable))
		}
		_ = d.reconcileKernelIsolation(ctx)
	}
}

func (d *Daemon) clearMeshExitNodeLocked(ctx context.Context, m *meshRuntime, meshStayingUp bool) {
	m.exitRoutesReady.Store(false)

	m.stateMu.Lock()
	hadExit := m.activeExitNode != ""
	m.activeExitNode = ""
	m.desiredExitNode = ""
	m.activeExitNodeID = [cert.NodeIDSize]byte{}
	tunName := m.tunName
	dnsResp := m.dns
	selfV4 := m.selfIPv4
	selfV6 := m.selfIPv6
	acceptDNS := m.acceptDNS
	eng := m.eng
	m.stateMu.Unlock()

	if !hadExit {
		return
	}
	_ = d.mm.SetExitNode(m.meshID, false)
	if eng != nil {
		updateEngineLocalContextExit(eng, selfV4, selfV6, [cert.NodeIDSize]byte{})
	}
	if dnsResp != nil {
		dnsResp.SetExitNodeOverride(false, nil)
	}
	if !d.cfg.Spec.UserspaceMode {
		m.sockCtrlPtr.Store(&routing.SocketControlConfig{
			LinuxFwMark:    d.cfg.Spec.LinuxFwmark,
			ExitNodeActive: false,
		})
		if tunName != "" {
			_ = d.osnetCfg.ClearExitNode(ctx, tunName, int(d.cfg.Spec.LinuxRoutingTable))
		}
		if meshStayingUp && acceptDNS {
			_ = d.applyMeshOSDNSLocked(ctx, m, false)
		}
		_ = d.reconcileKernelIsolation(ctx)
		if eng != nil {
			_ = eng.NotifyNetworkChange(ctx, ivnp.NetworkChangeTopology)
		}
		if m.ctrlClient != nil {
			m.ctrlClient.CloseIdleConnections()
		}
	}
}

// deactivateConnectedMeshLocked performs strict reverse teardown under m.opMu:
// detach public handles under stateMu -> clear exit node -> stop workers &
// ControlClient -> AsyncPacketInterceptor -> Engine (closes dev) -> external
// Destination & Router -> OSNet rollback -> key wipe.
func (d *Daemon) deactivateConnectedMeshLocked(ctx context.Context, m *meshRuntime) {
	d.clearMeshExitNodeLocked(ctx, m, false)

	// Detach eng/ivnpDest and mark mesh down under stateMu FIRST so concurrent
	// Status, /metrics, Ping, and Netcheck readers never race with Close().
	m.stateMu.Lock()
	eng := m.eng
	dest := m.ivnpDest
	tunName := m.tunName
	m.eng = nil
	m.ivnpDest = nil
	m.up = false
	m.controlConnected = false
	m.stateMu.Unlock()

	if m.runCancel != nil {
		m.runCancel()
	}
	if m.ctrlClient != nil {
		_ = m.ctrlClient.Close()
	}
	m.runWG.Wait()

	if m.dnsInt != nil {
		m.dnsInt.Close()
		m.dnsInt = nil
	}
	if eng != nil {
		_ = eng.Close()
	}
	m.dev = nil
	m.netstackDev = nil
	if dest != nil {
		_ = dest.Close()
	}
	if m.ivnpRouter != nil {
		_ = m.ivnpRouter.Close()
		m.ivnpRouter = nil
	}
	m.ctrlClient = nil
	m.runCancel = nil
	m.runCtx = nil

	if !d.cfg.Spec.UserspaceMode {
		_ = d.osnetCfg.RestoreDNS(ctx, m.name, tunName)
		if tunName != "" {
			_ = d.osnetCfg.SyncRoutes(ctx, tunName, nil)
		}
		_ = d.reconcileKernelIsolation(ctx)
	}
	if m.pskCache != nil {
		m.pskCache.Clear()
		m.pskCache = nil
	}
	if m.identity != nil {
		m.identity.wipe()
		m.identity = nil
	}
}

func (d *Daemon) reconcileKernelIsolation(ctx context.Context) error {
	if d.cfg.Spec.UserspaceMode {
		return nil
	}
	d.mu.RLock()
	meshes := make([]*meshRuntime, 0, len(d.meshes))
	for _, m := range d.meshes {
		meshes = append(meshes, m)
	}
	d.mu.RUnlock()

	isoCfg := buildKernelIsolationConfig(meshes, d.cfg.Spec.LinuxFwmark)
	return d.osnetCfg.SyncIsolation(ctx, isoCfg)
}

type meshIsolationState struct {
	active     bool
	exitActive bool
	globalDNS  bool
	blockV6    bool
	tun        string
}

func inspectMeshIsolation(m *meshRuntime) meshIsolationState {
	m.stateMu.RLock()
	active := m.up && m.eng != nil
	exitActive := m.activeExitNode != ""
	tun := m.tunName
	m.stateMu.RUnlock()
	if !active {
		return meshIsolationState{}
	}
	overrideLocal := m.profile != nil && m.profile.Dns != nil && m.profile.Dns.OverrideLocalDns
	blockV6 := exitActive && m.profile != nil && (m.profile.StrictCamouflage || !m.profile.Ipv6Enabled)
	return meshIsolationState{
		active:     true,
		exitActive: exitActive,
		globalDNS:  exitActive || overrideLocal,
		blockV6:    blockV6,
		tun:        tun,
	}
}

func buildKernelIsolationConfig(meshes []*meshRuntime, fwMark uint32) *osnet.IsolationConfig {
	sorted := append([]*meshRuntime(nil), meshes...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].name < sorted[j].name })

	activeKernel := 0
	var exitTUN, fallbackTUN string
	var globalDNSAny, blockV6Any bool
	for _, m := range sorted {
		st := inspectMeshIsolation(m)
		if !st.active {
			continue
		}
		activeKernel++
		if st.exitActive {
			exitTUN = st.tun
		} else if st.globalDNS && fallbackTUN == "" {
			fallbackTUN = st.tun
		}
		globalDNSAny = globalDNSAny || st.globalDNS
		blockV6Any = blockV6Any || st.blockV6
	}
	if activeKernel == 0 {
		return nil
	}
	var leakGuard *multimesh.OutputLeakGuardSpec
	if globalDNSAny || blockV6Any {
		guardTUN := exitTUN
		if guardTUN == "" {
			guardTUN = fallbackTUN
		}
		leakGuard = &multimesh.OutputLeakGuardSpec{
			ExitTUN:           guardTUN,
			FwMark:            fwMark,
			GlobalDNSOverride: globalDNSAny,
			BlockIPv6:         blockV6Any,
		}
	}
	return &osnet.IsolationConfig{
		LegacyInterfaces: []string{"tailscale0", "wt0"},
		LeakGuard:        leakGuard,
	}
}

func (m *meshRuntime) resolvePeerNodeID(target string) ([cert.NodeIDSize]byte, bool) {
	t := strings.TrimSpace(target)
	if t == "" {
		return [cert.NodeIDSize]byte{}, false
	}
	if id, ok := parseHexNodeID(t); ok {
		m.stateMu.RLock()
		_, exists := m.peerMeta[id]
		m.stateMu.RUnlock()
		if exists {
			return id, true
		}
		return [cert.NodeIDSize]byte{}, false
	}
	if ip, err := netip.ParseAddr(t); err == nil {
		return m.findPeerByIP(ip.WithZone("").Unmap())
	}
	m.stateMu.RLock()
	dnsResp := m.dns
	m.stateMu.RUnlock()
	if dnsResp != nil {
		if ip, ok := dnsResp.LookupPeerIP(t); ok {
			if id, found := m.findPeerByIP(ip); found {
				return id, true
			}
		}
	}
	return m.findPeerByHostname(strings.ToLower(strings.TrimSuffix(t, ".")))
}

func parseHexNodeID(t string) ([cert.NodeIDSize]byte, bool) {
	var id [cert.NodeIDSize]byte
	if len(t) != cert.NodeIDSize*2 {
		return id, false
	}
	raw, err := hex.DecodeString(t)
	if err != nil || len(raw) != cert.NodeIDSize {
		return id, false
	}
	copy(id[:], raw)
	return id, true
}

func (m *meshRuntime) findPeerByIP(ip netip.Addr) ([cert.NodeIDSize]byte, bool) {
	m.stateMu.RLock()
	defer m.stateMu.RUnlock()
	for id, pe := range m.peerMeta {
		if (pe.meshIPv4.IsValid() && pe.meshIPv4 == ip) || (pe.meshIPv6.IsValid() && pe.meshIPv6 == ip) {
			return id, true
		}
	}
	return [cert.NodeIDSize]byte{}, false
}

func (m *meshRuntime) findPeerByHostname(low string) ([cert.NodeIDSize]byte, bool) {
	m.stateMu.RLock()
	defer m.stateMu.RUnlock()
	for id, pe := range m.peerMeta {
		if strings.ToLower(pe.hostname) == low {
			return id, true
		}
	}
	return [cert.NodeIDSize]byte{}, false
}

func importAndPinBootstrapRelays(ctx context.Context, router *ivnp.Router, relays []*v1alpha1.BootstrapPeer, logger *slog.Logger) []ivnp.Hash {
	seen := make(map[ivnp.Hash]struct{}, len(relays))
	out := make([]ivnp.Hash, 0, len(relays))
	addHash := func(h ivnp.Hash) {
		if h == (ivnp.Hash{}) {
			return
		}
		if _, dup := seen[h]; dup {
			return
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	for _, bp := range relays {
		if bp == nil {
			continue
		}
		if len(bp.IvnpRouterHash) == len(ivnp.Hash{}) {
			var h ivnp.Hash
			copy(h[:], bp.IvnpRouterHash)
			addHash(h)
		}
		if len(bp.RouterInfoWire) > 0 {
			h, err := router.ImportRouterInfo(ctx, engine.IVNPNetworkHandle, bp.RouterInfoWire)
			if err != nil {
				logger.Warn("failed to import bootstrap RouterInfo", "name", bp.Name, "isControlReplica", bp.IsControlReplica, "err", err)
				continue
			}
			addHash(h)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return bytes.Compare(out[i][:], out[j][:]) < 0
	})
	return out
}

func hasIVNPControlEndpoint(endpoints []string) bool {
	for _, ep := range endpoints {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(ep)), "ivnp://") {
			return true
		}
	}
	return false
}
