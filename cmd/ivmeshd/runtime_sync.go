package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	ctrlclient "gosuda.org/ivmesh/internal/control/client"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/dataplane/acl"
	"gosuda.org/ivmesh/internal/dataplane/device"
	"gosuda.org/ivmesh/internal/dataplane/engine"
	"gosuda.org/ivmesh/internal/overlay/dns"
	"gosuda.org/ivmesh/internal/overlay/routing"
)

func (d *Daemon) buildConnectedDNSResponder(
	m *meshRuntime,
	nsDev *device.NetstackDevice,
	tunName string,
	selfV4, selfV6 netip.Addr,
	exitActive bool,
) *dns.Responder {
	ipv4Only := m.profile.StrictCamouflage || !m.profile.Ipv6Enabled
	splitFwds, globalNS, overrideLocal := extractProfileDNSSettings(m.profile.Dns)

	isAllowedUpstream := func(ip netip.Addr) bool {
		if !isSafeDNSUpstreamIP(ip, ipv4Only) {
			return false
		}
		if m.exitRoutesReady.Load() {
			if ip.Unmap().Is6() && !selfV6.IsValid() {
				return false
			}
			return true
		}
		if m.pool.IPv4Prefix().IsValid() && m.pool.IPv4Prefix().Contains(ip) {
			return true
		}
		if !ipv4Only && m.pool.IPv6Prefix().IsValid() && m.pool.IPv6Prefix().Contains(ip) {
			return true
		}
		_, _, ok := m.lpm.Lookup(ip)
		return ok
	}

	return dns.NewResponder(dns.Config{
		MeshSlug:          m.name,
		DomainSuffix:      dnsDomainSuffix(m.profile.Dns),
		ServiceIPv4:       m.pool.ServiceIPv4(),
		ServiceIPv6:       m.pool.ServiceIPv6(),
		SplitForwarders:   splitFwds,
		ExitNodeActive:    exitActive,
		ExitNodeUpstreams: globalNS,
		OverrideLocalDNS:  overrideLocal,
		IPv4Only:          ipv4Only,
		Forwarder:         dns.NewMeshBoundForwarder(buildMeshDNSForwardDialer(nsDev, tunName, selfV4, selfV6, ipv4Only), isAllowedUpstream),
	})
}

func isSafeDNSUpstreamIP(ip netip.Addr, ipv4Only bool) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	u := ip.Unmap()
	if ipv4Only && u.Is6() {
		return false
	}
	if u.IsLoopback() || u.IsUnspecified() || u.IsLinkLocalUnicast() ||
		u.IsLinkLocalMulticast() || u.IsInterfaceLocalMulticast() || u.IsMulticast() {
		return false
	}
	return true
}

func extractProfileDNSSettings(spec *v1alpha1.DnsConfig) ([]dns.SplitForwarder, []string, bool) {
	if spec == nil {
		return nil, nil, false
	}
	var splitFwds []dns.SplitForwarder
	for _, sf := range spec.SplitForwarders {
		if sf == nil || sf.Domain == "" || len(sf.Upstreams) == 0 {
			continue
		}
		splitFwds = append(splitFwds, dns.SplitForwarder{
			Domain:    sf.Domain,
			Upstreams: append([]string(nil), sf.Upstreams...),
		})
	}
	return splitFwds, append([]string(nil), spec.GlobalNameservers...), spec.OverrideLocalDns
}

func buildMeshDNSForwardDialer(
	nsDev *device.NetstackDevice,
	tunName string,
	selfV4, selfV6 netip.Addr,
	ipv4Only bool,
) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if nsDev != nil {
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			ap, err := netip.ParseAddrPort(addr)
			if err != nil {
				return nil, err
			}
			return nsDev.DialAddrPort(ctx, network, ap)
		}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil {
			return nil, err
		}
		var laddr net.Addr
		if ap.Addr().Unmap().Is4() && selfV4.IsValid() {
			laddr = &net.UDPAddr{IP: selfV4.AsSlice()}
		} else if ap.Addr().Is6() && !ipv4Only && selfV6.IsValid() {
			laddr = &net.UDPAddr{IP: selfV6.AsSlice()}
		} else {
			return nil, errors.New("ivmeshd: no local mesh IP available for DNS forwarding")
		}
		dialer := &net.Dialer{Timeout: 4 * time.Second, LocalAddr: laddr}
		if tunName != "" {
			ifi, ierr := net.InterfaceByName(tunName)
			if ierr != nil {
				return nil, fmt.Errorf("ivmeshd: resolve mesh TUN %q for DNS socket binding: %w", tunName, ierr)
			}
			if ifi.Index <= 0 {
				return nil, fmt.Errorf("ivmeshd: mesh TUN %q has invalid interface index %d", tunName, ifi.Index)
			}
			dialer.Control = routing.BindSocketToInterface(tunName, ifi.Index)
		}
		return dialer.DialContext(ctx, network, addr)
	}
}

func (d *Daemon) runMeshSyncLoop(ctx context.Context, m *meshRuntime, w meshWorkerHandles) {
	err := w.ctrlClient.RunSync(ctx, ctrlclient.DeltaHandlerFunc(func(dctx context.Context, vd ctrlclient.VerifiedDelta) error {
		return d.applyVerifiedDelta(dctx, m, w, vd)
	}))
	if err != nil && ctx.Err() == nil {
		d.logger.Warn("mesh sync loop exited", "mesh", m.name, "err", err)
	}
	m.stateMu.Lock()
	m.controlConnected = false
	m.stateMu.Unlock()
}

// applyVerifiedDelta applies a cryptographically verified MeshDelta in strict
// security order (TrustBundle -> CRL -> PolicyEpoch -> NodesRemoved -> SelfCert
// -> NodesAdded/Updated -> Watermarks). Failures in security artifacts or
// watermark persistence return an error so ControlClient does not advance
// watermarks past an unapplied delta.
func (d *Daemon) applyVerifiedDelta(ctx context.Context, m *meshRuntime, w meshWorkerHandles, vd ctrlclient.VerifiedDelta) error {
	if w.eng == nil {
		return nil
	}

	if err := d.applyDeltaSecurityArtifacts(m, w.eng, vd); err != nil {
		return err
	}
	d.pruneRemovedPeers(m, w.eng, w.id.nodeID, vd.Raw)
	if err := d.applyDeltaSelfCert(m, w, vd); err != nil {
		return err
	}

	for _, ps := range vd.Raw.NodesAdded {
		d.applyPeerState(ctx, m, w.eng, w.id.nodeID, ps)
	}
	for _, ps := range vd.Raw.NodesUpdated {
		d.applyPeerState(ctx, m, w.eng, w.id.nodeID, ps)
	}
	d.refreshPeerDNSAndRoutes(ctx, m)
	d.maybeResolvePendingExitNode(ctx, m)

	if err := d.commitDeltaWatermarks(m, vd.Watermarks); err != nil {
		return err
	}
	return nil
}

func (d *Daemon) applyDeltaSecurityArtifacts(m *meshRuntime, eng *engine.Engine, vd ctrlclient.VerifiedDelta) error {
	if vd.TrustBundle != nil {
		if err := eng.UpdateTrustBundle(vd.TrustBundle); err != nil {
			d.logger.Warn("UpdateTrustBundle rejected", "mesh", m.name, "err", err)
			return fmt.Errorf("ivmeshd: apply TrustBundle: %w", err)
		}
		if len(vd.PinnedRoot) > 0 && vd.PinnedRootID != 0 {
			if err := savePinnedRoot(d.ks, m.meshID, vd.PinnedRootID, vd.PinnedRoot); err != nil {
				return fmt.Errorf("ivmeshd: persist pinned root: %w", err)
			}
		}
		m.stateMu.Lock()
		m.rootEpoch = vd.TrustBundle.RootEpoch
		m.stateMu.Unlock()
	}
	if vd.CRL != nil {
		if err := eng.ApplyCRL(vd.CRL); err != nil {
			d.logger.Warn("ApplyCRL rejected", "mesh", m.name, "err", err)
			return fmt.Errorf("ivmeshd: apply CRL: %w", err)
		}
		m.stateMu.Lock()
		m.crlEpoch = vd.CRL.CRLEpoch
		m.stateMu.Unlock()
	}
	if vd.PolicyEpoch != nil && vd.PolicyBody != nil && vd.PolicyBody.Policy != nil {
		if err := d.applyDeltaPolicy(m, eng, vd.PolicyEpoch.Epoch, vd.PolicyBody.Policy); err != nil {
			return err
		}
	}
	return nil
}

func (d *Daemon) applyDeltaPolicy(m *meshRuntime, eng *engine.Engine, epoch uint64, pol *v1alpha1.MeshPolicySpec) error {
	spec, perr := acl.SpecFromProto(pol)
	if perr != nil {
		d.logger.Warn("ACL SpecFromProto failed on policy epoch", "mesh", m.name, "epoch", epoch, "err", perr)
		return fmt.Errorf("ivmeshd: decode policy epoch %d: %w", epoch, perr)
	}
	compiled, err := acl.Compile(spec)
	if err != nil {
		d.logger.Warn("ACL compile failed on policy epoch", "mesh", m.name, "epoch", epoch, "err", err)
		return fmt.Errorf("ivmeshd: compile policy epoch %d: %w", epoch, err)
	}
	eng.SetPolicy(compiled)
	m.stateMu.Lock()
	m.policyEpoch = epoch
	m.stateMu.Unlock()
	return nil
}

func (d *Daemon) pruneRemovedPeers(m *meshRuntime, eng *engine.Engine, selfID [cert.NodeIDSize]byte, raw *v1alpha1.MeshDelta) {
	if raw.FullResync {
		present := collectPresentNodeIDs(raw.NodesAdded, raw.NodesUpdated)
		m.stateMu.Lock()
		var stale [][cert.NodeIDSize]byte
		for nid := range m.peerMeta {
			if _, ok := present[nid]; !ok {
				stale = append(stale, nid)
				delete(m.peerMeta, nid)
			}
		}
		m.stateMu.Unlock()
		for _, nid := range stale {
			_ = eng.RevokePeer(nid)
		}
	}
	for _, rawID := range raw.NodesRemoved {
		if len(rawID) != cert.NodeIDSize {
			continue
		}
		var nid [cert.NodeIDSize]byte
		copy(nid[:], rawID)
		if nid == selfID {
			continue
		}
		_ = eng.RevokePeer(nid)
		m.stateMu.Lock()
		delete(m.peerMeta, nid)
		m.stateMu.Unlock()
	}
}

func collectPresentNodeIDs(lists ...[]*v1alpha1.PeerState) map[[cert.NodeIDSize]byte]struct{} {
	present := make(map[[cert.NodeIDSize]byte]struct{})
	for _, list := range lists {
		for _, ps := range list {
			if ps != nil && len(ps.NodeId) == cert.NodeIDSize {
				var nid [cert.NodeIDSize]byte
				copy(nid[:], ps.NodeId)
				present[nid] = struct{}{}
			}
		}
	}
	return present
}

func (d *Daemon) applyDeltaSelfCert(m *meshRuntime, w meshWorkerHandles, vd ctrlclient.VerifiedDelta) error {
	if vd.SelfCert == nil || vd.RawSelfCert == nil {
		return nil
	}
	if err := w.eng.UpdateLocalCert(vd.SelfCert); err != nil {
		d.logger.Warn("UpdateLocalCert rejected", "mesh", m.name, "err", err)
		return fmt.Errorf("ivmeshd: apply renewed local cert: %w", err)
	}
	if err := savePersistedNodeCert(d.ks, m.meshID, vd.RawSelfCert); err != nil {
		return fmt.Errorf("ivmeshd: persist renewed local cert: %w", err)
	}
	if err := w.ctrlClient.UpdateNodeCert(vd.RawSelfCert); err != nil {
		return fmt.Errorf("ivmeshd: update control client cert: %w", err)
	}
	return nil
}

func (d *Daemon) commitDeltaWatermarks(m *meshRuntime, wm ctrlclient.Watermarks) error {
	if err := savePersistedWatermarks(d.ks, m.meshID, wm); err != nil {
		return fmt.Errorf("ivmeshd: persist watermarks: %w", err)
	}
	m.stateMu.Lock()
	m.controlConnected = true
	if wm.RootEpoch > m.rootEpoch {
		m.rootEpoch = wm.RootEpoch
	}
	if wm.PolicyEpoch > m.policyEpoch {
		m.policyEpoch = wm.PolicyEpoch
	}
	if wm.CRLEpoch > m.crlEpoch {
		m.crlEpoch = wm.CRLEpoch
	}
	m.stateMu.Unlock()
	return nil
}

func (d *Daemon) maybeResolvePendingExitNode(ctx context.Context, m *meshRuntime) {
	m.stateMu.RLock()
	desired := m.desiredExitNode
	active := m.activeExitNode
	m.stateMu.RUnlock()
	if desired == "" || desired == active {
		return
	}
	if _, ok := m.resolvePeerNodeID(desired); !ok {
		return
	}
	if !acquireOpMuWithContext(ctx, &m.opMu) {
		return
	}
	defer m.opMu.Unlock()

	// Re-check under opMu to avoid TOCTOU stale activation after a concurrent
	// Up(--exit-node="") or Down cleared desiredExitNode or stopped the mesh.
	m.stateMu.RLock()
	curDesired := m.desiredExitNode
	curActive := m.activeExitNode
	stillUp := m.up && m.eng != nil
	m.stateMu.RUnlock()
	if !stillUp || curDesired == "" || curDesired != desired || curDesired == curActive {
		return
	}
	if err := d.applyMeshExitNodeLocked(ctx, m, curDesired); err != nil {
		d.logger.Warn("deferred exit node activation failed", "mesh", m.name, "target", curDesired, "err", err)
	}
}

func acquireOpMuWithContext(ctx context.Context, mu *sync.Mutex) bool {
	if mu.TryLock() {
		return true
	}
	ticker := time.NewTicker(15 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
			if mu.TryLock() {
				return true
			}
		}
	}
}

func (d *Daemon) applyPeerState(
	ctx context.Context,
	m *meshRuntime,
	eng *engine.Engine,
	selfID [cert.NodeIDSize]byte,
	ps *v1alpha1.PeerState,
) {
	if ps == nil || ps.Cert == nil || len(ps.NodeId) != cert.NodeIDSize {
		return
	}
	var nid [cert.NodeIDSize]byte
	copy(nid[:], ps.NodeId)
	if nid == selfID {
		return
	}
	pcCert, err := cert.NodeCertFromProto(ps.Cert)
	if err != nil {
		d.logger.Warn("ignore malformed peer cert", "mesh", m.name, "err", err)
		return
	}
	var pcEP *cert.NodeEndpoints
	if ps.Endpoints != nil {
		if parsedEP, eerr := cert.NodeEndpointsFromProto(ps.Endpoints); eerr == nil {
			pcEP = parsedEP
		}
	}
	if err := eng.UpsertPeer(ctx, engine.PeerConfig{Cert: pcCert, Endpoints: pcEP}); err != nil {
		d.logger.Warn("UpsertPeer rejected", "mesh", m.name, "peer", hex.EncodeToString(nid[:]), "err", err)
		return
	}

	entry := buildPeerDirectoryEntry(m.profile, nid, ps.Hostname, pcCert, pcEP)
	m.stateMu.Lock()
	if m.peerMeta == nil {
		m.peerMeta = make(map[[cert.NodeIDSize]byte]peerDirectoryEntry)
	}
	m.peerMeta[nid] = entry
	m.stateMu.Unlock()
}

func buildPeerDirectoryEntry(
	prof *v1alpha1.MeshProfileSpec,
	nid [cert.NodeIDSize]byte,
	hostname string,
	pcCert *cert.NodeCert,
	pcEP *cert.NodeEndpoints,
) peerDirectoryEntry {
	entry := peerDirectoryEntry{
		nodeID:   nid,
		hostname: strings.TrimSpace(hostname),
		tags:     append([]string(nil), pcCert.Tags...),
	}
	if pcCert.MeshIPv4 != "" {
		if ip, perr := netip.ParseAddr(pcCert.MeshIPv4); perr == nil {
			entry.meshIPv4 = ip.Unmap()
		}
	}
	if !prof.StrictCamouflage && prof.Ipv6Enabled && pcCert.MeshIPv6 != "" {
		if ip, perr := netip.ParseAddr(pcCert.MeshIPv6); perr == nil {
			entry.meshIPv6 = ip.WithZone("")
		}
	}
	if pcEP != nil {
		entry.destB32 = pcEP.IVNPDestB32
	}
	for _, r := range pcCert.ApprovedRoutes {
		if r.Kind == 1 {
			entry.isExitNode = true
			continue
		}
		if pfx, perr := netip.ParsePrefix(r.CIDR); perr == nil {
			if norm, ok := routing.NormalizePrefix(pfx); ok {
				entry.approvedRoutes = append(entry.approvedRoutes, norm)
			}
		}
	}
	return entry
}

func (d *Daemon) refreshPeerDNSAndRoutes(ctx context.Context, m *meshRuntime) {
	m.stateMu.RLock()
	dnsResp := m.dns
	tunName := m.tunName
	selfV4 := m.selfIPv4
	selfV6 := m.selfIPv6
	peers := make([]peerDirectoryEntry, 0, len(m.peerMeta))
	for _, pe := range m.peerMeta {
		peers = append(peers, pe)
	}
	m.stateMu.RUnlock()

	dnsRecords := make([]dns.PeerRecord, 0, len(peers))
	var extraRoutes []netip.Prefix
	lpmEntries := make([]routing.Entry[string], 0, len(peers)+2)
	if selfV4.IsValid() {
		lpmEntries = append(lpmEntries, routing.Entry[string]{Prefix: netip.PrefixFrom(selfV4, 32), Value: "self"})
	}
	if selfV6.IsValid() {
		lpmEntries = append(lpmEntries, routing.Entry[string]{Prefix: netip.PrefixFrom(selfV6, 128), Value: "self"})
	}
	for _, pe := range peers {
		if pe.hostname != "" {
			dnsRecords = append(dnsRecords, dns.PeerRecord{
				Hostname: pe.hostname,
				IPv4:     pe.meshIPv4,
				IPv6:     pe.meshIPv6,
			})
		}
		peerKey := hex.EncodeToString(pe.nodeID[:])
		for _, r := range pe.approvedRoutes {
			extraRoutes = append(extraRoutes, r)
			lpmEntries = append(lpmEntries, routing.Entry[string]{Prefix: r, Value: peerKey})
		}
	}
	// Atomically update m.lpm so Split-DNS forwarders permit upstreams inside
	// approved peer Subnet Routes without requiring an active Exit Node.
	m.lpm.ReplaceAll(lpmEntries)

	if dnsResp != nil {
		dnsResp.SetPeers(dnsRecords)
	}
	if !d.cfg.Spec.UserspaceMode && tunName != "" {
		_ = d.osnetCfg.SyncRoutes(ctx, tunName, extraRoutes)
	}
}

type endpointRenewalState struct {
	lastRI           []byte
	lastPublished    time.Time
	lastRenewAttempt time.Time
}

func (d *Daemon) publishEndpointsIfNeeded(ctx context.Context, m *meshRuntime, w meshWorkerHandles, st *endpointRenewalState, force bool) {
	ri, err := w.router.ExportLocalRouterInfo(engine.IVNPNetworkHandle)
	if err != nil || len(ri) == 0 {
		return
	}
	now := d.nowFn()
	if !force && bytes.Equal(ri, st.lastRI) && now.Sub(st.lastPublished) < endpointRefreshInterval {
		return
	}
	seq := m.epSeq.Add(1)
	ep, err := d.signCurrentEndpoints(m, w.id, w.router, w.destB32, seq)
	if err != nil {
		d.logger.Warn("sign local endpoints failed", "mesh", m.name, "err", err)
		return
	}
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	res, err := w.ctrlClient.UpdateEndpoints(pctx, w.id.nodeID[:], ep)
	cancel()
	if err != nil {
		d.logger.Warn("UpdateEndpoints RPC failed", "mesh", m.name, "seq", seq, "err", err)
		return
	}
	if res == nil || res.Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
		if res != nil && res.Status == v1alpha1.CommandStatus_COMMAND_STATUS_CONFLICT {
			// Bump past stale seq on conflict so next tick succeeds.
			m.epSeq.Add(64)
		}
		d.logger.Warn("UpdateEndpoints rejected", "mesh", m.name, "seq", seq, "status", res.GetStatus(), "msg", res.GetErrorMessage())
		return
	}
	_ = savePersistedEndpointSeq(d.ks, m.meshID, seq)
	st.lastRI = bytes.Clone(ri)
	st.lastPublished = now
}

func (d *Daemon) maybeRenewLocalCertLease(ctx context.Context, m *meshRuntime, w meshWorkerHandles, st *endpointRenewalState) {
	lc := w.eng.LocalCert()
	if lc == nil || lc.NotAfter <= lc.NotBefore {
		return
	}
	now := d.nowFn()
	if now.Sub(st.lastRenewAttempt) < 30*time.Second {
		return
	}
	ttl := lc.NotAfter - lc.NotBefore
	if lc.NotAfter-now.Unix() > ttl/2 {
		return
	}
	st.lastRenewAttempt = now
	newExpNano := (now.Unix() + ttl) * int64(time.Second)
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	_, _ = w.ctrlClient.SubmitBatch(rctx, &v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{{
			MeshId: m.meshID,
			Body: &v1alpha1.ControlCommand_RenewLease{
				RenewLease: &v1alpha1.RenewLeaseCmd{
					NodeId:           bytes.Clone(w.id.nodeID[:]),
					NewExpiresAtNano: newExpNano,
				},
			},
		}},
	})
	cancel()
}

func (d *Daemon) runMeshEndpointAndRenewalLoop(ctx context.Context, m *meshRuntime, w meshWorkerHandles) {
	var st endpointRenewalState
	d.publishEndpointsIfNeeded(ctx, m, w, &st, true)

	ticker := time.NewTicker(endpointPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.publishEndpointsIfNeeded(ctx, m, w, &st, false)
			d.maybeRenewLocalCertLease(ctx, m, w, &st)
		}
	}
}
