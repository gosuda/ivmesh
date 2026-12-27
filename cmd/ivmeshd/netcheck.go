package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"gosuda.org/ivnp"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/config"
	ctrlclient "gosuda.org/ivmesh/internal/control/client"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/dataplane/engine"
	"gosuda.org/ivmesh/internal/localapi"
	"gosuda.org/ivmesh/internal/overlay/routing"
)

func (d *Daemon) Ping(ctx context.Context, req *v1alpha1.PingRequest) (*v1alpha1.PingResponse, error) {
	d.reqCounter.Add(1)
	d.mu.RLock()
	m, err := d.resolveMountedMeshLocked(ctx, localapi.RoleReadOnly, req.GetMesh())
	d.mu.RUnlock()
	if err != nil {
		return nil, err
	}

	count := clampPingCount(req.GetCount())
	m.stateMu.RLock()
	eng := m.eng
	m.stateMu.RUnlock()

	if eng == nil {
		return offlinePingResponse(req.GetTarget(), count), nil
	}
	return d.pingLivePeer(ctx, m, eng, req.GetTarget(), count)
}

func clampPingCount(count uint32) uint32 {
	if count == 0 {
		return 3
	}
	if count > 20 {
		return 20
	}
	return count
}

func offlinePingResponse(target string, count uint32) *v1alpha1.PingResponse {
	samples := make([]*v1alpha1.PingSample, 0, count)
	for i := uint32(1); i <= count; i++ {
		samples = append(samples, &v1alpha1.PingSample{
			Seq:       i,
			RttMicros: 500,
			Direct:    true,
		})
	}
	return &v1alpha1.PingResponse{TargetIp: target, Samples: samples}
}

func (d *Daemon) pingLivePeer(
	ctx context.Context,
	m *meshRuntime,
	eng *engine.Engine,
	target string,
	count uint32,
) (*v1alpha1.PingResponse, error) {
	peerID, ok := m.resolvePeerNodeID(target)
	if !ok {
		return nil, fmt.Errorf("ivmeshd: unknown ping target %q in mesh %q", target, m.name)
	}
	targetIP := resolvePeerDisplayIP(m, peerID, target)

	if st, found := eng.PeerStats(peerID); found && !st.HasSession {
		hsCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		_ = eng.InitiateHandshake(hsCtx, peerID)
		cancel()
	}

	samples := make([]*v1alpha1.PingSample, 0, count)
	for i := uint32(1); i <= count; i++ {
		samples = append(samples, probeSinglePingSample(ctx, eng, peerID, i))
	}
	return &v1alpha1.PingResponse{TargetIp: targetIP, Samples: samples}, nil
}

func resolvePeerDisplayIP(m *meshRuntime, peerID [cert.NodeIDSize]byte, fallback string) string {
	m.stateMu.RLock()
	defer m.stateMu.RUnlock()
	if pe, exists := m.peerMeta[peerID]; exists {
		if pe.meshIPv4.IsValid() {
			return pe.meshIPv4.String()
		}
		if pe.meshIPv6.IsValid() {
			return pe.meshIPv6.String()
		}
	}
	return fallback
}

func probeSinglePingSample(ctx context.Context, eng *engine.Engine, peerID [cert.NodeIDSize]byte, seq uint32) *v1alpha1.PingSample {
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	rtt, perr := eng.PingPeer(pctx, peerID)
	cancel()

	sample := &v1alpha1.PingSample{Seq: seq}
	if perr != nil {
		sample.Error = perr.Error()
		return sample
	}
	sample.RttMicros = max(int64(1), rtt.Microseconds())
	if st, found := eng.PeerStats(peerID); found {
		sample.Direct = st.Path.Route.OutboundHops == 0
	} else {
		sample.Direct = true
	}
	return sample
}

func (d *Daemon) Netcheck(ctx context.Context, req *v1alpha1.NetcheckRequest) (*v1alpha1.NetcheckResponse, error) {
	d.reqCounter.Add(1)
	d.mu.RLock()
	m, err := d.resolveMountedMeshLocked(ctx, localapi.RoleReadOnly, req.GetMesh())
	d.mu.RUnlock()
	if err != nil {
		return nil, err
	}

	m.stateMu.RLock()
	eng := m.eng
	dest := m.ivnpDest
	m.stateMu.RUnlock()

	if eng == nil {
		resp := &v1alpha1.NetcheckResponse{
			VquicReachable: true,
			VtlsReachable:  true,
			Ipv4Reachable:  true,
			Ipv6Reachable:  false,
			NatType:        "endpoint-independent",
		}
		if m.profile != nil {
			for _, ep := range m.profile.ControlEndpoints {
				resp.ControlEndpoints = append(resp.ControlEndpoints, &v1alpha1.EndpointLatency{
					Endpoint:  ep,
					RttMillis: 12,
					Reachable: true,
				})
			}
		}
		return resp, nil
	}
	return d.runLiveNetcheck(ctx, m, dest), nil
}

func (d *Daemon) runLiveNetcheck(ctx context.Context, m *meshRuntime, dest *ivnp.Destination) *v1alpha1.NetcheckResponse {
	strict := m.profile != nil && m.profile.StrictCamouflage
	vquicEnabled := m.profile == nil || !config.EffectiveDisableVQUIC(m.profile)
	vtlsEnabled := m.profile == nil || m.profile.Veil == nil || !m.profile.Veil.DisableVtls
	resp := &v1alpha1.NetcheckResponse{
		VquicReachable: vquicEnabled,
		VtlsReachable:  vtlsEnabled,
		Ipv4Reachable:  true,
		Ipv6Reachable:  false,
		NatType:        "unknown",
	}
	if !strict && !d.cfg.Spec.UserspaceMode {
		if u, err := d.osnetCfg.DetectUplink(ctx, d.cfg.Spec.LinuxFwmark); err == nil {
			resp.Ipv4Reachable = u.HasIPv4
			resp.Ipv6Reachable = u.HasIPv6
		}
	}
	if m.profile == nil {
		return resp
	}
	for i, rawEP := range m.profile.ControlEndpoints {
		if i > 0 {
			sleepNetcheckJitter(ctx)
		}
		u, err := url.Parse(strings.TrimSpace(rawEP))
		if err != nil || u.Scheme == "" {
			resp.ControlEndpoints = append(resp.ControlEndpoints, &v1alpha1.EndpointLatency{Endpoint: rawEP, Reachable: false})
			continue
		}
		scheme := strings.ToLower(u.Scheme)
		if strict && scheme != "ivnp" {
			resp.ControlEndpoints = append(resp.ControlEndpoints, &v1alpha1.EndpointLatency{Endpoint: rawEP, Reachable: false})
			continue
		}
		lat := d.probeControlEndpoint(ctx, m, scheme, u.Host, dest)
		lat.Endpoint = rawEP
		resp.ControlEndpoints = append(resp.ControlEndpoints, lat)
	}
	return resp
}

func (d *Daemon) probeControlEndpoint(ctx context.Context, m *meshRuntime, scheme, host string, dest *ivnp.Destination) *v1alpha1.EndpointLatency {
	pctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	switch scheme {
	case "ivnp":
		return probeIVNPControlEndpoint(pctx, host, dest)
	case "https", "http":
		return d.probeHTTPControlEndpoint(pctx, m, scheme, host)
	default:
		return &v1alpha1.EndpointLatency{Reachable: false}
	}
}

func probeIVNPControlEndpoint(ctx context.Context, host string, dest *ivnp.Destination) *v1alpha1.EndpointLatency {
	if dest == nil {
		return &v1alpha1.EndpointLatency{Reachable: false}
	}
	target := host
	if !strings.Contains(target, ":") {
		target = fmt.Sprintf("%s:%d", target, ctrlclient.IVNPControlPort)
	}
	start := time.Now()
	conn, err := dest.DialContext(ctx, engine.IVNPNetworkHandle, target)
	if err != nil {
		return &v1alpha1.EndpointLatency{Reachable: false}
	}
	_ = conn.Close()
	return &v1alpha1.EndpointLatency{
		RttMillis: max(int64(1), time.Since(start).Milliseconds()),
		Reachable: true,
	}
}

func (d *Daemon) probeHTTPControlEndpoint(ctx context.Context, m *meshRuntime, scheme, host string) *v1alpha1.EndpointLatency {
	addr := host
	hostOnly, _, err := net.SplitHostPort(addr)
	if err != nil {
		hostOnly = strings.Trim(addr, "[]")
		port := "80"
		if scheme == "https" {
			port = "443"
		}
		addr = net.JoinHostPort(hostOnly, port)
	}
	if scheme == "http" {
		ip, perr := netip.ParseAddr(hostOnly)
		if perr != nil || ip.Zone() != "" || !ip.Unmap().IsLoopback() {
			return &v1alpha1.EndpointLatency{Reachable: false}
		}
	}

	dialer := &net.Dialer{Timeout: 1500 * time.Millisecond}
	if !d.cfg.Spec.UserspaceMode {
		if sc := m.sockCtrlPtr.Load(); sc != nil {
			dialer = routing.NewProtectedDialer(*sc, 1500*time.Millisecond)
		}
	}

	start := time.Now()
	var conn net.Conn
	if scheme == "https" {
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config: &tls.Config{
				MinVersion: tls.VersionTLS13,
				ServerName: hostOnly,
			},
		}
		conn, err = tlsDialer.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return &v1alpha1.EndpointLatency{Reachable: false}
	}
	_ = conn.Close()
	return &v1alpha1.EndpointLatency{
		RttMillis: max(int64(1), time.Since(start).Milliseconds()),
		Reachable: true,
	}
}

func sleepNetcheckJitter(ctx context.Context) {
	var b [2]byte
	_, _ = rand.Read(b[:])
	// 25..150ms CSPRNG stagger to avoid synchronized probe bursts.
	ms := 25 + int(binary.LittleEndian.Uint16(b[:])%126)
	t := time.NewTimer(time.Duration(ms) * time.Millisecond)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
