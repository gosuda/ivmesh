package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	mdns "github.com/miekg/dns"

	"gosuda.org/ivmesh/internal/dataplane/device"
	"gosuda.org/ivmesh/internal/dataplane/l3"
)

const (
	dnsMaxQuerySize    = 4096
	dnsMaxUDPPayload   = 1232
	dnsDefaultQueryTO  = 4 * time.Second
	dnsWorkersDesktop  = 4
	dnsQueueCapDesktop = 64
	dnsWorkersMobile   = 2
	dnsQueueCapMobile  = 16
	ipv4HeaderLen      = 20
	ipv6HeaderLen      = 40
	udpHeaderLen       = 8
	dnsReplyBufferCap  = device.Headroom + ipv6HeaderLen + udpHeaderLen + dnsMaxUDPPayload + device.Tailroom
)

// InterceptorConfig configures AsyncPacketInterceptor.
type InterceptorConfig struct {
	Responder    *Responder
	Device       device.PacketDevice
	LocalIPv4    netip.Addr
	LocalIPv6    netip.Addr
	MTU          int
	Mobile       bool
	QueryTimeout time.Duration
}

type dnsPacketJob struct {
	isV6    bool
	srcIP   netip.Addr
	dstIP   netip.Addr
	srcPort uint16
	payload []byte
	bufPtr  *[]byte
}

// AsyncPacketInterceptor intercepts outbound L3 UDP/53 queries destined for the
// mesh MagicDNS service IP on the data-plane hot path with zero locks, zero
// atomics, and zero heap allocations on non-DNS packets, resolving matched
// queries asynchronously on a bounded worker pool and injecting synthesized
// IPv4/IPv6 UDP replies back into the PacketDevice.
type AsyncPacketInterceptor struct {
	// Immutable value fields read lock-free on the hot path.
	v4      netip.Addr
	v6      netip.Addr
	localV4 netip.Addr
	localV6 netip.Addr
	mtu     int

	responder    *Responder
	dev          device.PacketDevice
	queryTimeout time.Duration

	bufPool  sync.Pool
	jobs     chan dnsPacketJob
	dropped  atomic.Uint64
	closed   atomic.Bool
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	stopOnce sync.Once
}

// NewAsyncPacketInterceptor constructs and starts an AsyncPacketInterceptor.
func NewAsyncPacketInterceptor(cfg InterceptorConfig) *AsyncPacketInterceptor {
	workers := dnsWorkersDesktop
	qCap := dnsQueueCapDesktop
	if cfg.Mobile {
		workers = dnsWorkersMobile
		qCap = dnsQueueCapMobile
	}
	qto := cfg.QueryTimeout
	if qto <= 0 {
		qto = dnsDefaultQueryTO
	}
	mtu := cfg.MTU
	if mtu <= 0 && cfg.Device != nil {
		mtu = cfg.Device.MTU()
	}
	if mtu <= 0 {
		mtu = l3.DefaultTUNMTU
	}

	var v4, v6 netip.Addr
	if cfg.Responder != nil {
		v4 = cfg.Responder.ServiceIPv4()
		v6 = cfg.Responder.ServiceIPv6()
	}
	localV4 := cfg.LocalIPv4
	if localV4.IsValid() {
		localV4 = localV4.WithZone("").Unmap()
	}
	localV6 := cfg.LocalIPv6
	if localV6.IsValid() {
		localV6 = localV6.WithZone("")
	}

	ctx, cancel := context.WithCancel(context.Background())
	ai := &AsyncPacketInterceptor{
		v4:           v4,
		v6:           v6,
		localV4:      localV4,
		localV6:      localV6,
		mtu:          mtu,
		responder:    cfg.Responder,
		dev:          cfg.Device,
		queryTimeout: qto,
		jobs:         make(chan dnsPacketJob, qCap),
		ctx:          ctx,
		cancel:       cancel,
	}
	ai.bufPool = sync.Pool{
		New: func() any {
			b := make([]byte, dnsMaxQuerySize)
			return &b
		},
	}

	for range workers {
		ai.wg.Go(ai.workerLoop)
	}
	return ai
}

// Intercept implements EngineConfig.OutboundInterceptor.
// Fast-reject executes with zero locks, zero atomics, and zero allocations.
func (i *AsyncPacketInterceptor) Intercept(pkt []byte, info l3.PacketInfo) bool {
	if !i.matchesLocalDNSQuery(info) {
		return false
	}
	return i.enqueueDNSQuery(pkt, info)
}

func (i *AsyncPacketInterceptor) matchesLocalDNSQuery(info l3.PacketInfo) bool {
	if info.Proto != l3.ProtoUDP || info.DstPort != 53 || info.IsFragment || info.FragOffset != 0 || info.SrcPort == 0 {
		return false
	}
	if info.DstIP != i.v4 && info.DstIP != i.v6 {
		return false
	}
	return info.SrcIP == i.localV4 || info.SrcIP == i.localV6
}

func (i *AsyncPacketInterceptor) enqueueDNSQuery(pkt []byte, info l3.PacketInfo) bool {
	// Consume matched local UDP/53 traffic even if malformed/dropped so it never leaks to peers.
	payloadOff := info.IPHeaderLen + info.L4HeaderLen
	if payloadOff <= 0 || payloadOff >= info.TotalLen || info.TotalLen > len(pkt) {
		return true
	}
	payloadLen := info.TotalLen - payloadOff
	if payloadLen <= 0 || payloadLen > dnsMaxQuerySize || i.closed.Load() || i.responder == nil || i.dev == nil {
		return true
	}

	bufPtr := i.bufPool.Get().(*[]byte)
	buf := *bufPtr
	if cap(buf) < payloadLen {
		buf = make([]byte, payloadLen)
		*bufPtr = buf
	}
	payload := buf[:payloadLen]
	copy(payload, pkt[payloadOff:info.TotalLen])

	job := dnsPacketJob{
		isV6:    info.IPVersion == 6,
		srcIP:   info.SrcIP,
		dstIP:   info.DstIP,
		srcPort: info.SrcPort,
		payload: payload,
		bufPtr:  bufPtr,
	}
	select {
	case i.jobs <- job:
	default:
		i.bufPool.Put(bufPtr)
		i.dropped.Add(1)
	}
	return true
}

// Dropped returns the number of DNS queries dropped due to worker queue saturation.
func (i *AsyncPacketInterceptor) Dropped() uint64 {
	return i.dropped.Load()
}

// Close cancels all in-flight DNS queries and waits for all worker goroutines
// to finish strictly before returning (must be called before dev.Close()).
func (i *AsyncPacketInterceptor) Close() {
	if i == nil {
		return
	}
	i.stopOnce.Do(func() {
		i.closed.Store(true)
		i.cancel()
		i.wg.Wait()
		// Drain any queued jobs back into the pool.
		for {
			select {
			case job := <-i.jobs:
				if job.bufPtr != nil {
					i.bufPool.Put(job.bufPtr)
				}
			default:
				return
			}
		}
	})
}

func (i *AsyncPacketInterceptor) workerLoop() {
	frameBuf := make([]byte, dnsReplyBufferCap)
	var batch [1][]byte
	for {
		select {
		case <-i.ctx.Done():
			return
		case job := <-i.jobs:
			i.handleJob(job, frameBuf, &batch)
		}
	}
}

func (i *AsyncPacketInterceptor) handleJob(job dnsPacketJob, frameBuf []byte, batch *[1][]byte) {
	defer func() {
		if job.bufPtr != nil {
			i.bufPool.Put(job.bufPtr)
		}
	}()
	if i.ctx.Err() != nil {
		return
	}

	ipHdrLen := ipv4HeaderLen
	if job.isV6 {
		ipHdrLen = ipv6HeaderLen
	}
	maxPayload := max(min(i.mtu-ipHdrLen-udpHeaderLen, dnsMaxUDPPayload), 512)

	qCtx, cancel := context.WithTimeout(i.ctx, i.queryTimeout)
	respBytes, err := i.responder.HandleWireQueryMaxSize(qCtx, job.payload, maxPayload)
	cancel()
	if err != nil || len(respBytes) == 0 {
		return
	}

	totalLen := ipHdrLen + udpHeaderLen + len(respBytes)
	needed := device.Headroom + totalLen
	if needed > len(frameBuf) {
		return
	}

	pkt := frameBuf[device.Headroom:needed]
	if job.isV6 {
		buildIPv6UDPReply(pkt, job.dstIP, job.srcIP, 53, job.srcPort, respBytes)
	} else {
		buildIPv4UDPReply(pkt, job.dstIP, job.srcIP, 53, job.srcPort, respBytes)
	}

	if i.ctx.Err() != nil {
		return
	}
	batch[0] = frameBuf[:needed]
	_, _ = i.dev.WriteBatch(batch[:], device.Headroom)
}

func buildIPv4UDPReply(pkt []byte, srcIP, dstIP netip.Addr, srcPort, dstPort uint16, payload []byte) {
	udpLen := udpHeaderLen + len(payload)
	totalLen := ipv4HeaderLen + udpLen

	clear(pkt[:ipv4HeaderLen+udpHeaderLen])
	pkt[0] = 0x45 // Version 4, IHL 5
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000) // DF=1
	pkt[8] = 64                                  // TTL
	pkt[9] = l3.ProtoUDP
	s4 := srcIP.As4()
	d4 := dstIP.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[10:12], l3.ComputeChecksum(pkt[:ipv4HeaderLen]))

	udp := pkt[ipv4HeaderLen:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(udp[udpHeaderLen:], payload)

	info := l3.PacketInfo{
		IPVersion:   4,
		Proto:       l3.ProtoUDP,
		SrcIP:       srcIP,
		DstIP:       dstIP,
		IPHeaderLen: ipv4HeaderLen,
		L4HeaderLen: udpHeaderLen,
		TotalLen:    totalLen,
	}
	binary.BigEndian.PutUint16(udp[6:8], l3.ComputeUDPChecksum(pkt, info))
}

func buildIPv6UDPReply(pkt []byte, srcIP, dstIP netip.Addr, srcPort, dstPort uint16, payload []byte) {
	udpLen := udpHeaderLen + len(payload)
	totalLen := ipv6HeaderLen + udpLen

	clear(pkt[:ipv6HeaderLen+udpHeaderLen])
	pkt[0] = 0x60 // Version 6
	binary.BigEndian.PutUint16(pkt[4:6], uint16(udpLen))
	pkt[6] = l3.ProtoUDP
	pkt[7] = 64 // HopLimit
	s6 := srcIP.As16()
	d6 := dstIP.As16()
	copy(pkt[8:24], s6[:])
	copy(pkt[24:40], d6[:])

	udp := pkt[ipv6HeaderLen:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(udp[udpHeaderLen:], payload)

	info := l3.PacketInfo{
		IPVersion:   6,
		Proto:       l3.ProtoUDP,
		SrcIP:       srcIP,
		DstIP:       dstIP,
		IPHeaderLen: ipv6HeaderLen,
		L4HeaderLen: udpHeaderLen,
		TotalLen:    totalLen,
	}
	binary.BigEndian.PutUint16(udp[6:8], l3.ComputeUDPChecksum(pkt, info))
}

// NewMeshBoundForwarder returns a ForwardFunc that strictly verifies every
// upstream IP against isAllowed (failing closed if no active Exit Node or mesh
// route covers the upstream) and dials exclusively through dialFn (userspace
// NetstackDevice or mesh-IP-bound kernel socket, never underlay bypass).
func NewMeshBoundForwarder(
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	isAllowed func(netip.Addr) bool,
) ForwardFunc {
	return func(ctx context.Context, upstream string, req *mdns.Msg) (*mdns.Msg, error) {
		if dialFn == nil {
			return nil, errors.New("dns: mesh-bound dialer not configured")
		}
		ap, err := parseUpstreamAddrPort(upstream)
		if err != nil {
			return nil, err
		}
		if isAllowed != nil && !isAllowed(ap.Addr().Unmap()) {
			refused := new(mdns.Msg)
			refused.SetReply(req)
			refused.Authoritative = false
			refused.Rcode = mdns.RcodeRefused
			return refused, nil
		}
		conn, err := dialFn(ctx, "udp", ap.String())
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		if dl, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
		} else {
			_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		}
		co := &mdns.Conn{Conn: conn, UDPSize: dnsMaxUDPPayload}
		if err := co.WriteMsg(req); err != nil {
			return nil, err
		}
		return co.ReadMsg()
	}
}

func parseUpstreamAddrPort(upstream string) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(upstream); err == nil {
		if ap.Addr().Zone() != "" {
			return netip.AddrPort{}, errors.New("dns: zoned upstream IP disallowed")
		}
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
	}
	if ip, err := netip.ParseAddr(upstream); err == nil {
		if ip.Zone() != "" {
			return netip.AddrPort{}, errors.New("dns: zoned upstream IP disallowed")
		}
		return netip.AddrPortFrom(ip.Unmap(), 53), nil
	}
	return netip.AddrPort{}, errors.New("dns: upstream must be numeric IP or IP:port")
}
