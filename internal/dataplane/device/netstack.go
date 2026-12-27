package device

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"gosuda.org/ivmesh/internal/dataplane/l3"
)

const netstackNICID tcpip.NICID = 1

// ErrDestinationBlocked is returned when the PreConnectFilter rejects a target.
var ErrDestinationBlocked = errors.New("device: destination blocked by pre-connect filter")

// PreConnectFilter inspects normalized (addr.Unmap()) destination targets
// before a userspace netstack dial or host egress socket connection opens.
type PreConnectFilter func(ctx context.Context, network string, dst netip.AddrPort) error

// NetstackConfig configures a gVisor userspace netstack PacketDevice.
type NetstackConfig struct {
	Name             string
	MTU              int
	LocalIPv4        netip.Addr
	LocalIPv6        netip.Addr
	BatchSize        int
	ChannelDepth     int
	Promiscuous      bool
	Spoofing         bool
	PreConnectFilter PreConnectFilter
}

// NetstackDevice implements PacketDevice backed by gvisor.dev/gvisor/pkg/tcpip.
// It supports userspace DialContext, ListenTCP, ListenUDP, pre-connect
// destination filtering (normalizing IPv4-mapped IPv6 via addr.Unmap()), and
// custom TCP/UDP forwarders for Subnet Router / Exit Node / Interop Zone SNAT.
type NetstackDevice struct {
	name      string
	mtu       int
	batchSize int
	stack     *stack.Stack
	linkEP    *channel.Endpoint

	filterMu sync.RWMutex
	filter   PreConnectFilter

	readCtx    context.Context
	readCancel context.CancelFunc
	writeMu    sync.Mutex
	closeOnce  sync.Once
}

// NewNetstackDevice creates and initializes a gVisor userspace netstack device.
func NewNetstackDevice(cfg NetstackConfig) (*NetstackDevice, error) {
	cfg = normalizeNetstackConfig(cfg)

	s := newNetstackTCPStack()
	linkEP := channel.New(cfg.ChannelDepth, uint32(cfg.MTU), "")
	if tcpipErr := s.CreateNIC(netstackNICID, linkEP); tcpipErr != nil {
		s.Close()
		return nil, fmt.Errorf("device: gvisor CreateNIC: %s", tcpipErr)
	}
	if err := configureNetstackAddresses(s, cfg); err != nil {
		s.Close()
		return nil, err
	}
	if err := configureNetstackModes(s, cfg); err != nil {
		s.Close()
		return nil, err
	}

	readCtx, readCancel := context.WithCancel(context.Background())
	return &NetstackDevice{
		name:       cfg.Name,
		mtu:        cfg.MTU,
		batchSize:  cfg.BatchSize,
		stack:      s,
		linkEP:     linkEP,
		filter:     cfg.PreConnectFilter,
		readCtx:    readCtx,
		readCancel: readCancel,
	}, nil
}

func normalizeNetstackConfig(cfg NetstackConfig) NetstackConfig {
	if cfg.Name == "" {
		cfg.Name = "ivm-netstack"
	}
	if cfg.MTU <= 0 {
		cfg.MTU = l3.DefaultTUNMTU
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = DesktopBatchSize
	}
	if cfg.ChannelDepth <= 0 {
		cfg.ChannelDepth = 512
	}
	return cfg
}

func newNetstackTCPStack() *stack.Stack {
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
			icmp.NewProtocol6,
		},
	})
	// Enable TCP SACK for resilient loss recovery over tunnel links.
	sackOpt := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sackOpt)
	return s
}

func configureNetstackAddresses(s *stack.Stack, cfg NetstackConfig) error {
	var routes []tcpip.Route
	if cfg.LocalIPv4.IsValid() {
		v4 := cfg.LocalIPv4.Unmap()
		if !v4.Is4() {
			return fmt.Errorf("device: LocalIPv4 %v is not IPv4", cfg.LocalIPv4)
		}
		protoAddr := tcpip.ProtocolAddress{
			Protocol:          ipv4.ProtocolNumber,
			AddressWithPrefix: netip.PrefixFrom(v4, 32),
		}
		if tcpipErr := s.AddProtocolAddress(netstackNICID, protoAddr, stack.AddressProperties{}); tcpipErr != nil {
			return fmt.Errorf("device: gvisor AddProtocolAddress(v4): %s", tcpipErr)
		}
		routes = append(routes, tcpip.Route{
			Destination: header.IPv4EmptySubnet,
			NIC:         netstackNICID,
		})
	}
	if cfg.LocalIPv6.IsValid() {
		v6 := cfg.LocalIPv6.Unmap()
		if !v6.Is6() {
			return fmt.Errorf("device: LocalIPv6 %v is not IPv6", cfg.LocalIPv6)
		}
		protoAddr := tcpip.ProtocolAddress{
			Protocol:          ipv6.ProtocolNumber,
			AddressWithPrefix: netip.PrefixFrom(v6, 128),
		}
		if tcpipErr := s.AddProtocolAddress(netstackNICID, protoAddr, stack.AddressProperties{}); tcpipErr != nil {
			return fmt.Errorf("device: gvisor AddProtocolAddress(v6): %s", tcpipErr)
		}
		routes = append(routes, tcpip.Route{
			Destination: header.IPv6EmptySubnet,
			NIC:         netstackNICID,
		})
	}
	if len(routes) == 0 {
		routes = []tcpip.Route{
			{Destination: header.IPv4EmptySubnet, NIC: netstackNICID},
			{Destination: header.IPv6EmptySubnet, NIC: netstackNICID},
		}
	}
	s.SetRouteTable(routes)
	return nil
}

func configureNetstackModes(s *stack.Stack, cfg NetstackConfig) error {
	if cfg.Promiscuous {
		if tcpipErr := s.SetPromiscuousMode(netstackNICID, true); tcpipErr != nil {
			return fmt.Errorf("device: gvisor SetPromiscuousMode: %s", tcpipErr)
		}
	}
	if cfg.Spoofing {
		if tcpipErr := s.SetSpoofing(netstackNICID, true); tcpipErr != nil {
			return fmt.Errorf("device: gvisor SetSpoofing: %s", tcpipErr)
		}
	}
	return nil
}

// Stack returns the underlying gVisor *stack.Stack for overlay Subnet Router,
// Exit Node, and Interop Zone SNAT integration.
func (n *NetstackDevice) Stack() *stack.Stack {
	return n.stack
}

// SetPreConnectFilter atomically replaces the pre-connect destination filter.
func (n *NetstackDevice) SetPreConnectFilter(fn PreConnectFilter) {
	n.filterMu.Lock()
	n.filter = fn
	n.filterMu.Unlock()
}

// CheckPreConnect normalizes target with addr.Unmap() and invokes the
// registered PreConnectFilter, if any. Zoned IPv6 addresses are rejected before
// invoking PreConnectFilter.
func (n *NetstackDevice) CheckPreConnect(ctx context.Context, network string, target netip.AddrPort) error {
	if !target.IsValid() {
		return errors.New("device: invalid target address")
	}
	if target.Addr().Zone() != "" {
		return fmt.Errorf("%w: zoned IPv6 address is not allowed", ErrDestinationBlocked)
	}
	norm := netip.AddrPortFrom(target.Addr().Unmap(), target.Port())
	n.filterMu.RLock()
	fn := n.filter
	n.filterMu.RUnlock()
	if fn == nil {
		return nil
	}
	return fn(ctx, network, norm)
}

// SetTCPForwarder installs a gVisor TCP forwarder (for Subnet Router / Exit Node / Interop SNAT).
func (n *NetstackDevice) SetTCPForwarder(rcvWnd, maxInFlight int, handler func(*tcp.ForwarderRequest)) {
	fwd := tcp.NewForwarder(n.stack, rcvWnd, maxInFlight, handler)
	n.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, fwd.HandlePacket)
}

// SetUDPForwarder installs a gVisor UDP forwarder (for Subnet Router / Exit Node / Interop SNAT).
func (n *NetstackDevice) SetUDPForwarder(handler udp.ForwarderHandler) {
	fwd := udp.NewForwarder(n.stack, handler)
	n.stack.SetTransportProtocolHandler(udp.ProtocolNumber, fwd.HandlePacket)
}

// DialContext opens a userspace TCP or UDP connection through the gVisor stack,
// normalizing the destination with addr.Unmap() and enforcing PreConnectFilter
// prior to connecting.
func (n *NetstackDevice) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, fmt.Errorf("device: parse dial address %q: %w", address, err)
	}
	return n.DialAddrPort(ctx, network, ap)
}

// DialAddrPort opens a userspace TCP or UDP connection to a numeric AddrPort
// after rejecting zoned IPv6 addresses, normalizing with addr.Unmap(), and
// checking PreConnectFilter.
func (n *NetstackDevice) DialAddrPort(ctx context.Context, network string, target netip.AddrPort) (net.Conn, error) {
	if !target.IsValid() {
		return nil, fmt.Errorf("device: invalid target address")
	}
	if target.Addr().Zone() != "" {
		return nil, fmt.Errorf("%w: zoned IPv6 address is not allowed", ErrDestinationBlocked)
	}
	normAddr := target.Addr().Unmap()
	normTarget := netip.AddrPortFrom(normAddr, target.Port())

	if err := n.CheckPreConnect(ctx, network, normTarget); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDestinationBlocked, err)
	}

	fullAddr, protoNum, err := toTCPIPFullAddr(normTarget)
	if err != nil {
		return nil, err
	}

	switch network {
	case "tcp", "tcp4", "tcp6":
		if network == "tcp4" && !normAddr.Is4() {
			return nil, fmt.Errorf("device: tcp4 requires IPv4 address")
		}
		if network == "tcp6" && !normAddr.Is6() {
			return nil, fmt.Errorf("device: tcp6 requires IPv6 address")
		}
		return gonet.DialContextTCP(ctx, n.stack, fullAddr, protoNum)
	case "udp", "udp4", "udp6":
		if network == "udp4" && !normAddr.Is4() {
			return nil, fmt.Errorf("device: udp4 requires IPv4 address")
		}
		if network == "udp6" && !normAddr.Is6() {
			return nil, fmt.Errorf("device: udp6 requires IPv6 address")
		}
		return gonet.DialUDP(n.stack, nil, &fullAddr, protoNum)
	default:
		return nil, fmt.Errorf("device: unsupported netstack dial network %q", network)
	}
}

// ListenTCP opens a TCP listener on the userspace gVisor stack.
func (n *NetstackDevice) ListenTCP(addr netip.AddrPort) (*gonet.TCPListener, error) {
	if !addr.IsValid() {
		return nil, fmt.Errorf("device: invalid listen address")
	}
	if addr.Addr().Zone() != "" {
		return nil, fmt.Errorf("%w: zoned IPv6 address is not allowed", ErrDestinationBlocked)
	}
	norm := netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	fullAddr, protoNum, err := toTCPIPFullAddr(norm)
	if err != nil {
		return nil, err
	}
	return gonet.ListenTCP(n.stack, fullAddr, protoNum)
}

// ListenUDP opens a UDP listener on the userspace gVisor stack.
func (n *NetstackDevice) ListenUDP(addr netip.AddrPort) (*gonet.UDPConn, error) {
	if !addr.IsValid() {
		return nil, fmt.Errorf("device: invalid listen address")
	}
	if addr.Addr().Zone() != "" {
		return nil, fmt.Errorf("%w: zoned IPv6 address is not allowed", ErrDestinationBlocked)
	}
	norm := netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	fullAddr, protoNum, err := toTCPIPFullAddr(norm)
	if err != nil {
		return nil, err
	}
	return gonet.DialUDP(n.stack, &fullAddr, nil, protoNum)
}

func toTCPIPFullAddr(ap netip.AddrPort) (tcpip.FullAddress, tcpip.NetworkProtocolNumber, error) {
	if !ap.IsValid() {
		return tcpip.FullAddress{}, 0, fmt.Errorf("device: invalid IP address %v", ap)
	}
	if ap.Addr().Zone() != "" {
		return tcpip.FullAddress{}, 0, fmt.Errorf("%w: zoned IPv6 address is not allowed", ErrDestinationBlocked)
	}
	addr := ap.Addr().Unmap()
	if addr.Is4() {
		a4 := addr.As4()
		return tcpip.FullAddress{
			NIC:  netstackNICID,
			Addr: netip.AddrFrom4(a4),
			Port: ap.Port(),
		}, ipv4.ProtocolNumber, nil
	}
	if addr.Is6() {
		a6 := addr.As16()
		return tcpip.FullAddress{
			NIC:  netstackNICID,
			Addr: netip.AddrFrom16(a6),
			Port: ap.Port(),
		}, ipv6.ProtocolNumber, nil
	}
	return tcpip.FullAddress{}, 0, fmt.Errorf("device: invalid IP address %v", ap)
}

func copyPacketBufferTo(dst []byte, pb *stack.PacketBuffer) (int, error) {
	total := pb.Size()
	if total > len(dst) {
		return 0, ErrBufferTooSmall
	}
	written := 0
	for _, slice := range pb.AsSlices() {
		written += copy(dst[written:], slice)
	}
	return written, nil
}

func (n *NetstackDevice) ReadBatch(bufs [][]byte, sizes []int, offset int) (int, error) {
	if offset < 0 {
		return 0, ErrInvalidOffset
	}
	if len(bufs) == 0 {
		return 0, nil
	}
	if len(sizes) < len(bufs) {
		return 0, ErrBufferTooSmall
	}

	pkt := n.linkEP.ReadContext(n.readCtx)
	if pkt == nil {
		return 0, ErrClosed
	}
	sz, err := copyPacketBufferTo(bufs[0][offset:], pkt)
	pkt.DecRef()
	if err != nil {
		return 0, err
	}
	sizes[0] = sz
	count := 1

	limit := min(len(bufs), n.batchSize)
	for count < limit {
		nextPkt := n.linkEP.Read()
		if nextPkt == nil {
			break
		}
		sz, err := copyPacketBufferTo(bufs[count][offset:], nextPkt)
		nextPkt.DecRef()
		if err != nil {
			return count, err
		}
		sizes[count] = sz
		count++
	}
	return count, nil
}

func (n *NetstackDevice) WriteBatch(bufs [][]byte, offset int) (int, error) {
	if offset < 0 {
		return 0, ErrInvalidOffset
	}
	n.writeMu.Lock()
	defer n.writeMu.Unlock()
	if n.readCtx.Err() != nil {
		return 0, ErrClosed
	}
	written := 0
	for _, buf := range bufs {
		if offset > len(buf) {
			return written, ErrBufferTooSmall
		}
		raw := buf[offset:]
		if len(raw) < 1 {
			continue
		}
		var proto tcpip.NetworkProtocolNumber
		switch raw[0] >> 4 {
		case 4:
			proto = ipv4.ProtocolNumber
		case 6:
			proto = ipv6.ProtocolNumber
		default:
			continue
		}
		pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(raw),
		})
		n.linkEP.InjectInbound(proto, pb)
		pb.DecRef()
		written++
	}
	return written, nil
}

func (n *NetstackDevice) MTU() int       { return n.mtu }
func (n *NetstackDevice) Name() string   { return n.name }
func (n *NetstackDevice) BatchSize() int { return n.batchSize }

func (n *NetstackDevice) Close() error {
	n.closeOnce.Do(func() {
		n.readCancel()
		n.writeMu.Lock()
		n.linkEP.Close()
		n.stack.Close()
		n.writeMu.Unlock()
	})
	return nil
}
