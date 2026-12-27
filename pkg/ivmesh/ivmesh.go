// Package ivmesh provides an embedded zero-capability userspace Go SDK backed by
// gVisor netstack, in-process MagicDNS, and the ivmesh Cat-5 IVNP data plane.
package ivmesh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"

	mdns "github.com/miekg/dns"

	"gosuda.org/ivmesh/internal/dataplane/device"
	"gosuda.org/ivmesh/internal/dataplane/engine"
	"gosuda.org/ivmesh/internal/overlay/dns"
	"gosuda.org/ivmesh/internal/overlay/ipam"
	"gosuda.org/ivmesh/internal/overlay/routing"
)

var (
	ErrNotStarted = errors.New("ivmesh: client not started")
	ErrClosed     = errors.New("ivmesh: client closed")
)

// Config configures an embedded zero-capability userspace ivmesh Client.
type Config struct {
	MeshSlug         string
	LocalIPv4        netip.Addr
	LocalIPv6        netip.Addr
	MTU              int
	DomainSuffix     string
	Peers            []dns.PeerRecord
	PreConnectFilter *routing.EgressFilter
	// EngineConfig optionally attaches a live Cat-5 IVNP data-plane Engine to the netstack device.
	EngineConfig *engine.EngineConfig
}

// Client is an embedded userspace ivmesh node exposing DialContext and ListenTCP
// without requiring OS TUN interfaces or elevated privileges.
type Client struct {
	cfg      Config
	mu       sync.RWMutex
	started  bool
	closed   bool
	netstack *device.NetstackDevice
	resolver *dns.Responder
	eng      *engine.Engine
}

// New creates a new embedded userspace ivmesh Client.
func New(cfg Config) (*Client, error) {
	if cfg.MTU <= 0 {
		cfg.MTU = 1280
	}
	if !cfg.LocalIPv4.IsValid() && !cfg.LocalIPv6.IsValid() {
		cfg.LocalIPv4 = netip.MustParseAddr("10.240.0.2")
	}
	return &Client{cfg: cfg}, nil
}

// Start initializes the gVisor userspace netstack, MagicDNS responder, and optional
// Cat-5 IVNP Engine.
func (c *Client) Start(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrClosed
	}
	if c.started {
		return nil
	}

	var preFilter device.PreConnectFilter
	if c.cfg.PreConnectFilter != nil {
		ef := c.cfg.PreConnectFilter
		preFilter = func(_ context.Context, network string, dst netip.AddrPort) error {
			proto := routing.EgressProtoTCP
			if len(network) >= 3 && network[:3] == "udp" {
				proto = routing.EgressProtoUDP
			}
			return ef.Check(proto, dst.Addr())
		}
	}

	ns, err := device.NewNetstackDevice(device.NetstackConfig{
		Name:             "ivmesh-sdk-" + c.cfg.MeshSlug,
		MTU:              c.cfg.MTU,
		LocalIPv4:        c.cfg.LocalIPv4,
		LocalIPv6:        c.cfg.LocalIPv6,
		PreConnectFilter: preFilter,
	})
	if err != nil {
		return fmt.Errorf("ivmesh: init gvisor netstack: %w", err)
	}

	var svc4, svc6 netip.Addr
	if c.cfg.LocalIPv4.IsValid() {
		svc4, _ = ipam.ServiceIPv4(netip.MustParsePrefix(ipam.DefaultIPv4CIDR))
	}
	res := dns.NewResponder(dns.Config{
		MeshSlug:     c.cfg.MeshSlug,
		DomainSuffix: c.cfg.DomainSuffix,
		ServiceIPv4:  svc4,
		ServiceIPv6:  svc6,
		Detector:     dns.StaticDetector{},
	})
	res.SetPeers(c.cfg.Peers)

	if c.cfg.EngineConfig != nil {
		ec := *c.cfg.EngineConfig
		ec.Device = ns
		eng, err := engine.New(ctx, ec)
		if err != nil {
			_ = ns.Close()
			return fmt.Errorf("ivmesh: start data-plane engine: %w", err)
		}
		c.eng = eng
	}

	c.netstack = ns
	c.resolver = res
	c.started = true
	return nil
}

// Netstack exposes the underlying gVisor NetstackDevice for custom testing or packet bridging.
func (c *Client) Netstack() *device.NetstackDevice {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.netstack
}

// Resolver returns the in-process MagicDNS responder.
func (c *Client) Resolver() *dns.Responder {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.resolver
}

// Engine returns the attached data-plane Engine (nil when running standalone netstack mode).
func (c *Client) Engine() *engine.Engine {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.eng
}

// SetPeers updates the in-process MagicDNS peer records.
func (c *Client) SetPeers(peers []dns.PeerRecord) {
	c.mu.RLock()
	res := c.resolver
	c.mu.RUnlock()
	if res != nil {
		res.SetPeers(peers)
	}
}

// DialContext opens a userspace TCP or UDP connection over the mesh, resolving
// MagicDNS hostnames (<node>.<mesh>.ivmesh.internal) automatically via miekg/dns.
func (c *Client) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	c.mu.RLock()
	ns := c.netstack
	res := c.resolver
	started := c.started
	closed := c.closed
	c.mu.RUnlock()

	if closed {
		return nil, ErrClosed
	}
	if !started || ns == nil {
		return nil, ErrNotStarted
	}

	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("ivmesh: invalid address %q: %w", address, err)
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("ivmesh: invalid port %q: %w", portStr, err)
	}

	addr, err := netip.ParseAddr(host)
	if err != nil {
		// Resolve hostname through in-process MagicDNS responder.
		resolved, rErr := resolveName(ctx, res, host)
		if rErr != nil {
			return nil, rErr
		}
		addr = resolved
	}
	return ns.DialAddrPort(ctx, network, netip.AddrPortFrom(addr.Unmap(), uint16(portNum)))
}

// ListenTCP opens a userspace TCP listener on the embedded mesh IP and port.
func (c *Client) ListenTCP(addr netip.AddrPort) (net.Listener, error) {
	c.mu.RLock()
	ns := c.netstack
	started := c.started
	closed := c.closed
	c.mu.RUnlock()

	if closed {
		return nil, ErrClosed
	}
	if !started || ns == nil {
		return nil, ErrNotStarted
	}
	return ns.ListenTCP(addr)
}

// Close shuts down the data-plane engine and gVisor netstack.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	eng := c.eng
	ns := c.netstack
	c.mu.Unlock()

	var firstErr error
	if eng != nil {
		if err := eng.Close(); err != nil {
			firstErr = err
		}
	}
	if ns != nil {
		if err := ns.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func extractAddrFromAnswers(answers []mdns.RR) (netip.Addr, bool) {
	for _, rr := range answers {
		switch v := rr.(type) {
		case *mdns.A:
			if ip, ok := netip.AddrFromSlice(v.A); ok {
				return ip.Unmap(), true
			}
		case *mdns.AAAA:
			if ip, ok := netip.AddrFromSlice(v.AAAA); ok {
				return ip, true
			}
		}
	}
	return netip.Addr{}, false
}

func resolveName(ctx context.Context, res *dns.Responder, host string) (netip.Addr, error) {
	if res == nil {
		return netip.Addr{}, fmt.Errorf("ivmesh: DNS resolver unavailable for %q", host)
	}
	for _, qtype := range []uint16{mdns.TypeA, mdns.TypeAAAA} {
		q := new(mdns.Msg)
		q.SetQuestion(mdns.Fqdn(host), qtype)
		ans := res.Resolve(ctx, q)
		if ip, ok := extractAddrFromAnswers(ans.Answer); ok {
			return ip, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("ivmesh: could not resolve %q", host)
}
