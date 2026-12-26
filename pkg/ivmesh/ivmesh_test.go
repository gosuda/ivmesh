package ivmesh

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"

	"gosuda.org/ivmesh/internal/dataplane/device"
	"gosuda.org/ivmesh/internal/overlay/dns"
	"gosuda.org/ivmesh/internal/overlay/routing"
)

func pumpDevices(ctx context.Context, src, dst device.PacketDevice) {
	bufs := [][]byte{device.AllocPacketBuf(1280)}
	sizes := []int{0}
	for {
		n, err := src.ReadBatch(bufs, sizes, device.Headroom)
		if err != nil || ctx.Err() != nil {
			return
		}
		for i := 0; i < n; i++ {
			pkt := bufs[i][:device.Headroom+sizes[i]]
			_, _ = dst.WriteBatch([][]byte{pkt}, device.Headroom)
		}
	}
}

func TestUserspaceSDKLoopbackDialMagicDNSAndPreConnectFilter(t *testing.T) {
	ipA := netip.MustParseAddr("10.240.0.10")
	ipB := netip.MustParseAddr("10.240.0.11")

	ef := routing.NewEgressFilter(routing.EgressFilterConfig{
		Mode: routing.EgressModeSubnetRouter,
		ApprovedSubnetRoutes: []netip.Prefix{
			netip.MustParsePrefix("10.240.0.0/16"),
		},
	})

	peers := []dns.PeerRecord{
		{Hostname: "node-a", IPv4: ipA},
		{Hostname: "node-b", IPv4: ipB},
	}

	cliA, err := New(Config{
		MeshSlug:         "ops",
		LocalIPv4:        ipA,
		MTU:              1280,
		PreConnectFilter: ef,
		Peers:            peers,
	})
	if err != nil {
		t.Fatalf("New A failed: %v", err)
	}
	cliB, err := New(Config{
		MeshSlug:  "ops",
		LocalIPv4: ipB,
		MTU:       1280,
		Peers:     peers,
	})
	if err != nil {
		t.Fatalf("New B failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := cliA.Start(ctx); err != nil {
		t.Fatalf("Start A failed: %v", err)
	}
	defer cliA.Close()
	if err := cliB.Start(ctx); err != nil {
		t.Fatalf("Start B failed: %v", err)
	}
	defer cliB.Close()

	// Connect A <-> B netstacks in-memory (simulating the IVNP L3 tunnel).
	go pumpDevices(ctx, cliA.Netstack(), cliB.Netstack())
	go pumpDevices(ctx, cliB.Netstack(), cliA.Netstack())

	// Blocked target outside approved routes (cloud IMDS via IPv4-mapped IPv6) fails pre-connect!
	if _, err := cliA.DialContext(ctx, "tcp", "[::ffff:169.254.169.254]:80"); !errors.Is(err, device.ErrDestinationBlocked) {
		t.Fatalf("expected ErrDestinationBlocked for IMDS, got %v", err)
	}

	// Listen on B and dial from A via MagicDNS hostname!
	ln, err := cliB.ListenTCP(netip.AddrPortFrom(ipB, 9090))
	if err != nil {
		t.Fatalf("ListenTCP: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()

	conn, err := cliA.DialContext(ctx, "tcp", "node-b.ops.ivmesh.internal:9090")
	if err != nil {
		t.Fatalf("DialContext via MagicDNS failed: %v", err)
	}
	defer conn.Close()

	_, _ = conn.Write([]byte("sdk-hello"))
	buf := make([]byte, 9)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "sdk-hello" {
		t.Fatalf("echo mismatch: %q err=%v", string(buf), err)
	}
}
