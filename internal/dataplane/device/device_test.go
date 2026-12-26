package device

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"

	"gosuda.org/ivmesh/internal/dataplane/l3"
)

func TestChannelPacketDeviceBatchAndClose(t *testing.T) {
	dev := NewChannelPacketDevice("sim0", l3.DefaultTUNMTU, 16, 8)
	defer dev.Close()

	ctx := t.Context()
	p1 := []byte{0x45, 0, 0, 20, 1, 2, 3, 4}
	p2 := []byte{0x60, 0, 0, 0, 0, 0, 17, 64}
	if err := dev.InjectOutbound(ctx, p1); err != nil {
		t.Fatal(err)
	}
	if err := dev.InjectOutbound(ctx, p2); err != nil {
		t.Fatal(err)
	}

	bufs := [][]byte{AllocPacketBuf(l3.DefaultTUNMTU), AllocPacketBuf(l3.DefaultTUNMTU)}
	sizes := make([]int, 2)
	n, err := dev.ReadBatch(bufs, sizes, Headroom)
	if err != nil {
		t.Fatalf("ReadBatch: %v", err)
	}
	if n != 2 {
		t.Fatalf("ReadBatch n = %d, want 2", n)
	}
	if !bytes.Equal(bufs[0][Headroom:Headroom+sizes[0]], p1) {
		t.Fatalf("packet 0 mismatch")
	}
	if !bytes.Equal(bufs[1][Headroom:Headroom+sizes[1]], p2) {
		t.Fatalf("packet 1 mismatch")
	}

	// WriteBatch -> ReceiveInbound.
	writeBufs := [][]byte{
		bufs[0][:Headroom+sizes[0]],
		bufs[1][:Headroom+sizes[1]],
	}
	wn, err := dev.WriteBatch(writeBufs, Headroom)
	if err != nil || wn != 2 {
		t.Fatalf("WriteBatch = (%d, %v), want (2, nil)", wn, err)
	}
	got1, err := dev.ReceiveInbound(ctx)
	if err != nil || !bytes.Equal(got1, p1) {
		t.Fatalf("ReceiveInbound[0] = (%x, %v)", got1, err)
	}
	got2, err := dev.ReceiveInbound(ctx)
	if err != nil || !bytes.Equal(got2, p2) {
		t.Fatalf("ReceiveInbound[1] = (%x, %v)", got2, err)
	}

	// Close unblocks readers with ErrClosed.
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := dev.ReadBatch(bufs, sizes, Headroom); !errors.Is(err, ErrClosed) {
		t.Fatalf("ReadBatch after Close = %v, want ErrClosed", err)
	}
}

func TestNetstackDeviceTwoNodeTCPAndPreConnectFilter(t *testing.T) {
	ipA := netip.MustParseAddr("10.240.0.10")
	ipB := netip.MustParseAddr("10.240.0.20")
	imds := netip.MustParseAddr("169.254.169.254")

	filter := func(_ context.Context, _ string, dst netip.AddrPort) error {
		addr := dst.Addr().Unmap()
		if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr == imds {
			return errors.New("blocked loopback/IMDS")
		}
		return nil
	}

	devA, err := NewNetstackDevice(NetstackConfig{
		Name:             "ns-a",
		MTU:              l3.DefaultTUNMTU,
		LocalIPv4:        ipA,
		PreConnectFilter: filter,
	})
	if err != nil {
		t.Fatalf("NewNetstackDevice A: %v", err)
	}
	defer devA.Close()

	devB, err := NewNetstackDevice(NetstackConfig{
		Name:      "ns-b",
		MTU:       l3.DefaultTUNMTU,
		LocalIPv4: ipB,
	})
	if err != nil {
		t.Fatalf("NewNetstackDevice B: %v", err)
	}
	defer devB.Close()

	// Verify PreConnectFilter blocks direct AND IPv4-mapped IPv6 IMDS/loopback bypasses!
	for _, blocked := range []string{
		"127.0.0.1:80",
		"[::ffff:127.0.0.1]:80",
		"169.254.169.254:80",
		"[::ffff:169.254.169.254]:80",
	} {
		if _, err := devA.DialContext(t.Context(), "tcp", blocked); !errors.Is(err, ErrDestinationBlocked) {
			t.Fatalf("DialContext(%q) err = %v, want ErrDestinationBlocked", blocked, err)
		}
	}

	// Wire A <-> B raw IP packets via PacketDevice ReadBatch/WriteBatch.
	pump := func(src, dst PacketDevice) {
		bufs := make([][]byte, 8)
		for i := range bufs {
			bufs[i] = AllocPacketBuf(l3.DefaultTUNMTU)
		}
		sizes := make([]int, len(bufs))
		for {
			n, err := src.ReadBatch(bufs, sizes, Headroom)
			if err != nil {
				return
			}
			out := make([][]byte, n)
			for i := range n {
				out[i] = bufs[i][:Headroom+sizes[i]]
			}
			if _, err := dst.WriteBatch(out, Headroom); err != nil {
				return
			}
		}
	}
	go pump(devA, devB)
	go pump(devB, devA)

	ln, err := devB.ListenTCP(netip.AddrPortFrom(ipB, 8443))
	if err != nil {
		t.Fatalf("ListenTCP: %v", err)
	}
	defer ln.Close()

	serverErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		buf := make([]byte, 32)
		n, err := conn.Read(buf)
		if err != nil {
			serverErr <- err
			return
		}
		_, err = conn.Write(append([]byte("echo:"), buf[:n]...))
		serverErr <- err
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := devA.DialContext(ctx, "tcp", "10.240.0.20:8443")
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hello-gvisor")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	reply, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(reply) != "echo:hello-gvisor" {
		t.Fatalf("reply = %q, want echo:hello-gvisor", string(reply))
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server err: %v", err)
	}
}

func TestNetstackDeviceRejectsZonedIPv6BeforeFilter(t *testing.T) {
	filterCalled := false
	dev, err := NewNetstackDevice(NetstackConfig{
		Name:      "ns-zone",
		MTU:       l3.DefaultTUNMTU,
		LocalIPv6: netip.MustParseAddr("fd11:2233:4455::10"),
		PreConnectFilter: func(_ context.Context, _ string, _ netip.AddrPort) error {
			filterCalled = true
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewNetstackDevice: %v", err)
	}
	defer dev.Close()

	zonedTargets := []string{
		"[fe80::1%eth0]:80",
		"[::ffff:169.254.169.254%eth0]:80",
	}
	for _, target := range zonedTargets {
		ap, err := netip.ParseAddrPort(target)
		if err != nil {
			t.Fatalf("ParseAddrPort(%q): %v", target, err)
		}
		if err := dev.CheckPreConnect(t.Context(), "tcp", ap); !errors.Is(err, ErrDestinationBlocked) {
			t.Fatalf("CheckPreConnect(%q) err = %v, want ErrDestinationBlocked", target, err)
		}
		if _, err := dev.DialContext(t.Context(), "tcp", target); !errors.Is(err, ErrDestinationBlocked) {
			t.Fatalf("DialContext(%q) err = %v, want ErrDestinationBlocked", target, err)
		}
		if _, err := dev.DialAddrPort(t.Context(), "udp", ap); !errors.Is(err, ErrDestinationBlocked) {
			t.Fatalf("DialAddrPort(%q) err = %v, want ErrDestinationBlocked", target, err)
		}
		if _, err := dev.ListenTCP(ap); !errors.Is(err, ErrDestinationBlocked) {
			t.Fatalf("ListenTCP(%q) err = %v, want ErrDestinationBlocked", target, err)
		}
	}
	if filterCalled {
		t.Fatal("PreConnectFilter should not be invoked for zoned IPv6 addresses")
	}
}
