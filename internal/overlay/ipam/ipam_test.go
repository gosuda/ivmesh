package ipam

import (
	"crypto/sha512"
	"errors"
	"net/netip"
	"testing"
)

func TestDeriveULAPrefixDeterministicAndSpecCompliant(t *testing.T) {
	rootPub := []byte("mesh-root-ca-slh-dsa-256s-pubkey-material")
	meshUUID := []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10}

	pfx, err := DeriveULAPrefix(rootPub, meshUUID)
	if err != nil {
		t.Fatalf("DeriveULAPrefix failed: %v", err)
	}
	if pfx.Bits() != 48 {
		t.Fatalf("expected /48 prefix, got /%d", pfx.Bits())
	}

	h := sha512.New()
	h.Write([]byte("ivmesh-ula-v1"))
	h.Write(rootPub)
	h.Write(meshUUID)
	sum := h.Sum(nil)

	raw := pfx.Addr().As16()
	if raw[0] != 0xfd {
		t.Fatalf("expected ULA byte 0xfd, got 0x%02x", raw[0])
	}
	for i := 0; i < 5; i++ {
		if raw[1+i] != sum[i] {
			t.Fatalf("byte %d mismatch: got 0x%02x want 0x%02x", 1+i, raw[1+i], sum[i])
		}
	}
	for i := 6; i < 16; i++ {
		if raw[i] != 0 {
			t.Fatalf("expected trailing host byte %d to be 0, got 0x%02x", i, raw[i])
		}
	}

	svc6, err := ServiceIPv6(pfx)
	if err != nil {
		t.Fatalf("ServiceIPv6 failed: %v", err)
	}
	svcRaw := svc6.As16()
	if svcRaw[15] != 1 {
		t.Fatalf("expected ::1 service IP, got %s", svc6)
	}

	// Empty inputs must fail.
	if _, err := DeriveULAPrefix(nil, meshUUID); !errors.Is(err, ErrEmptyTrustRoot) {
		t.Fatalf("expected ErrEmptyTrustRoot, got %v", err)
	}
	if _, err := DeriveULAPrefix(rootPub, nil); !errors.Is(err, ErrEmptyTrustRoot) {
		t.Fatalf("expected ErrEmptyTrustRoot, got %v", err)
	}
}

func TestPoolDefaultsAndSizingLimits(t *testing.T) {
	rootPub := []byte("root-key")
	meshUUID := []byte("mesh-uuid-16byte")

	pool, err := NewPool(Config{
		MeshRootCAPubKey: rootPub,
		MeshUUID:         meshUUID,
	})
	if err != nil {
		t.Fatalf("NewPool default failed: %v", err)
	}
	if got := pool.IPv4Prefix().String(); got != "10.240.0.0/16" {
		t.Fatalf("default IPv4 prefix: got %s want 10.240.0.0/16", got)
	}
	if got := pool.ServiceIPv4().String(); got != "10.240.0.1" {
		t.Fatalf("default service IPv4: got %s want 10.240.0.1", got)
	}

	// /14 should succeed.
	pool14, err := NewPool(Config{
		IPv4Prefix:       netip.MustParsePrefix("10.240.0.0/14"),
		MeshRootCAPubKey: rootPub,
		MeshUUID:         meshUUID,
	})
	if err != nil {
		t.Fatalf("NewPool /14 failed: %v", err)
	}
	if got := pool14.ServiceIPv4().String(); got != "10.240.0.1" {
		t.Fatalf("/14 service IPv4: got %s want 10.240.0.1", got)
	}

	// /13 exceeds /14 max size and must be rejected.
	if _, err := NewPool(Config{
		IPv4Prefix:       netip.MustParsePrefix("10.240.0.0/13"),
		MeshRootCAPubKey: rootPub,
		MeshUUID:         meshUUID,
	}); !errors.Is(err, ErrPrefixTooLarge) {
		t.Fatalf("expected ErrPrefixTooLarge for /13, got %v", err)
	}
}

func TestPoolAllocateReserveRelease(t *testing.T) {
	pool, err := NewPool(Config{
		IPv4Prefix:       netip.MustParsePrefix("10.240.1.0/29"), // .0 net, .1 svc, .2..6 usable (5 hosts), .7 bcast
		MeshRootCAPubKey: []byte("root"),
		MeshUUID:         []byte("uuid"),
	})
	if err != nil {
		t.Fatalf("NewPool failed: %v", err)
	}

	seenV4 := make(map[netip.Addr]bool)
	for i := 0; i < 5; i++ {
		id := string(rune('a' + i))
		alloc, err := pool.Allocate(id)
		if err != nil {
			t.Fatalf("Allocate %d failed: %v", i, err)
		}
		if alloc.IPv4 == pool.ServiceIPv4() {
			t.Fatalf("allocated reserved service IPv4")
		}
		if alloc.IPv6 == pool.ServiceIPv6() {
			t.Fatalf("allocated reserved service IPv6")
		}
		if seenV4[alloc.IPv4] {
			t.Fatalf("duplicate IPv4 %s", alloc.IPv4)
		}
		seenV4[alloc.IPv4] = true
	}

	// 6th allocation must fail with exhaustion.
	if _, err := pool.Allocate("overflow"); !errors.Is(err, ErrPoolExhausted) {
		t.Fatalf("expected ErrPoolExhausted, got %v", err)
	}

	// Idempotent allocate for existing owner.
	again, err := pool.Allocate("a")
	if err != nil || !again.IPv4.IsValid() {
		t.Fatalf("idempotent allocate failed: %v", err)
	}

	// Release and re-allocate.
	pool.Release("a")
	reused, err := pool.Allocate("f")
	if err != nil {
		t.Fatalf("allocate after release failed: %v", err)
	}
	if reused.IPv4 != again.IPv4 {
		t.Fatalf("expected freed IPv4 %s, got %s", again.IPv4, reused.IPv4)
	}

	// Cannot reserve service IP.
	if err := pool.Reserve("bad", Allocation{IPv4: pool.ServiceIPv4()}); !errors.Is(err, ErrAddressReserved) {
		t.Fatalf("expected ErrAddressReserved, got %v", err)
	}
}

func TestRouteOverlapDetection(t *testing.T) {
	existing := []RouteEntry{
		{Interface: "eth0", Prefix: netip.MustParsePrefix("192.168.1.0/24"), Source: "interface"},
		{Interface: "tailscale0", Prefix: netip.MustParsePrefix("100.64.0.0/10"), Source: "tailscale"},
		{Interface: "wt0", Prefix: netip.MustParsePrefix("100.88.0.0/16"), Source: "netbird"},
		{Interface: "eth0", Prefix: netip.MustParsePrefix("0.0.0.0/0"), Source: "os-route"},
	}

	// Default 10.240.0.0/16 has zero overlap.
	if err := CheckStartupOverlaps([]netip.Prefix{netip.MustParsePrefix("10.240.0.0/16")}, existing, true); err != nil {
		t.Fatalf("expected no overlap for default 10.240.0.0/16, got %v", err)
	}

	// Overlapping tailscale0 CGNAT must fail.
	conflicts := CheckRouteOverlaps([]netip.Prefix{netip.MustParsePrefix("100.100.0.0/16")}, existing, true)
	if len(conflicts) == 0 {
		t.Fatalf("expected overlap conflict with tailscale0/CGNAT")
	}
	hasLegacy := false
	for _, c := range conflicts {
		if c.LegacyVPNMatch {
			hasLegacy = true
		}
	}
	if !hasLegacy {
		t.Fatalf("expected LegacyVPNMatch=true")
	}

	// Strict coexistence rejects /32 inside CGNAT even without tailscale0 present.
	if err := CheckStartupOverlaps([]netip.Prefix{netip.MustParsePrefix("100.64.1.2/32")}, nil, true); !errors.Is(err, ErrRouteOverlapFound) {
		t.Fatalf("expected ErrRouteOverlapFound for CGNAT in strict coexistence, got %v", err)
	}

	// IPv4-mapped IPv6 prefix ::ffff:192.168.1.0/120 normalizes to 192.168.1.0/24 and detects overlap.
	if err := CheckStartupOverlaps([]netip.Prefix{netip.MustParsePrefix("::ffff:192.168.1.0/120")}, existing, false); !errors.Is(err, ErrRouteOverlapFound) {
		t.Fatalf("expected ErrRouteOverlapFound for 4in6 prefix overlapping 192.168.1.0/24, got %v", err)
	}
}
