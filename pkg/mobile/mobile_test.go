package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"runtime/debug"
	"testing"

	"gosuda.org/ivmesh/internal/dataplane/device"
)

type mockProtector struct {
	fds []int
}

func (m *mockProtector) Protect(fd int) error {
	m.fds = append(m.fds, fd)
	return nil
}

func assertMobileProfile(t *testing.T, prof MemoryProfile) {
	t.Helper()
	if prof.GoMemoryLimitBytes != 35<<20 {
		t.Fatalf("expected 35 MiB memory limit, got %d", prof.GoMemoryLimitBytes)
	}
	if prof.MaxDestinations != 4 || prof.MaxPendingPacketWrites != 16 || prof.PacketQueueBytes != 4<<20 {
		t.Fatalf("unexpected mobile RouterLimits: %+v", prof)
	}
	if prof.DestMaxPackets != 64 || prof.DestMaxBytes != 1<<20 || prof.OutboundShards != 2 || prof.CoDelCapacity != 32 || prof.BatchSize != 16 {
		t.Fatalf("unexpected mobile queue/batch profile: %+v", prof)
	}
}

func TestMobileControllerLifecycleProfileAndStatusJSON(t *testing.T) {
	assertMobileProfile(t, MobileProfile())

	ctrl := NewController()
	dev := device.NewChannelPacketDevice("mobile-tun0", DefaultMobileMTU, device.MobileBatchSize, 32)
	prot := &mockProtector{}

	if err := ctrl.Start(context.Background(), TunnelConfig{
		MeshID:         "ops",
		MTU:            DefaultMobileMTU,
		Protector:      prot,
		DeviceOverride: dev,
	}); err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	if err := ctrl.NotifyNetworkChange(context.Background()); err != nil {
		t.Fatalf("NotifyNetworkChange failed: %v", err)
	}

	raw, err := ctrl.StatusJSON()
	if err != nil {
		t.Fatalf("StatusJSON failed: %v", err)
	}
	var st TunnelStatus
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		t.Fatalf("unmarshal StatusJSON: %v", err)
	}
	if !st.Running || st.MeshID != "ops" || st.MTU != 1280 || !st.ProtectorWired || st.NetworkChanges != 1 {
		t.Fatalf("unexpected mobile status: %+v", st)
	}
	if err := ctrl.Stop(); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}

	devIOS := device.NewChannelPacketDevice("utun-ios", DefaultMobileMTU, device.MobileBatchSize, 32)
	if err := ctrl.Start(context.Background(), TunnelConfig{
		MeshID:         "ios-mesh",
		Protector:      nil,
		DeviceOverride: devIOS,
	}); err != nil {
		t.Fatalf("iOS Start (nil protector) failed: %v", err)
	}
	if err := ctrl.Stop(); err != nil {
		t.Fatalf("iOS Stop failed: %v", err)
	}
}

func TestMobileMTUValidationAndRefcountedMemoryLimit(t *testing.T) {
	// Reject MTU below RFC 8200 1280 floor, negative MTU, and above MaxMobileMTU.
	for _, badMTU := range []int{-1, 576, 1279, MaxMobileMTU + 1} {
		c := NewController()
		err := c.Start(context.Background(), TunnelConfig{
			MeshID:         "ops",
			MTU:            badMTU,
			DeviceOverride: device.NewChannelPacketDevice("m0", DefaultMobileMTU, device.MobileBatchSize, 8),
		})
		if !errors.Is(err, ErrInvalidMTU) {
			t.Fatalf("Start(MTU=%d): expected ErrInvalidMTU, got %v", badMTU, err)
		}
	}

	// Concurrent controllers refcount global debug.SetMemoryLimit without clobbering.
	orig := debug.SetMemoryLimit(-1)
	c1 := NewController()
	c2 := NewController()

	lim1 := int64(40 << 20)
	lim2 := int64(30 << 20)

	if err := c1.Start(context.Background(), TunnelConfig{
		MeshID:           "m1",
		MemoryLimitBytes: lim1,
		DeviceOverride:   device.NewChannelPacketDevice("m1", DefaultMobileMTU, device.MobileBatchSize, 8),
	}); err != nil {
		t.Fatalf("c1 Start: %v", err)
	}
	if cur := debug.SetMemoryLimit(-1); cur != lim1 {
		t.Fatalf("after c1 start limit = %d, want %d", cur, lim1)
	}

	if err := c2.Start(context.Background(), TunnelConfig{
		MeshID:           "m2",
		MemoryLimitBytes: lim2,
		DeviceOverride:   device.NewChannelPacketDevice("m2", DefaultMobileMTU, device.MobileBatchSize, 8),
	}); err != nil {
		t.Fatalf("c2 Start: %v", err)
	}
	if cur := debug.SetMemoryLimit(-1); cur != lim2 {
		t.Fatalf("after c2 start limit = %d, want min(%d,%d)=%d", cur, lim1, lim2, lim2)
	}

	// Stopping c1 first must NOT restore orig while c2 is still running.
	if err := c1.Stop(); err != nil {
		t.Fatalf("c1 Stop: %v", err)
	}
	if cur := debug.SetMemoryLimit(-1); cur != lim2 {
		t.Fatalf("after c1 stop while c2 active limit = %d, want %d", cur, lim2)
	}

	// Stopping c2 restores original memory limit.
	if err := c2.Stop(); err != nil {
		t.Fatalf("c2 Stop: %v", err)
	}
	if cur := debug.SetMemoryLimit(-1); cur != orig {
		t.Fatalf("after c2 stop limit = %d, want orig %d", cur, orig)
	}
}
