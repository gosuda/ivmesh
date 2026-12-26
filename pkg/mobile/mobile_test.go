package mobile

import (
	"context"
	"encoding/json"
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

func TestMobileControllerLifecycleProfileAndStatusJSON(t *testing.T) {
	prof := MobileProfile()
	if prof.GoMemoryLimitBytes != 35<<20 {
		t.Fatalf("expected 35 MiB memory limit, got %d", prof.GoMemoryLimitBytes)
	}
	if prof.MaxDestinations != 4 || prof.MaxPendingPacketWrites != 16 || prof.PacketQueueBytes != 4<<20 {
		t.Fatalf("unexpected mobile RouterLimits: %+v", prof)
	}
	if prof.DestMaxPackets != 64 || prof.DestMaxBytes != 1<<20 || prof.OutboundShards != 2 || prof.CoDelCapacity != 32 || prof.BatchSize != 16 {
		t.Fatalf("unexpected mobile queue/batch profile: %+v", prof)
	}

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

	// Also verify iOS path (nil SocketProtector) starts cleanly.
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
