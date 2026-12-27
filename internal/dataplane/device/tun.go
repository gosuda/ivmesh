package device

import (
	"fmt"
	"sync"

	"golang.zx2c4.com/wireguard/tun"

	"gosuda.org/ivmesh/internal/dataplane/l3"
)

// KernelTUN adapts a wireguard/tun.Device to PacketDevice with native batch I/O
// and leading headroom support (Linux IFF_VNET_HDR, macOS utun, Windows Wintun).
type KernelTUN struct {
	dev       tun.Device
	name      string
	mtu       int
	batchSize int
	writeMu   sync.Mutex
	closeOnce sync.Once
	closeErr  error
}

var _ GROCapableDevice = (*KernelTUN)(nil)

// NewKernelTUN opens a new OS TUN device with the specified name and MTU.
func NewKernelTUN(name string, mtu int) (*KernelTUN, error) {
	if mtu <= 0 {
		mtu = l3.DefaultTUNMTU
	}
	dev, err := tun.CreateTUN(name, mtu)
	if err != nil {
		return nil, fmt.Errorf("device: create kernel TUN %q: %w", name, err)
	}
	return WrapTUNDevice(dev)
}

// WrapTUNDevice adapts an already-opened wireguard/tun.Device.
func WrapTUNDevice(dev tun.Device) (*KernelTUN, error) {
	if dev == nil {
		return nil, fmt.Errorf("device: nil tun.Device")
	}
	name, err := dev.Name()
	if err != nil {
		name = "tun"
	}
	mtu, err := dev.MTU()
	if err != nil || mtu <= 0 {
		mtu = l3.DefaultTUNMTU
	}
	bs := dev.BatchSize()
	if bs <= 0 {
		bs = 1
	}
	return &KernelTUN{
		dev:       dev,
		name:      name,
		mtu:       mtu,
		batchSize: bs,
	}, nil
}

func (t *KernelTUN) ReadBatch(bufs [][]byte, sizes []int, offset int) (int, error) {
	if offset < 0 {
		return 0, ErrInvalidOffset
	}
	return t.dev.Read(bufs, sizes, offset)
}

func (t *KernelTUN) WriteBatch(bufs [][]byte, offset int) (int, error) {
	if offset < 0 {
		return 0, ErrInvalidOffset
	}
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	return t.dev.Write(bufs, offset)
}

func (t *KernelTUN) MTU() int {
	return t.mtu
}

func (t *KernelTUN) Name() string {
	return t.name
}

func (t *KernelTUN) BatchSize() int {
	return t.batchSize
}

// RawDevice exposes the underlying wireguard/tun.Device for platform-specific
// event monitoring or link configuration.
func (t *KernelTUN) RawDevice() tun.Device {
	return t.dev
}

func (t *KernelTUN) Close() error {
	t.closeOnce.Do(func() {
		t.closeErr = t.dev.Close()
	})
	return t.closeErr
}
