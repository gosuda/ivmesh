//go:build unix

package device

import (
	"fmt"
	"os"

	"golang.zx2c4.com/wireguard/tun"

	"gosuda.org/ivmesh/internal/dataplane/l3"
)

// NewKernelTUNFromFile wraps an existing TUN file descriptor (for mobile
// VpnService / NEPacketTunnelProvider FD injection on Unix platforms).
func NewKernelTUNFromFile(file *os.File, mtu int) (*KernelTUN, error) {
	if file == nil {
		return nil, fmt.Errorf("device: nil TUN file")
	}
	if mtu <= 0 {
		mtu = l3.DefaultTUNMTU
	}
	dev, err := tun.CreateTUNFromFile(file, mtu)
	if err != nil {
		return nil, fmt.Errorf("device: wrap TUN file: %w", err)
	}
	return WrapTUNDevice(dev)
}
