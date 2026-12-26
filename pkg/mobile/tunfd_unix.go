//go:build unix && !linux && !android

package mobile

import (
	"fmt"
	"os"

	"gosuda.org/ivmesh/internal/dataplane/device"
)

func wrapUnmonitoredTUNFD(tunFD int, mtu int) (device.PacketDevice, error) {
	if tunFD < 0 {
		return nil, fmt.Errorf("mobile: invalid TUN file descriptor %d", tunFD)
	}
	f := os.NewFile(uintptr(tunFD), "tun")
	if f == nil {
		return nil, fmt.Errorf("mobile: failed to wrap TUN fd %d", tunFD)
	}
	dev, err := device.NewKernelTUNFromFile(f, mtu)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return dev, nil
}
