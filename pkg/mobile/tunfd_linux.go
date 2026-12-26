//go:build linux || android

package mobile

import (
	"fmt"

	"golang.zx2c4.com/wireguard/tun"

	"gosuda.org/ivmesh/internal/dataplane/device"
)

func wrapUnmonitoredTUNFD(tunFD int, _ int) (device.PacketDevice, error) {
	if tunFD < 0 {
		return nil, fmt.Errorf("mobile: invalid TUN file descriptor %d", tunFD)
	}
	tdev, _, err := tun.CreateUnmonitoredTUNFromFD(tunFD)
	if err != nil {
		return nil, fmt.Errorf("mobile: CreateUnmonitoredTUNFromFD(%d): %w", tunFD, err)
	}
	dev, err := device.WrapTUNDevice(tdev)
	if err != nil {
		_ = tdev.Close()
		return nil, err
	}
	return dev, nil
}
