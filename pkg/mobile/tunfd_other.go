//go:build !unix

package mobile

import (
	"fmt"

	"gosuda.org/ivmesh/internal/dataplane/device"
)

func wrapUnmonitoredTUNFD(_ int, _ int) (device.PacketDevice, error) {
	return nil, fmt.Errorf("mobile: TUN FD injection requires a Unix mobile OS")
}
