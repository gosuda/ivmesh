//go:build linux

package routing

import (
	"syscall"
)

func applyPlatformSocketBypass(fd uintptr, _ string, fwMark uint32, _ bool, _ int) error {
	if fwMark == 0 {
		return nil
	}
	return syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, int(fwMark))
}

func bindPlatformSocketToInterface(fd uintptr, _ string, ifaceName string, _ int) error {
	if ifaceName == "" {
		return nil
	}
	return syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, ifaceName)
}
