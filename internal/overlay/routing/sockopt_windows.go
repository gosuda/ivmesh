//go:build windows

package routing

import (
	"encoding/binary"
	"strings"
	"syscall"
)

const (
	winIPUnicastIF   = 31 // IP_UNICAST_IF (network byte order)
	winIPv6UnicastIF = 31 // IPV6_UNICAST_IF (host byte order)
)

func applyPlatformSocketBypass(fd uintptr, network string, _ uint32, exitNodeActive bool, uplinkIndex int) error {
	if !exitNodeActive || uplinkIndex <= 0 {
		return nil
	}
	if strings.HasSuffix(network, "6") {
		return syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IPV6, winIPv6UnicastIF, uplinkIndex)
	}
	// Windows IP_UNICAST_IF takes the interface index in network byte order.
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], uint32(uplinkIndex))
	nbo := int(binary.NativeEndian.Uint32(buf[:]))
	if strings.HasSuffix(network, "4") {
		return syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, winIPUnicastIF, nbo)
	}
	if err := syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, winIPUnicastIF, nbo); err != nil {
		return syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IPV6, winIPv6UnicastIF, uplinkIndex)
	}
	return nil
}

func bindPlatformSocketToInterface(fd uintptr, network, _ string, ifaceIdx int) error {
	return applyPlatformSocketBypass(fd, network, 0, ifaceIdx > 0, ifaceIdx)
}
