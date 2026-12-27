// Package device defines the PacketDevice abstraction and implementations for
// Kernel TUN (wireguard/tun), userspace gVisor netstack, and an in-memory
// ChannelPacketDevice for deterministic network simulation tests.
package device

import (
	"errors"
	"net"

	"gosuda.org/ivmesh/internal/dataplane/l3"
)

const (
	// Headroom is the leading buffer space reserved before each packet's IP
	// header so Kernel TUN (Linux virtio_net_hdr / utun PI) and in-place
	// 28-byte Cat-5 envelope framing never reallocate or copy packet bodies.
	Headroom = 48

	// Tailroom is the trailing buffer space reserved after each packet's IP
	// payload for the 16-byte AEAD authentication tag and safe 4-byte IPv6 SYN
	// MSS option insertion.
	Tailroom = 32

	// DesktopBatchSize is the default batch I/O width on desktop/server nodes.
	DesktopBatchSize = 128

	// MobileBatchSize is the bounded batch I/O width for mobile memory profiles.
	MobileBatchSize = 16
)

var (
	// ErrClosed is returned when reading or writing a closed PacketDevice.
	ErrClosed = net.ErrClosed
	// ErrBufferTooSmall is returned when a caller buffer cannot hold a packet
	// with the requested offset.
	ErrBufferTooSmall = errors.New("device: buffer too small")
	// ErrInvalidOffset is returned when offset is negative.
	ErrInvalidOffset = errors.New("device: invalid buffer offset")
)

// PacketDevice abstracts Kernel TUN, gVisor netstack, and in-memory simulated
// L3 packet interfaces behind one batched, headroom-aware API.
type PacketDevice interface {
	// ReadBatch reads one or more raw IPv4/IPv6 packets into bufs[i][offset:],
	// setting sizes[i] to each packet's byte length and returning the number of
	// packets read. Callers must provide len(sizes) >= len(bufs) and headroom
	// offset >= Headroom when using in-place framing.
	ReadBatch(bufs [][]byte, sizes []int, offset int) (n int, err error)

	// WriteBatch injects len(bufs) raw IPv4/IPv6 packets where each bufs[i]
	// contains the packet bytes at bufs[i][offset:]. Implementations must be
	// safe for concurrent use by multiple goroutines.
	WriteBatch(bufs [][]byte, offset int) (n int, err error)

	// MTU returns the configured L3 MTU of the device.
	MTU() int

	// Name returns the OS or logical name of the device.
	Name() string

	// BatchSize returns the preferred batch width for ReadBatch/WriteBatch.
	BatchSize() int

	// Close shuts down the device and unblocks any pending ReadBatch calls.
	Close() error
}

// GROCapableDevice is optionally implemented by PacketDevice backends that
// coalesce receive-side TCP segments in-place inside WriteBatch (such as Linux
// wireguard/tun with IFF_VNET_HDR). GROBufferSize returns the minimum
// per-packet buffer size (including Headroom and Tailroom) needed to hold a
// coalesced super-packet, or 0 when GRO coalescing is inactive.
type GROCapableDevice interface {
	GROBufferSize() int
}

// AllocPacketBuf allocates a single packet buffer with Headroom + mtu + Tailroom capacity.
func AllocPacketBuf(mtu int) []byte {
	if mtu <= 0 {
		mtu = l3.DefaultTUNMTU
	}
	return make([]byte, Headroom+mtu+Tailroom)
}
