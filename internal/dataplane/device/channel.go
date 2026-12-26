package device

import (
	"context"
	"sync"

	"gosuda.org/ivmesh/internal/dataplane/l3"
)

// ChannelPacketDevice is an in-memory PacketDevice backed by bounded Go
// channels for fast, deterministic network simulation and unit tests.
//
// Direction convention (matching a TUN device from the data-plane engine's view):
//   - InjectOutbound pushes a packet that the engine reads via ReadBatch.
//   - WriteBatch writes a packet from the engine that tests read via ReceiveInbound.
type ChannelPacketDevice struct {
	name      string
	mtu       int
	batchSize int

	outbound chan []byte
	inbound  chan []byte

	closeOnce sync.Once
	closed    chan struct{}
}

// NewChannelPacketDevice creates a new in-memory ChannelPacketDevice.
func NewChannelPacketDevice(name string, mtu, queueDepth, batchSize int) *ChannelPacketDevice {
	if name == "" {
		name = "chan0"
	}
	if mtu <= 0 {
		mtu = l3.DefaultTUNMTU
	}
	if queueDepth <= 0 {
		queueDepth = 256
	}
	if batchSize <= 0 {
		batchSize = DesktopBatchSize
	}
	return &ChannelPacketDevice{
		name:      name,
		mtu:       mtu,
		batchSize: batchSize,
		outbound:  make(chan []byte, queueDepth),
		inbound:   make(chan []byte, queueDepth),
		closed:    make(chan struct{}),
	}
}

// InjectOutbound enqueues a raw L3 packet to be consumed by ReadBatch.
func (c *ChannelPacketDevice) InjectOutbound(ctx context.Context, pkt []byte) error {
	cp := append([]byte(nil), pkt...)
	select {
	case <-c.closed:
		return ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	case c.outbound <- cp:
		return nil
	}
}

// TryInjectOutbound enqueues a raw L3 packet without blocking. Returns false if
// the queue is full or the device is closed.
func (c *ChannelPacketDevice) TryInjectOutbound(pkt []byte) bool {
	select {
	case <-c.closed:
		return false
	default:
	}
	cp := append([]byte(nil), pkt...)
	select {
	case c.outbound <- cp:
		return true
	default:
		return false
	}
}

// ReceiveInbound waits for one raw L3 packet written by the engine via WriteBatch.
func (c *ChannelPacketDevice) ReceiveInbound(ctx context.Context) ([]byte, error) {
	select {
	case pkt := <-c.inbound:
		return pkt, nil
	case <-c.closed:
		// Drain any already-buffered packet before reporting ErrClosed.
		select {
		case pkt := <-c.inbound:
			return pkt, nil
		default:
			return nil, ErrClosed
		}
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// TryReceiveInbound returns a queued inbound packet without blocking.
func (c *ChannelPacketDevice) TryReceiveInbound() ([]byte, bool) {
	select {
	case pkt := <-c.inbound:
		return pkt, true
	default:
		return nil, false
	}
}

func (c *ChannelPacketDevice) ReadBatch(bufs [][]byte, sizes []int, offset int) (int, error) {
	if offset < 0 {
		return 0, ErrInvalidOffset
	}
	if len(bufs) == 0 {
		return 0, nil
	}
	if len(sizes) < len(bufs) {
		return 0, ErrBufferTooSmall
	}

	// Block for the first packet.
	var first []byte
	select {
	case pkt := <-c.outbound:
		first = pkt
	case <-c.closed:
		return 0, ErrClosed
	}

	if offset+len(first) > len(bufs[0]) {
		return 0, ErrBufferTooSmall
	}
	copy(bufs[0][offset:], first)
	sizes[0] = len(first)
	count := 1

	// Non-blocking drain up to batch limit.
	limit := min(len(bufs), c.batchSize)
	for count < limit {
		select {
		case pkt := <-c.outbound:
			if offset+len(pkt) > len(bufs[count]) {
				// Re-queue not needed in bounded sim; return what we have or error.
				return count, nil
			}
			copy(bufs[count][offset:], pkt)
			sizes[count] = len(pkt)
			count++
		default:
			return count, nil
		}
	}
	return count, nil
}

func (c *ChannelPacketDevice) WriteBatch(bufs [][]byte, offset int) (int, error) {
	if offset < 0 {
		return 0, ErrInvalidOffset
	}
	written := 0
	for _, buf := range bufs {
		if offset > len(buf) {
			return written, ErrBufferTooSmall
		}
		pkt := append([]byte(nil), buf[offset:]...)
		select {
		case <-c.closed:
			return written, ErrClosed
		case c.inbound <- pkt:
			written++
		}
	}
	return written, nil
}

func (c *ChannelPacketDevice) MTU() int       { return c.mtu }
func (c *ChannelPacketDevice) Name() string   { return c.name }
func (c *ChannelPacketDevice) BatchSize() int { return c.batchSize }

func (c *ChannelPacketDevice) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
	})
	return nil
}
