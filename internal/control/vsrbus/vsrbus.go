package vsrbus

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"z.gfire.dev/supervsr/replication"
	"z.gfire.dev/supervsr/replication/protocol"
)

const (
	// DefaultPeerQueueSize bounds per-peer outbound frame queues.
	DefaultPeerQueueSize = 128

	// DefaultClientQueueSize bounds outbound client reply queues.
	DefaultClientQueueSize = 256
)

var (
	ErrBusClosed          = errors.New("vsrbus: bus is closed")
	ErrPoolBudgetExceeded = errors.New("vsrbus: gateways*P + ActiveMax exceeds ClientsMax")
	ErrAuthFailed         = errors.New("vsrbus: frame authentication failed")
	ErrNoAvailableClient  = errors.New("vsrbus: no registered client available")
)

// FrameAuthenticator wraps and unwraps VSR frames over a NIST Cat-5
// authenticated channel (for example P-521+ML-KEM-1024 / ML-DSA-87+Ed448 /
// AES-256-GCM or XChaCha20-Poly1305).
type FrameAuthenticator interface {
	SealToReplica(to protocol.ReplicaIndex, raw []byte) ([]byte, error)
	OpenFromReplica(from protocol.ReplicaIndex, wire []byte) (protocol.MemberID, []byte, error)
	SealToClient(to protocol.ClientID, raw []byte) ([]byte, error)
	OpenFromClient(wire []byte) (protocol.ClientID, []byte, error)
}

// PrimaryFrameObserver is notified when an authenticated CommandCommit or
// CommandPrepare frame arrives from the current view's primary.
type PrimaryFrameObserver func(from protocol.ReplicaIndex, cmd protocol.Command)

// PeerTransport sends an already-authenticated wire frame to a replica or client.
type PeerTransport interface {
	WriteReplica(to protocol.ReplicaIndex, wire []byte) error
	WriteClient(to protocol.ClientID, wire []byte) error
}

// ClientRequestTransport is an optional PeerTransport extension that carries
// forwarded ManagedClient requests distinctly from replica-to-replica VSR frames.
type ClientRequestTransport interface {
	WriteClientRequest(to protocol.ReplicaIndex, clientID protocol.ClientID, raw []byte) error
}

// Config configures a Cat-5 authenticated replication.MessageBus.
type Config struct {
	LocalIndex        protocol.ReplicaIndex
	MemberCount       uint8
	Group             protocol.GroupID
	MessageSizeMax    uint32
	ChecksumAlgorithm protocol.ChecksumAlgorithm
	PeerQueueSize     int
	ClientQueueSize   int
	PoolFrames        uint32
	Auth              FrameAuthenticator
	Transport         PeerTransport
	OnPrimaryFrame    PrimaryFrameObserver
	PrimaryProvider   func() protocol.ReplicaIndex
}

type queuedReplicaFrame struct {
	to    protocol.ReplicaIndex
	frame *protocol.Frame
}

type queuedClientFrame struct {
	to    protocol.ClientID
	frame *protocol.Frame
}

type queuedClientOutbound struct {
	to       protocol.ReplicaIndex
	clientID protocol.ClientID
	raw      []byte
}

// Bus implements replication.MessageBus with bounded drop-on-full per-peer
// queues, strict Frame.Retain/Release lifecycle management, and Cat-5 frame
// authentication.
type Bus struct {
	cfg        Config
	pool       *protocol.FramePool
	peerQs     []chan queuedReplicaFrame
	clientQ    chan queuedClientFrame
	clientOutQ chan queuedClientOutbound

	droppedReplica atomic.Uint64
	droppedClient  atomic.Uint64
	authFailures   atomic.Uint64
	submitFailures atomic.Uint64

	mu      sync.RWMutex
	submit  func(*protocol.Frame) error
	clients map[protocol.ClientID]func(protocol.ReplicaIndex, []byte)

	closeMu sync.RWMutex
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	once    sync.Once
	closed  atomic.Bool
}

// NewBus constructs and starts a Cat-5 authenticated MessageBus.
func NewBus(cfg Config) (*Bus, error) {
	if cfg.MemberCount == 0 || cfg.MemberCount > replication.MembersMax {
		return nil, fmt.Errorf("vsrbus: invalid member count %d", cfg.MemberCount)
	}
	if cfg.MessageSizeMax < protocol.HeaderSize {
		return nil, fmt.Errorf("vsrbus: invalid message size max %d", cfg.MessageSizeMax)
	}
	if cfg.PeerQueueSize <= 0 {
		cfg.PeerQueueSize = DefaultPeerQueueSize
	}
	if cfg.ClientQueueSize <= 0 {
		cfg.ClientQueueSize = DefaultClientQueueSize
	}
	if cfg.PoolFrames == 0 {
		cfg.PoolFrames = uint32(cfg.MemberCount)*64 + 64
	}
	pool, err := protocol.NewFramePool(cfg.PoolFrames, cfg.MessageSizeMax)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	b := &Bus{
		cfg:        cfg,
		pool:       pool,
		peerQs:     make([]chan queuedReplicaFrame, cfg.MemberCount),
		clientQ:    make(chan queuedClientFrame, cfg.ClientQueueSize),
		clientOutQ: make(chan queuedClientOutbound, cfg.ClientQueueSize),
		clients:    make(map[protocol.ClientID]func(protocol.ReplicaIndex, []byte)),
		ctx:        ctx,
		cancel:     cancel,
	}
	for i := range b.peerQs {
		b.peerQs[i] = make(chan queuedReplicaFrame, cfg.PeerQueueSize)
		b.wg.Add(1)
		go b.runPeerWorker(protocol.ReplicaIndex(i), b.peerQs[i])
	}
	b.wg.Add(1)
	go b.runClientWorker()
	b.wg.Add(1)
	go b.runClientOutboundWorker()
	return b, nil
}

// AttachReplica registers the local Replica.Submit callback for inbound frames.
func (b *Bus) AttachReplica(submit func(*protocol.Frame) error) {
	b.mu.Lock()
	b.submit = submit
	b.mu.Unlock()
}

// AttachLocalClient registers an async callback for a local ManagedClient.
func (b *Bus) AttachLocalClient(id protocol.ClientID, handle func(protocol.ReplicaIndex, []byte)) {
	b.mu.Lock()
	b.clients[id] = handle
	b.mu.Unlock()
}

// DetachLocalClient removes a local client callback.
func (b *Bus) DetachLocalClient(id protocol.ClientID) {
	b.mu.Lock()
	delete(b.clients, id)
	b.mu.Unlock()
}

// SendReplica retains message and enqueues it onto the target peer's bounded
// send queue, dropping on full rather than exhausting Replica's FramePool.
func (b *Bus) SendReplica(to protocol.ReplicaIndex, message *replication.Message) {
	if message == nil {
		return
	}
	if int(to) >= len(b.peerQs) {
		b.droppedReplica.Add(1)
		return
	}
	b.closeMu.RLock()
	if b.closed.Load() {
		b.closeMu.RUnlock()
		return
	}
	if !message.Retain() {
		b.closeMu.RUnlock()
		b.droppedReplica.Add(1)
		return
	}
	select {
	case b.peerQs[to] <- queuedReplicaFrame{to: to, frame: message}:
	default:
		message.Release()
		b.droppedReplica.Add(1)
	}
	b.closeMu.RUnlock()
}

// BroadcastReplicas retains message once per target replica and enqueues each.
func (b *Bus) BroadcastReplicas(message *replication.Message) {
	if message == nil || b.closed.Load() {
		return
	}
	for i := range b.peerQs {
		idx := protocol.ReplicaIndex(i)
		if idx == b.cfg.LocalIndex {
			continue
		}
		b.SendReplica(idx, message)
	}
}

// SendClient retains message and enqueues it onto the bounded async client
// reply queue. Client frames are never delivered synchronously.
func (b *Bus) SendClient(to protocol.ClientID, message *replication.Message) {
	if message == nil {
		return
	}
	b.closeMu.RLock()
	if b.closed.Load() {
		b.closeMu.RUnlock()
		return
	}
	if !message.Retain() {
		b.closeMu.RUnlock()
		b.droppedClient.Add(1)
		return
	}
	select {
	case b.clientQ <- queuedClientFrame{to: to, frame: message}:
	default:
		message.Release()
		b.droppedClient.Add(1)
	}
	b.closeMu.RUnlock()
}

// HandleInboundReplicaFrame authenticates a wire frame from replica `from`,
// copies it into a pooled Frame, binds it via BindReplica, tracks primary
// liveness on CommandCommit/CommandPrepare, and submits it to Replica.Submit.
// The Frame is released ONLY if Replica.Submit returns an error.
func (b *Bus) HandleInboundReplicaFrame(from protocol.ReplicaIndex, wire []byte) error {
	if b.closed.Load() {
		return ErrBusClosed
	}
	var member protocol.MemberID
	raw := wire
	if b.cfg.Auth != nil {
		var err error
		member, raw, err = b.cfg.Auth.OpenFromReplica(from, wire)
		if err != nil {
			b.authFailures.Add(1)
			return fmt.Errorf("%w: %w", ErrAuthFailed, err)
		}
	} else {
		// Deterministic test fallback member ID (never used in production without Auth).
		member[15] = byte(from) + 1
	}
	return b.HandleAuthenticatedReplicaFrame(from, member, raw)
}

// HandleAuthenticatedReplicaFrame delivers an already-authenticated replica VSR
// payload from (from, member) directly into Replica.Submit without double-decrypting.
func (b *Bus) HandleAuthenticatedReplicaFrame(from protocol.ReplicaIndex, member protocol.MemberID, raw []byte) error {
	if b.closed.Load() {
		return ErrBusClosed
	}
	frame, err := b.pool.AcquireEncoded(raw)
	if err != nil {
		b.droppedReplica.Add(1)
		return err
	}
	if err := frame.BindReplica(member, from); err != nil {
		frame.Release()
		b.authFailures.Add(1)
		return err
	}
	b.observePrimaryFrame(from, raw)
	return b.submitFrame(frame)
}

func (b *Bus) observePrimaryFrame(from protocol.ReplicaIndex, raw []byte) {
	if b.cfg.OnPrimaryFrame == nil || len(raw) < protocol.HeaderSize {
		return
	}
	hdr, reason := protocol.DecodeHeader(
		raw[:protocol.HeaderSize],
		b.cfg.Group,
		b.cfg.MessageSizeMax,
		b.cfg.MemberCount,
		b.cfg.ChecksumAlgorithm,
	)
	if reason == protocol.RejectNone && (hdr.Command == protocol.CommandCommit || hdr.Command == protocol.CommandPrepare) {
		if b.cfg.PrimaryProvider == nil || b.cfg.PrimaryProvider() == from {
			b.cfg.OnPrimaryFrame(from, hdr.Command)
		}
	}
}

func (b *Bus) submitFrame(frame *protocol.Frame) error {
	b.mu.RLock()
	submit := b.submit
	b.mu.RUnlock()
	if submit == nil {
		frame.Release()
		return ErrBusClosed
	}
	if err := submit(frame); err != nil {
		// Release strictly on Submit error; on nil, Replica owns the frame.
		frame.Release()
		b.submitFailures.Add(1)
		return err
	}
	return nil
}

// HandleInboundClientFrame authenticates a client wire frame, binds it via
// BindClient, and submits it to Replica.Submit.
func (b *Bus) HandleInboundClientFrame(wire []byte) error {
	if b.closed.Load() {
		return ErrBusClosed
	}
	raw := wire
	if b.cfg.Auth != nil {
		var err error
		_, raw, err = b.cfg.Auth.OpenFromClient(wire)
		if err != nil {
			b.authFailures.Add(1)
			return fmt.Errorf("%w: %w", ErrAuthFailed, err)
		}
	}
	return b.HandleAuthenticatedClientFrame(raw)
}

// HandleAuthenticatedClientFrame delivers an already-authenticated client request
// frame directly into Replica.Submit bound via BindClient.
func (b *Bus) HandleAuthenticatedClientFrame(raw []byte) error {
	if b.closed.Load() {
		return ErrBusClosed
	}
	frame, err := b.pool.AcquireEncoded(raw)
	if err != nil {
		b.droppedClient.Add(1)
		return err
	}
	if err := frame.BindClient(); err != nil {
		frame.Release()
		b.authFailures.Add(1)
		return err
	}
	return b.submitFrame(frame)
}

// DeliverClientReply delivers an authenticated reply frame from a remote primary
// back to a local ManagedClient registered on this gateway.
func (b *Bus) DeliverClientReply(from protocol.ReplicaIndex, to protocol.ClientID, raw []byte) {
	if b.closed.Load() {
		return
	}
	b.mu.RLock()
	cb := b.clients[to]
	b.mu.RUnlock()
	if cb != nil {
		cb(from, bytes.Clone(raw))
	}
}

// RecordAuthFailure increments the bus authentication failure counter from an external transport.
func (b *Bus) RecordAuthFailure() {
	b.authFailures.Add(1)
}

func (b *Bus) runPeerWorker(_ protocol.ReplicaIndex, q chan queuedReplicaFrame) {
	defer b.wg.Done()
	for {
		select {
		case item := <-q:
			b.processPeerFrame(item)
		case <-b.ctx.Done():
			drainPeerQueue(q)
			return
		}
	}
}

func (b *Bus) processPeerFrame(item queuedReplicaFrame) {
	defer item.frame.Release()
	raw, err := item.frame.Bytes()
	if err != nil || b.cfg.Transport == nil {
		return
	}
	wire := raw
	if b.cfg.Auth != nil {
		sealed, serr := b.cfg.Auth.SealToReplica(item.to, raw)
		if serr != nil {
			b.authFailures.Add(1)
			return
		}
		wire = sealed
	}
	_ = b.cfg.Transport.WriteReplica(item.to, wire)
}

func (b *Bus) runClientWorker() {
	defer b.wg.Done()
	for {
		select {
		case item := <-b.clientQ:
			b.processClientFrame(item)
		case <-b.ctx.Done():
			drainClientQueue(b.clientQ)
			return
		}
	}
}

func (b *Bus) processClientFrame(item queuedClientFrame) {
	raw, err := item.frame.Bytes()
	if err != nil {
		item.frame.Release()
		return
	}
	// Copy raw bytes synchronously before releasing frame so async
	// ManagedClient delivery never touches pooled memory.
	cp := make([]byte, len(raw))
	copy(cp, raw)
	item.frame.Release()

	b.mu.RLock()
	cb := b.clients[item.to]
	b.mu.RUnlock()
	if cb != nil {
		cb(b.cfg.LocalIndex, cp)
		return
	}
	if b.cfg.Transport == nil {
		return
	}
	wire := cp
	if b.cfg.Auth != nil {
		sealed, serr := b.cfg.Auth.SealToClient(item.to, cp)
		if serr != nil {
			b.authFailures.Add(1)
			return
		}
		wire = sealed
	}
	_ = b.cfg.Transport.WriteClient(item.to, wire)
}

func (b *Bus) runClientOutboundWorker() {
	defer b.wg.Done()
	for {
		select {
		case item := <-b.clientOutQ:
			if b.ctx.Err() != nil {
				return
			}
			b.sendClientOutbound(item)
		case <-b.ctx.Done():
			return
		}
	}
}

func (b *Bus) sendClientOutbound(item queuedClientOutbound) {
	if item.to == b.cfg.LocalIndex {
		_ = b.HandleAuthenticatedClientFrame(item.raw)
		return
	}
	if b.cfg.Transport == nil {
		return
	}
	if crt, ok := b.cfg.Transport.(ClientRequestTransport); ok && item.clientID != (protocol.ClientID{}) {
		_ = crt.WriteClientRequest(item.to, item.clientID, item.raw)
		return
	}
	wire := item.raw
	if b.cfg.Auth != nil {
		sealed, err := b.cfg.Auth.SealToReplica(item.to, item.raw)
		if err != nil {
			b.authFailures.Add(1)
			return
		}
		wire = sealed
	}
	_ = b.cfg.Transport.WriteReplica(item.to, wire)
}

// ClientBus returns a replication.MessageBus suitable for a local ManagedClient
// sending requests asynchronously into replicas without deadlocking SendReplica.
func (b *Bus) ClientBus() replication.MessageBus {
	return &asyncClientBus{parent: b}
}

// ClientBusFor returns a replication.MessageBus tagged with a specific ClientID
// so remote primary replies route back accurately for both CommandRequest and CommandClientPing.
func (b *Bus) ClientBusFor(id protocol.ClientID) replication.MessageBus {
	return &asyncClientBus{parent: b, clientID: id}
}

type asyncClientBus struct {
	parent   *Bus
	clientID protocol.ClientID
}

func (c *asyncClientBus) SendReplica(to protocol.ReplicaIndex, message *replication.Message) {
	if message == nil {
		return
	}
	b := c.parent
	if int(to) >= len(b.peerQs) {
		b.droppedClient.Add(1)
		return
	}
	b.closeMu.RLock()
	if b.closed.Load() {
		b.closeMu.RUnlock()
		return
	}
	raw, err := message.Bytes()
	if err != nil {
		b.closeMu.RUnlock()
		return
	}
	// Always copy before async dispatch so ManagedClient's 2-frame pool never deadlocks.
	cp := make([]byte, len(raw))
	copy(cp, raw)
	select {
	case b.clientOutQ <- queuedClientOutbound{to: to, clientID: c.clientID, raw: cp}:
	default:
		b.droppedClient.Add(1)
	}
	b.closeMu.RUnlock()
}

func (c *asyncClientBus) BroadcastReplicas(message *replication.Message) {
	if message == nil {
		return
	}
	for i := range c.parent.peerQs {
		c.SendReplica(protocol.ReplicaIndex(i), message)
	}
}

func (c *asyncClientBus) SendClient(protocol.ClientID, *replication.Message) {}

// DroppedReplica returns the count of dropped outbound replica frames.
func (b *Bus) DroppedReplica() uint64 { return b.droppedReplica.Load() }

// DroppedClient returns the count of dropped outbound client frames.
func (b *Bus) DroppedClient() uint64 { return b.droppedClient.Load() }

// AuthFailures returns the count of authentication failures.
func (b *Bus) AuthFailures() uint64 { return b.authFailures.Load() }

// SubmitFailures returns the count of Replica.Submit errors.
func (b *Bus) SubmitFailures() uint64 { return b.submitFailures.Load() }

// Close cancels workers and releases all queued frames.
func (b *Bus) Close() error {
	b.once.Do(func() {
		b.closeMu.Lock()
		b.closed.Store(true)
		b.cancel()
		b.closeMu.Unlock()
		b.wg.Wait()
		for _, q := range b.peerQs {
			drainPeerQueue(q)
		}
		drainClientQueue(b.clientQ)
	})
	return nil
}

func drainPeerQueue(q chan queuedReplicaFrame) {
	for {
		select {
		case item := <-q:
			item.frame.Release()
		default:
			return
		}
	}
}

func drainClientQueue(q chan queuedClientFrame) {
	for {
		select {
		case item := <-q:
			item.frame.Release()
		default:
			return
		}
	}
}

// ValidateClientBudget verifies gateways * sessionsPerGateway + ActiveMax <= ClientsMax.
func ValidateClientBudget(gateways, sessionsPerGateway, activeMax, clientsMax uint64) error {
	total := gateways*sessionsPerGateway + activeMax
	if total > clientsMax {
		return fmt.Errorf("%w: %d*%d + %d = %d > %d", ErrPoolBudgetExceeded, gateways, sessionsPerGateway, activeMax, total, clientsMax)
	}
	return nil
}

// ManagedClientPool manages P concurrent ManagedClient sessions for one gateway,
// ensuring each ManagedClient carries at most one in-flight request at a time.
type ManagedClientPool struct {
	clients []*replication.ManagedClient
	sem     chan *replication.ManagedClient
	mu      sync.Mutex
	closed  bool
}

// PoolConfig configures a ManagedClientPool.
type PoolConfig struct {
	Gateways           uint64
	SessionsPerGateway uint64
	ActiveMax          uint64
	ClientsMax         uint64
	Group              protocol.GroupID
	Release            protocol.Release
	ActiveCount        uint8
	MessageSizeMax     uint32
	ChecksumAlgorithm  protocol.ChecksumAlgorithm
	Process            replication.ProcessConfig
	Bus                replication.MessageBus
	Clock              replication.Clock
	RegisterCallback   func(id protocol.ClientID, mc *replication.ManagedClient)
}

// NewManagedClientPool allocates and validates a bounded ManagedClient pool.
func NewManagedClientPool(cfg PoolConfig) (*ManagedClientPool, error) {
	if cfg.SessionsPerGateway == 0 {
		return nil, errors.New("vsrbus: sessionsPerGateway must be >= 1")
	}
	if err := ValidateClientBudget(cfg.Gateways, cfg.SessionsPerGateway, cfg.ActiveMax, cfg.ClientsMax); err != nil {
		return nil, err
	}
	pool := &ManagedClientPool{
		clients: make([]*replication.ManagedClient, 0, cfg.SessionsPerGateway),
		sem:     make(chan *replication.ManagedClient, cfg.SessionsPerGateway),
	}
	type taggedBusProvider interface {
		ClientBusFor(id protocol.ClientID) replication.MessageBus
	}
	for i := uint64(0); i < cfg.SessionsPerGateway; i++ {
		var id protocol.ClientID
		if _, err := rand.Read(id[:]); err != nil {
			_ = pool.Close()
			return nil, err
		}
		binary.BigEndian.PutUint32(id[12:16], uint32(i+1))
		clientBus := cfg.Bus
		if provider, ok := cfg.Bus.(taggedBusProvider); ok {
			clientBus = provider.ClientBusFor(id)
		}
		mc, err := replication.NewManagedClient(replication.ClientConfig{
			Group:             cfg.Group,
			ID:                id,
			Release:           cfg.Release,
			ActiveCount:       cfg.ActiveCount,
			MessageSizeMax:    cfg.MessageSizeMax,
			ChecksumAlgorithm: cfg.ChecksumAlgorithm,
			Process:           cfg.Process,
		}, clientBus, cfg.Clock, rand.Reader)
		if err != nil {
			_ = pool.Close()
			return nil, err
		}
		if cfg.RegisterCallback != nil {
			cfg.RegisterCallback(id, mc)
		}
		pool.clients = append(pool.clients, mc)
		pool.sem <- mc
	}
	return pool, nil
}

// Submit checks out an idle ManagedClient, ensures it is registered, submits
// op/body, and returns the client to the pool.
func (p *ManagedClientPool) Submit(ctx context.Context, op protocol.Operation, body []byte) (replication.ClientReply, error) {
	select {
	case mc := <-p.sem:
		defer func() { p.sem <- mc }()
		if mc.State() != replication.ClientRegistered {
			if err := mc.Register(ctx); err != nil {
				return replication.ClientReply{}, err
			}
		}
		return mc.Submit(ctx, op, body)
	case <-ctx.Done():
		return replication.ClientReply{}, ctx.Err()
	}
}

// Close closes all pooled ManagedClients.
func (p *ManagedClientPool) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	var first error
	for _, mc := range p.clients {
		if err := mc.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}
