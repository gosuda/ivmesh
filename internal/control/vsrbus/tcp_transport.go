package vsrbus

import (
	"bytes"
	"context"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivmesh/internal/crypto/aead"
	"gosuda.org/ivmesh/internal/crypto/controlcrypto"
	"gosuda.org/ivmesh/internal/crypto/sign"
	"z.gfire.dev/supervsr/replication/protocol"
)

const (
	tcpProtoVersion  uint16 = 1
	tcpKindReplica   uint8  = 0x01
	tcpKindClientReq uint8  = 0x02
	tcpKindClientRep uint8  = 0x03

	tcpAADPartHeader uint8 = 0x01
	tcpAADPartBody   uint8 = 0x02

	tcpHandshakeTimeout = 10 * time.Second
	tcpWriteTimeout     = 5 * time.Second
	tcpMaxHandshakeSize = 32 * 1024
	tcpMaxReplayEntries = 4096
	tcpReplayTTL        = 5 * time.Minute

	tcpSoftMaxFrames   = controlcrypto.MaxSessionFrames * 4 / 5
	tcpSoftMaxDuration = controlcrypto.MaxSessionDuration * 4 / 5
)

var (
	// ErrPublicBindDisallowed indicates a raw VSR TCP listener attempted to bind a public address.
	ErrPublicBindDisallowed = errors.New("vsrbus: raw VSR TCP listener must bind loopback or private RFC 1918/ULA address")
	// ErrPeerNotConfigured indicates no peer configuration exists for the target replica index.
	ErrPeerNotConfigured = errors.New("vsrbus: peer replica not configured")
	// ErrClientRouteUnknown indicates no originating replica is known for the target ClientID.
	ErrClientRouteUnknown = errors.New("vsrbus: remote client route unknown")
)

// PeerEndpoint identifies one authenticated peer replica on the VSR TCP bus.
type PeerEndpoint struct {
	Index       protocol.ReplicaIndex
	MemberID    protocol.MemberID
	Addr        string
	SignSuiteID uint16
	PublicKey   []byte
}

// TCPTransportConfig configures a single-pass Cat-5 3-flight authenticated TCP transport.
type TCPTransportConfig struct {
	ClusterID       uint64
	LocalIndex      protocol.ReplicaIndex
	ListenAddr      string
	AllowPublicBind bool
	SignSuiteID     uint16
	SignPrivKey     []byte
	MessageSizeMax  uint32
	ClientsMax      int
	Peers           []PeerEndpoint
	Bus             *Bus
}

type tcpStreamHalf struct {
	hdrAEAD  cipher.AEAD
	hdrKey   []byte
	hdrIV    []byte
	bodyAEAD cipher.AEAD
	bodyKey  []byte
	bodyIV   []byte
	seq      uint64
	dir      uint8
}

func (h *tcpStreamHalf) close() {
	clear(h.hdrKey)
	clear(h.hdrIV)
	clear(h.bodyKey)
	clear(h.bodyIV)
	h.hdrAEAD = nil
	h.bodyAEAD = nil
}

type tcpPeerConn struct {
	conn        net.Conn
	remoteIdx   protocol.ReplicaIndex
	clusterID   uint64
	localIdx    protocol.ReplicaIndex
	createdAt   time.Time
	hdrOverhead int

	writeMu    sync.Mutex
	tx         *tcpStreamHalf
	txNonceBuf [12]byte
	txPTBuf    []byte
	txBuf      []byte

	rxMu       sync.Mutex
	rx         *tcpStreamHalf
	rxNonceBuf [12]byte

	closed atomic.Bool
}

func (pc *tcpPeerConn) close() {
	if pc.closed.Swap(true) {
		return
	}
	// Close the underlying socket first so any blocked io.ReadFull unblocks
	// before we acquire rxMu to wipe RX key material.
	_ = pc.conn.Close()
	pc.writeMu.Lock()
	if pc.tx != nil {
		pc.tx.close()
	}
	clear(pc.txNonceBuf[:])
	clear(pc.txPTBuf)
	pc.txPTBuf = nil
	clear(pc.txBuf)
	pc.txBuf = nil
	pc.writeMu.Unlock()

	pc.rxMu.Lock()
	if pc.rx != nil {
		pc.rx.close()
	}
	clear(pc.rxNonceBuf[:])
	pc.rxMu.Unlock()
}

func (pc *tcpPeerConn) needsRotation(now time.Time) bool {
	if now.Sub(pc.createdAt) >= tcpSoftMaxDuration {
		return true
	}
	pc.writeMu.Lock()
	seq := uint64(0)
	if pc.tx != nil {
		seq = pc.tx.seq
	}
	pc.writeMu.Unlock()
	return seq >= tcpSoftMaxFrames
}

func (pc *tcpPeerConn) buildAAD(fromIdx, toIdx protocol.ReplicaIndex, dir, part uint8, seq uint64) [20]byte {
	var aad [20]byte
	binary.BigEndian.PutUint64(aad[0:8], pc.clusterID)
	aad[8] = uint8(fromIdx)
	aad[9] = uint8(toIdx)
	aad[10] = dir
	aad[11] = part
	binary.BigEndian.PutUint64(aad[12:20], seq)
	return aad
}

func (pc *tcpPeerConn) writeFrame(kind uint8, prefix, payload []byte) error {
	if pc.closed.Load() {
		return ErrBusClosed
	}
	pc.writeMu.Lock()
	defer pc.writeMu.Unlock()
	if pc.closed.Load() || pc.tx == nil || pc.tx.hdrAEAD == nil || pc.tx.bodyAEAD == nil {
		return ErrBusClosed
	}
	if pc.tx.seq >= controlcrypto.MaxSessionFrames || time.Since(pc.createdAt) >= controlcrypto.MaxSessionDuration {
		return controlcrypto.ErrControlSessionExpired
	}
	seq := pc.tx.seq
	pc.tx.seq++

	ptLen := 1 + len(prefix) + len(payload)
	if cap(pc.txPTBuf) < ptLen {
		pc.txPTBuf = make([]byte, ptLen)
	}
	bodyPT := pc.txPTBuf[:ptLen]
	bodyPT[0] = kind
	copy(bodyPT[1:], prefix)
	copy(bodyPT[1+len(prefix):], payload)

	hdrLen := 4 + pc.tx.hdrAEAD.Overhead()
	bodyCTLen := ptLen + pc.tx.bodyAEAD.Overhead()
	totalWire := hdrLen + bodyCTLen
	if cap(pc.txBuf) < totalWire {
		pc.txBuf = make([]byte, totalWire)
	}

	hdrNonce := pc.txNonceBuf[:len(pc.tx.hdrIV)]
	if err := aead.XORNonce(hdrNonce, pc.tx.hdrIV, seq); err != nil {
		clear(pc.txNonceBuf[:])
		clear(bodyPT)
		return err
	}

	var lenPT [4]byte
	binary.BigEndian.PutUint32(lenPT[:], uint32(bodyCTLen))
	hdrAAD := pc.buildAAD(pc.localIdx, pc.remoteIdx, pc.tx.dir, tcpAADPartHeader, seq)
	out := pc.tx.hdrAEAD.Seal(pc.txBuf[:0], hdrNonce, lenPT[:], hdrAAD[:])
	clear(pc.txNonceBuf[:])

	bodyNonce := pc.txNonceBuf[:len(pc.tx.bodyIV)]
	if err := aead.XORNonce(bodyNonce, pc.tx.bodyIV, seq); err != nil {
		clear(pc.txNonceBuf[:])
		clear(bodyPT)
		return err
	}
	bodyAAD := pc.buildAAD(pc.localIdx, pc.remoteIdx, pc.tx.dir, tcpAADPartBody, seq)
	out = pc.tx.bodyAEAD.Seal(out, bodyNonce, bodyPT, bodyAAD[:])
	clear(pc.txNonceBuf[:])
	clear(bodyPT)

	_ = pc.conn.SetWriteDeadline(time.Now().Add(tcpWriteTimeout))
	return writeFull(pc.conn, out)
}

func (pc *tcpPeerConn) readFrame(maxBodyLen uint32, rxCTBuf, rxPTBuf []byte) (uint8, []byte, []byte, []byte, error) {
	hdrLen := 4 + pc.hdrOverhead
	var err error
	rxCTBuf, err = readWireInto(pc.conn, rxCTBuf, hdrLen)
	if err != nil {
		return 0, nil, rxCTBuf, rxPTBuf, err
	}
	bodyLen, seq, err := pc.openHeaderLocked(rxCTBuf[:hdrLen], maxBodyLen)
	if err != nil {
		return 0, nil, rxCTBuf, rxPTBuf, err
	}
	rxCTBuf, err = readWireInto(pc.conn, rxCTBuf, int(bodyLen))
	if err != nil {
		return 0, nil, rxCTBuf, rxPTBuf, err
	}
	kind, payload, rxPTBuf, err := pc.openBodyLocked(rxCTBuf[:bodyLen], seq, rxPTBuf)
	return kind, payload, rxCTBuf, rxPTBuf, err
}

func readWireInto(conn net.Conn, buf []byte, n int) ([]byte, error) {
	if cap(buf) < n {
		buf = make([]byte, n)
	}
	dst := buf[:n]
	if _, err := io.ReadFull(conn, dst); err != nil {
		return buf, err
	}
	return dst, nil
}

func (pc *tcpPeerConn) openHeaderLocked(hdrCT []byte, maxBodyLen uint32) (uint32, uint64, error) {
	pc.rxMu.Lock()
	defer pc.rxMu.Unlock()
	if pc.closed.Load() || pc.rx == nil || pc.rx.hdrAEAD == nil || pc.rx.bodyAEAD == nil {
		return 0, 0, ErrBusClosed
	}
	if pc.rx.seq >= controlcrypto.MaxSessionFrames || time.Since(pc.createdAt) >= controlcrypto.MaxSessionDuration {
		return 0, 0, controlcrypto.ErrControlSessionExpired
	}
	seq := pc.rx.seq
	pc.rx.seq++

	nonce := pc.rxNonceBuf[:len(pc.rx.hdrIV)]
	if err := aead.XORNonce(nonce, pc.rx.hdrIV, seq); err != nil {
		clear(pc.rxNonceBuf[:])
		return 0, 0, err
	}
	aad := pc.buildAAD(pc.remoteIdx, pc.localIdx, pc.rx.dir, tcpAADPartHeader, seq)
	var lenBuf [4]byte
	lenPT, err := pc.rx.hdrAEAD.Open(lenBuf[:0], nonce, hdrCT, aad[:])
	clear(pc.rxNonceBuf[:])
	if err != nil || len(lenPT) != 4 {
		return 0, 0, ErrAuthFailed
	}
	bodyLen := binary.BigEndian.Uint32(lenPT)
	minBodyLen := uint32(pc.rx.bodyAEAD.Overhead()) + 1
	if bodyLen < minBodyLen || bodyLen > maxBodyLen {
		return 0, 0, ErrAuthFailed
	}
	return bodyLen, seq, nil
}

func (pc *tcpPeerConn) openBodyLocked(bodyCT []byte, seq uint64, rxPTBuf []byte) (uint8, []byte, []byte, error) {
	pc.rxMu.Lock()
	defer pc.rxMu.Unlock()
	if pc.closed.Load() || pc.rx == nil || pc.rx.bodyAEAD == nil {
		return 0, nil, rxPTBuf, ErrBusClosed
	}
	nonce := pc.rxNonceBuf[:len(pc.rx.bodyIV)]
	if err := aead.XORNonce(nonce, pc.rx.bodyIV, seq); err != nil {
		clear(pc.rxNonceBuf[:])
		return 0, nil, rxPTBuf, err
	}
	aad := pc.buildAAD(pc.remoteIdx, pc.localIdx, pc.rx.dir, tcpAADPartBody, seq)
	bodyPT, err := pc.rx.bodyAEAD.Open(rxPTBuf[:0], nonce, bodyCT, aad[:])
	clear(pc.rxNonceBuf[:])
	if err != nil || len(bodyPT) < 1 {
		return 0, nil, rxPTBuf, ErrAuthFailed
	}
	return bodyPT[0], bodyPT[1:], bodyPT, nil
}

// TCPTransport implements single-pass Cat-5 3-flight mutually authenticated
// inter-replica TCP framing for vsrbus.Bus (both replica and forwarded client frames).
type TCPTransport struct {
	cfg        TCPTransportConfig
	signSuite  sign.Suite
	privKey    []byte
	peers      map[protocol.ReplicaIndex]PeerEndpoint
	maxBodyLen uint32

	ln     net.Listener
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	once   sync.Once
	hsSem  chan struct{}

	mu           sync.Mutex
	closed       bool
	conns        map[protocol.ReplicaIndex]*tcpPeerConn
	dialing      map[protocol.ReplicaIndex]bool
	clientRoutes map[protocol.ClientID]protocol.ReplicaIndex
	replayMu     sync.Mutex
	replayCache  map[tcpReplayKey]time.Time
	replayRing   []tcpReplayKey
	replayHead   int
}

type tcpReplayKey struct {
	from  protocol.ReplicaIndex
	nonce [32]byte
}

// NewTCPTransport validates configuration, binds the private/loopback listener,
// and starts accepting Cat-5 authenticated inter-replica connections.
func NewTCPTransport(cfg TCPTransportConfig) (*TCPTransport, error) {
	if cfg.Bus == nil {
		return nil, errors.New("vsrbus: Bus is required")
	}
	if cfg.SignSuiteID == 0 {
		cfg.SignSuiteID = sign.SuiteMLDSA87Ed448
	}
	sSuite, err := sign.Lookup(cfg.SignSuiteID)
	if err != nil {
		return nil, err
	}
	if len(cfg.SignPrivKey) == 0 {
		return nil, errors.New("vsrbus: SignPrivKey is required for TCPTransport")
	}
	if cfg.MessageSizeMax == 0 {
		cfg.MessageSizeMax = 64 << 10
	}
	if cfg.ClientsMax <= 0 {
		cfg.ClientsMax = 128
	}
	if !cfg.AllowPublicBind {
		if err := validatePrivateListenAddr(cfg.ListenAddr); err != nil {
			return nil, err
		}
	}
	peers := make(map[protocol.ReplicaIndex]PeerEndpoint, len(cfg.Peers))
	for _, p := range cfg.Peers {
		if p.Index == cfg.LocalIndex {
			continue
		}
		if len(p.PublicKey) == 0 {
			return nil, fmt.Errorf("vsrbus: peer replica %d missing pinned PublicKey", p.Index)
		}
		if p.SignSuiteID == 0 {
			p.SignSuiteID = sign.SuiteMLDSA87Ed448
		}
		if _, err := sign.Lookup(p.SignSuiteID); err != nil {
			return nil, fmt.Errorf("vsrbus: peer replica %d invalid SignSuiteID: %w", p.Index, err)
		}
		peers[p.Index] = p
	}
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("vsrbus: listen %q: %w", cfg.ListenAddr, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t := &TCPTransport{
		cfg:          cfg,
		signSuite:    sSuite,
		privKey:      bytes.Clone(cfg.SignPrivKey),
		peers:        peers,
		maxBodyLen:   cfg.MessageSizeMax + 128,
		ln:           ln,
		ctx:          ctx,
		cancel:       cancel,
		hsSem:        make(chan struct{}, max(len(peers)*4, 16)),
		conns:        make(map[protocol.ReplicaIndex]*tcpPeerConn),
		dialing:      make(map[protocol.ReplicaIndex]bool),
		clientRoutes: make(map[protocol.ClientID]protocol.ReplicaIndex),
		replayCache:  make(map[tcpReplayKey]time.Time),
	}
	t.wg.Go(t.acceptLoop)
	return t, nil
}

// Addr returns the bound listener address.
func (t *TCPTransport) Addr() string {
	return t.ln.Addr().String()
}

// WriteReplica implements PeerTransport.
func (t *TCPTransport) WriteReplica(to protocol.ReplicaIndex, wire []byte) error {
	return t.sendToPeer(to, tcpKindReplica, nil, wire)
}

// WriteClientRequest implements ClientRequestTransport.
func (t *TCPTransport) WriteClientRequest(to protocol.ReplicaIndex, clientID protocol.ClientID, raw []byte) error {
	return t.sendToPeer(to, tcpKindClientReq, clientID[:], raw)
}

// WriteClient implements PeerTransport, routing remote primary replies back to
// the originating gateway replica.
func (t *TCPTransport) WriteClient(to protocol.ClientID, wire []byte) error {
	t.mu.Lock()
	destIdx, ok := t.clientRoutes[to]
	t.mu.Unlock()
	if !ok {
		return ErrClientRouteUnknown
	}
	return t.sendToPeer(destIdx, tcpKindClientRep, to[:], wire)
}

func (t *TCPTransport) sendToPeer(to protocol.ReplicaIndex, kind uint8, prefix, payload []byte) error {
	if t.ctx.Err() != nil {
		return ErrBusClosed
	}
	pc, err := t.getOrDialPeer(to)
	if err != nil {
		return err
	}
	if err := pc.writeFrame(kind, prefix, payload); err != nil {
		t.dropConn(to, pc)
		return err
	}
	if pc.needsRotation(time.Now()) {
		t.dropConn(to, pc)
	}
	return nil
}

func (t *TCPTransport) getOrDialPeer(to protocol.ReplicaIndex) (*tcpPeerConn, error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, ErrBusClosed
	}
	if existing := t.conns[to]; existing != nil && !existing.closed.Load() {
		t.mu.Unlock()
		return existing, nil
	}
	peer, ok := t.peers[to]
	if !ok {
		t.mu.Unlock()
		return nil, ErrPeerNotConfigured
	}
	if t.dialing[to] {
		t.mu.Unlock()
		return nil, errors.New("vsrbus: peer dial in progress")
	}
	t.dialing[to] = true
	t.wg.Add(1)
	t.mu.Unlock()

	defer func() {
		t.mu.Lock()
		delete(t.dialing, to)
		t.mu.Unlock()
		t.wg.Done()
	}()

	d := net.Dialer{Timeout: tcpHandshakeTimeout}
	conn, err := d.DialContext(t.ctx, "tcp", peer.Addr)
	if err != nil {
		return nil, err
	}
	pc, err := t.runInitiatorHandshake(conn, peer)
	if err != nil {
		_ = conn.Close()
		t.cfg.Bus.RecordAuthFailure()
		return nil, err
	}
	installed := t.installPeerConn(to, pc, true)
	if installed == nil {
		return nil, ErrBusClosed
	}
	return installed, nil
}

func (t *TCPTransport) acceptLoop() {
	for {
		conn, err := t.ln.Accept()
		if err != nil {
			if t.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		select {
		case t.hsSem <- struct{}{}:
			c := conn
			t.wg.Go(func() {
				t.handleInboundConn(c)
			})
		default:
			_ = conn.Close()
		}
	}
}

func (t *TCPTransport) handleInboundConn(conn net.Conn) {
	pc, peer, err := t.runResponderHandshake(conn)
	<-t.hsSem
	if err != nil {
		_ = conn.Close()
		t.cfg.Bus.RecordAuthFailure()
		return
	}
	installed := t.installPeerConn(peer.Index, pc, false)
	if installed != pc {
		pc.close()
		return
	}
	t.readPeerLoop(pc, peer)
}

func (t *TCPTransport) installPeerConn(to protocol.ReplicaIndex, pc *tcpPeerConn, isInitiator bool) *tcpPeerConn {
	t.mu.Lock()
	if t.closed || t.ctx.Err() != nil {
		t.mu.Unlock()
		pc.close()
		return nil
	}
	prev := t.conns[to]
	if prev != nil && !prev.closed.Load() {
		// Deterministic glare tie-break: higher replica index wins outbound connection.
		localWins := t.cfg.LocalIndex > to
		if (isInitiator && !localWins) || (!isInitiator && localWins) {
			t.mu.Unlock()
			pc.close()
			return prev
		}
	}
	t.conns[to] = pc
	if isInitiator {
		peer := t.peers[to]
		t.wg.Go(func() {
			t.readPeerLoop(pc, peer)
		})
	}
	t.mu.Unlock()
	if prev != nil {
		prev.close()
	}
	return pc
}

func (t *TCPTransport) dropConn(to protocol.ReplicaIndex, pc *tcpPeerConn) {
	t.mu.Lock()
	if t.conns[to] == pc {
		delete(t.conns, to)
	}
	t.mu.Unlock()
	pc.close()
}

func (t *TCPTransport) readPeerLoop(pc *tcpPeerConn, peer PeerEndpoint) {
	var rxCTBuf, rxPTBuf []byte
	defer func() {
		clear(rxCTBuf)
		clear(rxPTBuf)
		t.dropConn(peer.Index, pc)
	}()
	for t.ctx.Err() == nil {
		var kind uint8
		var payload []byte
		var err error
		kind, payload, rxCTBuf, rxPTBuf, err = pc.readFrame(t.maxBodyLen, rxCTBuf, rxPTBuf)
		if err != nil {
			if errors.Is(err, ErrAuthFailed) {
				t.cfg.Bus.RecordAuthFailure()
			}
			return
		}
		t.dispatchInnerFrame(peer, kind, payload)
		clear(payload)
	}
}

func (t *TCPTransport) dispatchInnerFrame(peer PeerEndpoint, kind uint8, payload []byte) {
	switch kind {
	case tcpKindReplica:
		_ = t.cfg.Bus.HandleAuthenticatedReplicaFrame(peer.Index, peer.MemberID, payload)
	case tcpKindClientReq:
		if len(payload) <= 16 {
			return
		}
		var cid protocol.ClientID
		copy(cid[:], payload[:16])
		t.recordClientRoute(cid, peer.Index)
		_ = t.cfg.Bus.HandleAuthenticatedClientFrame(payload[16:])
	case tcpKindClientRep:
		if len(payload) <= 16 {
			return
		}
		var cid protocol.ClientID
		copy(cid[:], payload[:16])
		t.cfg.Bus.DeliverClientReply(peer.Index, cid, payload[16:])
	}
}

func (t *TCPTransport) recordClientRoute(cid protocol.ClientID, from protocol.ReplicaIndex) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, exists := t.clientRoutes[cid]; !exists && len(t.clientRoutes) >= t.cfg.ClientsMax {
		// Evict one entry when table hits bounded ClientsMax ceiling.
		for k := range t.clientRoutes {
			delete(t.clientRoutes, k)
			break
		}
	}
	t.clientRoutes[cid] = from
}

// Close closes the listener, all active peer connections, and wipes local private key material.
func (t *TCPTransport) Close() error {
	var err error
	t.once.Do(func() {
		t.mu.Lock()
		t.closed = true
		conns := make([]*tcpPeerConn, 0, len(t.conns))
		for k, pc := range t.conns {
			conns = append(conns, pc)
			delete(t.conns, k)
		}
		t.mu.Unlock()
		t.cancel()
		err = t.ln.Close()
		for _, pc := range conns {
			pc.close()
		}
		t.wg.Wait()
		clear(t.privKey)
	})
	return err
}
