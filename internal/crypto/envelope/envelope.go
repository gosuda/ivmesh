// Package envelope implements the 28-byte Cat-5 data-plane packet envelope,
// PingProbe framing, RFC 6479 8192-packet sliding anti-replay window, and
// soft/hard session rekeying bounds.
package envelope

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/cpu"

	"gosuda.org/ivmesh/internal/crypto/aead"
)

const (
	// HeaderSize is the unencrypted envelope header size (4 B index/type + 8 B counter).
	HeaderSize = 12
	// TagSize is the AEAD authentication tag size.
	TagSize = aead.TagSize // 16
	// Overhead is the total envelope expansion per packet (28 bytes).
	Overhead = HeaderSize + TagSize

	// MaxReceiverIndex is the maximum 30-bit receiver session index.
	MaxReceiverIndex uint32 = 0x3FFFFFFF

	// ReplayWindowSize is the RFC 6479 anti-replay sliding window width.
	// An 8192-bit window spans up to 129 distinct 64-bit words when (highest & 63) != 63,
	// so the ring uses 256 words (next power of two > 129, 2 KiB) to prevent word aliasing.
	ReplayWindowSize = 8192
	replayWords      = 256

	// PingProbeSize is the fixed plaintext length of a PingProbe payload.
	PingProbeSize = 17
	// PingKindRequest marks a PingProbe request.
	PingKindRequest uint8 = 0x00
	// PingKindReply marks a PingProbe reply.
	PingKindReply uint8 = 0x01

	// SoftRekeyMin is the lower bound of per-session CSPRNG jittered soft rekeying (90s).
	SoftRekeyMin = 90 * time.Second
	// SoftRekeyMax is the upper bound of per-session CSPRNG jittered soft rekeying (120s).
	SoftRekeyMax = 120 * time.Second
	// SoftRekeyTime is the nominal soft rekey duration (105s).
	SoftRekeyTime = 105 * time.Second
	// SoftRekeyPackets is the upper soft rekey packet bound (2^23 packets).
	SoftRekeyPackets uint64 = 1 << 23
	// SoftRekeyBytes is the upper soft rekey byte bound (8 GiB).
	SoftRekeyBytes uint64 = 8 << 30

	// Primary role jitter bands ([40%, 75%] of 2^23 packets; [3.5 GiB, 6.5 GiB]).
	softRekeyPrimaryPacketsMin uint64 = (SoftRekeyPackets * 40) / 100
	softRekeyPrimaryPacketsMax uint64 = (SoftRekeyPackets * 75) / 100
	softRekeyPrimaryBytesMin   uint64 = 3584 << 20 // 3.5 GiB
	softRekeyPrimaryBytesMax   uint64 = 6656 << 20 // 6.5 GiB

	// Secondary fallback role jitter bands ([75%, 88%] of 2^23 packets; [6.5 GiB, 7.5 GiB]).
	softRekeySecondaryPacketsMin uint64 = (SoftRekeyPackets * 75) / 100
	softRekeySecondaryPacketsMax uint64 = (SoftRekeyPackets * 88) / 100
	softRekeySecondaryBytesMin   uint64 = 6656 << 20 // 6.5 GiB
	softRekeySecondaryBytesMax   uint64 = 7680 << 20 // 7.5 GiB

	// HardRekeyTime drops traffic if rekeying has not completed (180s).
	HardRekeyTime = 180 * time.Second
	// IdleWipeTime wipes idle session keys (180s).
	IdleWipeTime = 180 * time.Second
	// RekeyOverlapTime retains the prior RxKey during hitless rekeying (15s).
	RekeyOverlapTime = 15 * time.Second
)

// RekeyRole selects the peer's jitter band for volume-based soft rekeying so
// one deterministic primary triggers rekeys with full uniform spread while the
// secondary acts as a bounded safety net below the hard ceiling.
type RekeyRole uint8

const (
	RekeyRoleDefault RekeyRole = iota
	RekeyRolePrimary
	RekeyRoleSecondary
)

// FrameType identifies the 2-bit data-plane frame type in Header[0:4].
type FrameType uint8

const (
	// FrameData carries a raw IPv4/IPv6 packet.
	FrameData FrameType = 0x0
	// FrameKeepalive carries a 0-byte keepalive payload.
	FrameKeepalive FrameType = 0x1
	// FramePingProbe carries a 17-byte PingProbe request or reply.
	FramePingProbe FrameType = 0x2
	// FrameReserved is reserved for future use.
	FrameReserved FrameType = 0x3
)

var (
	// ErrPacketTooShort indicates a packet shorter than the 28-byte envelope overhead.
	ErrPacketTooShort = errors.New("envelope: packet too short")
	// ErrInvalidReceiverIndex indicates a zero or out-of-range 30-bit receiver index.
	ErrInvalidReceiverIndex = errors.New("envelope: invalid receiver index")
	// ErrInvalidFrameType indicates an unknown or reserved frame type.
	ErrInvalidFrameType = errors.New("envelope: invalid frame type")
	// ErrInvalidPayload indicates malformed frame payload (e.g. non-empty keepalive or wrong PingProbe size).
	ErrInvalidPayload = errors.New("envelope: invalid payload")
	// ErrReplayDetected indicates a duplicate or too-old packet counter.
	ErrReplayDetected = errors.New("envelope: replay detected")
	// ErrSessionExpired indicates a session exceeded hard packet/byte/time limits.
	ErrSessionExpired = errors.New("envelope: session hard ceiling reached")
	// ErrAuthFailed indicates AEAD decryption/authentication failed.
	ErrAuthFailed = errors.New("envelope: authentication failed")
	// ErrSessionClosed indicates a wiped/closed session cipher.
	ErrSessionClosed = errors.New("envelope: session closed")
)

// Header holds the parsed 12-byte envelope header.
type Header struct {
	FrameType     FrameType
	ReceiverIndex uint32
	Counter       uint64
}

// EncodeHeader writes the 12-byte envelope header into dst[0:12].
func EncodeHeader(dst []byte, ft FrameType, receiverIndex uint32, counter uint64) error {
	if len(dst) < HeaderSize {
		return ErrPacketTooShort
	}
	if receiverIndex == 0 || receiverIndex > MaxReceiverIndex {
		return ErrInvalidReceiverIndex
	}
	if ft > FrameReserved {
		return ErrInvalidFrameType
	}
	word := (uint32(ft) << 30) | (receiverIndex & MaxReceiverIndex)
	binary.BigEndian.PutUint32(dst[0:4], word)
	binary.LittleEndian.PutUint64(dst[4:12], counter)
	return nil
}

// DecodeHeader parses the 12-byte envelope header from packet.
func DecodeHeader(packet []byte) (Header, error) {
	if len(packet) < Overhead {
		return Header{}, ErrPacketTooShort
	}
	word := binary.BigEndian.Uint32(packet[0:4])
	ft := FrameType(word >> 30)
	idx := word & MaxReceiverIndex
	if idx == 0 {
		return Header{}, ErrInvalidReceiverIndex
	}
	ctr := binary.LittleEndian.Uint64(packet[4:12])
	return Header{
		FrameType:     ft,
		ReceiverIndex: idx,
		Counter:       ctr,
	}, nil
}

// PeekReceiverIndex extracts the 30-bit receiver index without decrypting.
func PeekReceiverIndex(packet []byte) (uint32, bool) {
	if len(packet) < HeaderSize {
		return 0, false
	}
	idx := binary.BigEndian.Uint32(packet[0:4]) & MaxReceiverIndex
	return idx, idx != 0
}

// PingProbe encodes the 17-byte FramePingProbe payload.
type PingProbe struct {
	Kind       uint8
	ProbeID    uint64
	TxMonoNano uint64
}

// Marshal encodes p into a 17-byte array.
func (p PingProbe) Marshal() ([PingProbeSize]byte, error) {
	var out [PingProbeSize]byte
	if p.Kind != PingKindRequest && p.Kind != PingKindReply {
		return out, fmt.Errorf("%w: unknown ping kind 0x%02x", ErrInvalidPayload, p.Kind)
	}
	out[0] = p.Kind
	binary.LittleEndian.PutUint64(out[1:9], p.ProbeID)
	binary.LittleEndian.PutUint64(out[9:17], p.TxMonoNano)
	return out, nil
}

// UnmarshalPingProbe decodes a 17-byte PingProbe payload.
func UnmarshalPingProbe(data []byte) (PingProbe, error) {
	if len(data) != PingProbeSize {
		return PingProbe{}, fmt.Errorf("%w: ping probe len %d != %d", ErrInvalidPayload, len(data), PingProbeSize)
	}
	kind := data[0]
	if kind != PingKindRequest && kind != PingKindReply {
		return PingProbe{}, fmt.Errorf("%w: unknown ping kind 0x%02x", ErrInvalidPayload, kind)
	}
	return PingProbe{
		Kind:       kind,
		ProbeID:    binary.LittleEndian.Uint64(data[1:9]),
		TxMonoNano: binary.LittleEndian.Uint64(data[9:17]),
	}, nil
}

// ReplayWindow implements an RFC 6479 8192-packet sliding anti-replay window.
// Callers must synchronize access if used concurrently.
type ReplayWindow struct {
	initialized bool
	highest     uint64
	bitmap      [replayWords]uint64
}

// Check returns true if seq is not a duplicate and lies within the sliding window.
// Check does not mutate state; call Accept only after AEAD verification succeeds.
func (w *ReplayWindow) Check(seq uint64) bool {
	if !w.initialized {
		return true
	}
	if seq > w.highest {
		return true
	}
	diff := w.highest - seq
	if diff >= ReplayWindowSize {
		return false
	}
	word := (seq >> 6) & (replayWords - 1)
	bit := seq & 63
	return (w.bitmap[word] & (uint64(1) << bit)) == 0
}

// Accept records seq in the sliding window. Returns false if rejected as replay.
func (w *ReplayWindow) Accept(seq uint64) bool {
	if !w.initialized {
		w.initialized = true
		w.highest = seq
		clear(w.bitmap[:])
		w.bitmap[(seq>>6)&(replayWords-1)] = uint64(1) << (seq & 63)
		return true
	}
	if seq > w.highest {
		diff := seq - w.highest
		if diff >= ReplayWindowSize {
			clear(w.bitmap[:])
		} else {
			oldWord := w.highest >> 6
			newWord := seq >> 6
			for i := oldWord + 1; i <= newWord; i++ {
				w.bitmap[i&(replayWords-1)] = 0
			}
		}
		w.highest = seq
		w.bitmap[(seq>>6)&(replayWords-1)] |= uint64(1) << (seq & 63)
		return true
	}
	diff := w.highest - seq
	if diff >= ReplayWindowSize {
		return false
	}
	word := (seq >> 6) & (replayWords - 1)
	mask := uint64(1) << (seq & 63)
	if (w.bitmap[word] & mask) != 0 {
		return false
	}
	w.bitmap[word] |= mask
	return true
}

// Reset clears the replay window state.
func (w *ReplayWindow) Reset() {
	w.initialized = false
	w.highest = 0
	clear(w.bitmap[:])
}

// SessionKeys holds the directional keys and IVs for one session cipher.
type SessionKeys struct {
	SuiteID       uint16
	LocalRxIndex  uint32
	RemoteRxIndex uint32
	RekeyRole     RekeyRole
	TxKey         []byte
	TxIV          []byte
	RxKey         []byte
	RxIV          []byte
	CreatedAt     time.Time
}

// Clear zeroes all key and IV slices in k.
func (k *SessionKeys) Clear() {
	clear(k.TxKey)
	clear(k.TxIV)
	clear(k.RxKey)
	clear(k.RxIV)
}

// DirectionStats captures packet/byte counters for rekey decisions.
type DirectionStats struct {
	TxPackets uint64
	TxBytes   uint64
	RxPackets uint64
	RxBytes   uint64
}

// SessionCipher encrypts and decrypts 28-byte Cat-5 envelopes for one peer session.
type SessionCipher struct {
	suite            aead.Suite
	localRxIndex     uint32
	remoteRxIndex    uint32
	createdAt        time.Time
	softRekeyAfter   time.Duration
	softRekeyPackets uint64
	softRekeyBytes   uint64
	softLimitReached atomic.Bool
	hardLimitReached atomic.Bool

	_          cpu.CacheLinePad
	txMu       sync.Mutex
	txAEAD     cipher.AEAD
	txKey      []byte
	txIV       []byte
	txNonceBuf [24]byte
	txCounter  atomic.Uint64
	txBytes    atomic.Uint64

	_          cpu.CacheLinePad
	rxMu       sync.Mutex
	rxAEAD     cipher.AEAD
	rxKey      []byte
	rxIV       []byte
	rxNonceBuf [24]byte
	replay     ReplayWindow
	rxPkts     atomic.Uint64
	rxBytes    atomic.Uint64
	lastRxAt   time.Time

	_         cpu.CacheLinePad
	closeOnce sync.Once
	closed    bool
}

// NewSessionCipher initializes a directional SessionCipher from keys.
// The caller's key/IV slices are copied internally.
func NewSessionCipher(keys SessionKeys) (*SessionCipher, error) {
	if keys.LocalRxIndex == 0 || keys.LocalRxIndex > MaxReceiverIndex {
		return nil, ErrInvalidReceiverIndex
	}
	if keys.RemoteRxIndex == 0 || keys.RemoteRxIndex > MaxReceiverIndex {
		return nil, ErrInvalidReceiverIndex
	}
	suite, err := aead.Lookup(keys.SuiteID)
	if err != nil {
		return nil, err
	}
	if len(keys.TxIV) != suite.NonceSize() || len(keys.RxIV) != suite.NonceSize() {
		return nil, aead.ErrInvalidIVSize
	}
	txKeyCopy := make([]byte, len(keys.TxKey))
	rxKeyCopy := make([]byte, len(keys.RxKey))
	txIVCopy := make([]byte, len(keys.TxIV))
	rxIVCopy := make([]byte, len(keys.RxIV))
	copy(txKeyCopy, keys.TxKey)
	copy(rxKeyCopy, keys.RxKey)
	copy(txIVCopy, keys.TxIV)
	copy(rxIVCopy, keys.RxIV)
	wipeCopies := func() {
		clear(txKeyCopy)
		clear(rxKeyCopy)
		clear(txIVCopy)
		clear(rxIVCopy)
	}

	softAfter, err := sampleSoftRekeyAfter()
	if err != nil {
		wipeCopies()
		return nil, err
	}
	softPkts, softBytes, err := sampleSoftRekeyVolume(keys.RekeyRole)
	if err != nil {
		wipeCopies()
		return nil, err
	}
	txAEAD, err := suite.NewAEAD(txKeyCopy)
	if err != nil {
		wipeCopies()
		return nil, err
	}
	rxAEAD, err := suite.NewAEAD(rxKeyCopy)
	if err != nil {
		wipeCopies()
		return nil, err
	}
	created := keys.CreatedAt
	if created.IsZero() {
		created = time.Now()
	}
	return &SessionCipher{
		suite:            suite,
		localRxIndex:     keys.LocalRxIndex,
		remoteRxIndex:    keys.RemoteRxIndex,
		createdAt:        created,
		softRekeyAfter:   softAfter,
		softRekeyPackets: softPkts,
		softRekeyBytes:   softBytes,
		txAEAD:           txAEAD,
		txKey:            txKeyCopy,
		txIV:             txIVCopy,
		rxAEAD:           rxAEAD,
		rxKey:            rxKeyCopy,
		rxIV:             rxIVCopy,
		lastRxAt:         created,
	}, nil
}

func sampleSoftRekeyAfter() (time.Duration, error) {
	span := uint64(SoftRekeyMax - SoftRekeyMin)
	if span == 0 {
		return SoftRekeyMin, nil
	}
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0, fmt.Errorf("envelope: sample soft rekey duration: %w", err)
	}
	return SoftRekeyMin + time.Duration(binary.LittleEndian.Uint64(buf[:])%(span+1)), nil
}

func sampleSoftRekeyVolume(role RekeyRole) (pkts, byteLimit uint64, err error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0, 0, fmt.Errorf("envelope: sample soft rekey volume: %w", err)
	}
	// Single uniform draw u in [0, 1) drives both packet and byte thresholds so
	// taking the minimum of both dimensions does not collapse variance.
	u := float64(binary.LittleEndian.Uint64(buf[:])>>11) / float64(uint64(1)<<53)
	minPkts, maxPkts := softRekeyPrimaryPacketsMin, softRekeyPrimaryPacketsMax
	minBytes, maxBytes := softRekeyPrimaryBytesMin, softRekeyPrimaryBytesMax
	if role == RekeyRoleSecondary {
		minPkts, maxPkts = softRekeySecondaryPacketsMin, softRekeySecondaryPacketsMax
		minBytes, maxBytes = softRekeySecondaryBytesMin, softRekeySecondaryBytesMax
	}
	pkts = minPkts + uint64(u*float64(maxPkts-minPkts))
	byteLimit = minBytes + uint64(u*float64(maxBytes-minBytes))
	return pkts, byteLimit, nil
}

// SoftRekeyAfter returns this session's jittered soft rekey duration in [SoftRekeyMin, SoftRekeyMax].
func (s *SessionCipher) SoftRekeyAfter() time.Duration { return s.softRekeyAfter }

// SoftRekeyPackets returns this session's jittered soft rekey packet threshold.
func (s *SessionCipher) SoftRekeyPackets() uint64 { return s.softRekeyPackets }

// SoftRekeyBytes returns this session's jittered soft rekey byte threshold.
func (s *SessionCipher) SoftRekeyBytes() uint64 { return s.softRekeyBytes }

// SuiteID returns the negotiated AEAD wire ID.
func (s *SessionCipher) SuiteID() uint16 { return s.suite.ID() }

// LocalRxIndex returns this node's 30-bit receive session index.
func (s *SessionCipher) LocalRxIndex() uint32 { return s.localRxIndex }

// RemoteRxIndex returns the peer's 30-bit receive session index.
func (s *SessionCipher) RemoteRxIndex() uint32 { return s.remoteRxIndex }

// SealFrame encrypts plaintext into dst with a fresh monotonic TX counter.
// dst is grown if needed (or reused if cap(dst) >= Overhead+len(plaintext)).
func (s *SessionCipher) SealFrame(dst []byte, ft FrameType, plaintext []byte) ([]byte, uint64, error) {
	return s.SealFrameAt(dst, ft, plaintext, time.Now())
}

func validateSealFrameParams(ft FrameType, plainLen int) error {
	if ft == FrameKeepalive && plainLen != 0 {
		return fmt.Errorf("%w: keepalive must be empty", ErrInvalidPayload)
	}
	if ft == FramePingProbe && plainLen != PingProbeSize {
		return fmt.Errorf("%w: ping probe must be %d bytes", ErrInvalidPayload, PingProbeSize)
	}
	if ft >= FrameReserved {
		return ErrInvalidFrameType
	}
	return nil
}

// SealFrameAt encrypts plaintext using now for hard-ceiling enforcement.
func (s *SessionCipher) SealFrameAt(dst []byte, ft FrameType, plaintext []byte, now time.Time) ([]byte, uint64, error) {
	if err := validateSealFrameParams(ft, len(plaintext)); err != nil {
		return nil, 0, err
	}

	s.txMu.Lock()
	defer s.txMu.Unlock()
	if s.closed {
		return nil, 0, ErrSessionClosed
	}
	if !s.createdAt.IsZero() && now.Sub(s.createdAt) >= HardRekeyTime {
		return nil, 0, ErrSessionExpired
	}
	ctr := s.txCounter.Load()
	if ctr >= s.suite.RejectAfterMessages() {
		return nil, 0, ErrSessionExpired
	}

	totalLen := HeaderSize + len(plaintext) + TagSize
	var out []byte
	if cap(dst) >= totalLen {
		out = dst[:HeaderSize]
	} else {
		out = make([]byte, HeaderSize, totalLen)
	}
	if err := EncodeHeader(out[:HeaderSize], ft, s.remoteRxIndex, ctr); err != nil {
		return nil, 0, err
	}
	nonce := s.txNonceBuf[:s.suite.NonceSize()]
	_ = aead.XORNonce(nonce, s.txIV, ctr)

	out = s.txAEAD.Seal(out, nonce, plaintext, out[:HeaderSize])
	clear(s.txNonceBuf[:])

	nextCtr := ctr + 1
	s.txCounter.Store(nextCtr)
	nextBytes := s.txBytes.Add(uint64(len(plaintext)))
	s.updateLimitFlags(nextCtr, nextBytes)
	return out, ctr, nil
}

// SealFrameInPlace encrypts buf[offset:offset+plainLen] in place, writing the
// 12-byte envelope header at buf[offset-HeaderSize:offset] and the 16-byte AEAD
// tag immediately after the ciphertext. On any error, buf and txCounter are
// left unmodified.
func (s *SessionCipher) SealFrameInPlace(buf []byte, offset, plainLen int, ft FrameType, now time.Time) ([]byte, uint64, error) {
	if offset < HeaderSize || plainLen < 0 || offset > len(buf) || plainLen > len(buf)-offset || cap(buf)-(offset+plainLen) < TagSize {
		return nil, 0, ErrPacketTooShort
	}
	if err := validateSealFrameParams(ft, plainLen); err != nil {
		return nil, 0, err
	}

	s.txMu.Lock()
	defer s.txMu.Unlock()
	if s.closed {
		return nil, 0, ErrSessionClosed
	}
	if !s.createdAt.IsZero() && now.Sub(s.createdAt) >= HardRekeyTime {
		return nil, 0, ErrSessionExpired
	}
	ctr := s.txCounter.Load()
	if ctr >= s.suite.RejectAfterMessages() {
		return nil, 0, ErrSessionExpired
	}

	hdr := buf[offset-HeaderSize : offset]
	if err := EncodeHeader(hdr, ft, s.remoteRxIndex, ctr); err != nil {
		return nil, 0, err
	}
	nonce := s.txNonceBuf[:s.suite.NonceSize()]
	_ = aead.XORNonce(nonce, s.txIV, ctr)

	// Grow buf up to offset+plainLen+TagSize using its verified spare capacity.
	full := buf[:offset+plainLen+TagSize]
	_ = s.txAEAD.Seal(full[offset:offset], nonce, full[offset:offset+plainLen], hdr)
	clear(s.txNonceBuf[:])

	nextCtr := ctr + 1
	s.txCounter.Store(nextCtr)
	nextBytes := s.txBytes.Add(uint64(plainLen))
	s.updateLimitFlags(nextCtr, nextBytes)
	return full[offset-HeaderSize : offset+plainLen+TagSize], ctr, nil
}

// OpenFrame authenticates, anti-replay checks, and decrypts packet.
func (s *SessionCipher) OpenFrame(dst, packet []byte) (FrameType, []byte, uint64, error) {
	return s.OpenFrameAt(dst, packet, time.Now())
}

func validateOpenedPayload(ft FrameType, ptLen int) error {
	if ft == FrameKeepalive && ptLen != 0 {
		return fmt.Errorf("%w: non-empty keepalive", ErrInvalidPayload)
	}
	if ft == FramePingProbe && ptLen != PingProbeSize {
		return fmt.Errorf("%w: bad ping probe length %d", ErrInvalidPayload, ptLen)
	}
	return nil
}

// OpenFrameAt decrypts packet using now for hard-ceiling enforcement.
func (s *SessionCipher) OpenFrameAt(dst, packet []byte, now time.Time) (FrameType, []byte, uint64, error) {
	hdr, err := DecodeHeader(packet)
	if err != nil {
		return 0, nil, 0, err
	}
	if hdr.ReceiverIndex != s.localRxIndex {
		return 0, nil, 0, ErrInvalidReceiverIndex
	}
	if hdr.FrameType >= FrameReserved {
		return 0, nil, 0, ErrInvalidFrameType
	}

	s.rxMu.Lock()
	defer s.rxMu.Unlock()
	if s.closed {
		return 0, nil, 0, ErrSessionClosed
	}
	if !s.createdAt.IsZero() && now.Sub(s.createdAt) >= HardRekeyTime {
		return 0, nil, 0, ErrSessionExpired
	}
	if s.rxPkts.Load() >= s.suite.RejectAfterMessages() {
		return 0, nil, 0, ErrSessionExpired
	}
	if !s.replay.Check(hdr.Counter) {
		return 0, nil, 0, ErrReplayDetected
	}

	nonce := s.rxNonceBuf[:s.suite.NonceSize()]
	_ = aead.XORNonce(nonce, s.rxIV, hdr.Counter)

	pt, err := s.rxAEAD.Open(dst[:0], nonce, packet[HeaderSize:], packet[:HeaderSize])
	clear(s.rxNonceBuf[:])
	if err != nil {
		return 0, nil, 0, ErrAuthFailed
	}
	if err := validateOpenedPayload(hdr.FrameType, len(pt)); err != nil {
		clear(pt)
		return 0, nil, 0, err
	}
	if !s.replay.Accept(hdr.Counter) {
		clear(pt)
		return 0, nil, 0, ErrReplayDetected
	}
	newPkts := s.rxPkts.Add(1)
	newBytes := s.rxBytes.Add(uint64(len(pt)))
	s.updateLimitFlags(newPkts, newBytes)
	s.lastRxAt = now
	return hdr.FrameType, pt, hdr.Counter, nil
}

// OpenFrameInPlace authenticates, anti-replay checks, and decrypts packet in
// place into packet[HeaderSize:], preserving the full remaining capacity of
// packet after HeaderSize for downstream in-place MSS clamping and GRO.
// Any post-open rejection clears the decrypted plaintext before returning.
func (s *SessionCipher) OpenFrameInPlace(packet []byte, now time.Time) (FrameType, []byte, uint64, error) {
	if len(packet) < Overhead {
		return 0, nil, 0, ErrPacketTooShort
	}
	// Uncapped packet[HeaderSize:HeaderSize] preserves cap(packet)-HeaderSize.
	return s.OpenFrameAt(packet[HeaderSize:HeaderSize], packet, now)
}

func (s *SessionCipher) updateLimitFlags(pkts, totalBytes uint64) {
	pktLimit := s.softRekeyPackets
	if pktLimit == 0 {
		pktLimit = SoftRekeyPackets
	}
	byteLimit := s.softRekeyBytes
	if byteLimit == 0 {
		byteLimit = SoftRekeyBytes
	}
	if (pkts >= pktLimit || totalBytes >= byteLimit) && !s.softLimitReached.Load() {
		s.softLimitReached.Store(true)
	}
	if pkts >= s.suite.RejectAfterMessages() && !s.hardLimitReached.Load() {
		s.hardLimitReached.Store(true)
	}
}

// NeedsSoftRekey returns true when any soft rekey threshold is reached.
func (s *SessionCipher) NeedsSoftRekey(now time.Time) bool {
	threshold := s.softRekeyAfter
	if threshold <= 0 {
		threshold = SoftRekeyTime
	}
	if now.Sub(s.createdAt) >= threshold {
		return true
	}
	return s.softLimitReached.Load()
}

// IsHardExpired returns true when a hard ceiling has been exceeded.
func (s *SessionCipher) IsHardExpired(now time.Time) bool {
	if now.Sub(s.createdAt) >= HardRekeyTime {
		return true
	}
	return s.hardLimitReached.Load()
}

// IsIdleExpired returns true if no authenticated packet was received for IdleWipeTime.
func (s *SessionCipher) IsIdleExpired(now time.Time) bool {
	s.rxMu.Lock()
	defer s.rxMu.Unlock()
	return now.Sub(s.lastRxAt) >= IdleWipeTime
}

// Stats returns a snapshot of packet and byte counters.
func (s *SessionCipher) Stats() DirectionStats {
	return DirectionStats{
		TxPackets: s.txCounter.Load(),
		TxBytes:   s.txBytes.Load(),
		RxPackets: s.rxPkts.Load(),
		RxBytes:   s.rxBytes.Load(),
	}
}

// Close explicitly zeroes all key and IV material and prevents further use.
// Close is idempotent and waits for wiping to finish across concurrent callers.
func (s *SessionCipher) Close() {
	s.closeOnce.Do(func() {
		s.txMu.Lock()
		s.rxMu.Lock()
		defer s.rxMu.Unlock()
		defer s.txMu.Unlock()
		s.closed = true
		clear(s.txKey)
		clear(s.txIV)
		clear(s.txNonceBuf[:])
		clear(s.rxKey)
		clear(s.rxIV)
		clear(s.rxNonceBuf[:])
		s.txAEAD = nil
		s.rxAEAD = nil
		s.replay.Reset()
	})
}
