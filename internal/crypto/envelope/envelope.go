// Package envelope implements the 28-byte Cat-5 data-plane packet envelope,
// PingProbe framing, RFC 6479 2048-packet sliding anti-replay window, and
// soft/hard session rekeying bounds.
package envelope

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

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
	// A 2048-bit window spans up to 33 distinct 64-bit words when (highest & 63) != 63,
	// so the ring uses 64 words (next power of two > 33) to prevent top/bottom word aliasing.
	ReplayWindowSize = 2048
	replayWords      = 64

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
	// SoftRekeyTime is the nominal soft rekey duration (105s) and fallback if CSPRNG fails.
	SoftRekeyTime = 105 * time.Second
	// SoftRekeyPackets triggers hitless soft rekeying (2^23 packets).
	SoftRekeyPackets uint64 = 1 << 23
	// SoftRekeyBytes triggers hitless soft rekeying (8 GiB).
	SoftRekeyBytes uint64 = 8 << 30

	// HardRekeyTime drops traffic if rekeying has not completed (180s).
	HardRekeyTime = 180 * time.Second
	// IdleWipeTime wipes idle session keys (180s).
	IdleWipeTime = 180 * time.Second
	// RekeyOverlapTime retains the prior RxKey during hitless rekeying (15s).
	RekeyOverlapTime = 15 * time.Second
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

// ReplayWindow implements an RFC 6479 2048-packet sliding anti-replay window.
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
	suite          aead.Suite
	localRxIndex   uint32
	remoteRxIndex  uint32
	createdAt      time.Time
	softRekeyAfter time.Duration

	txMu       sync.Mutex
	txAEAD     cipher.AEAD
	txKey      []byte
	txIV       []byte
	txNonceBuf [24]byte
	txCounter  uint64
	txBytes    uint64

	rxMu       sync.Mutex
	rxAEAD     cipher.AEAD
	rxKey      []byte
	rxIV       []byte
	rxNonceBuf [24]byte
	replay     ReplayWindow
	rxPkts     uint64
	rxBytes    uint64
	lastRxAt   time.Time

	closed bool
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

	txAEAD, err := suite.NewAEAD(txKeyCopy)
	if err != nil {
		clear(txKeyCopy)
		clear(rxKeyCopy)
		clear(txIVCopy)
		clear(rxIVCopy)
		return nil, err
	}
	rxAEAD, err := suite.NewAEAD(rxKeyCopy)
	if err != nil {
		clear(txKeyCopy)
		clear(rxKeyCopy)
		clear(txIVCopy)
		clear(rxIVCopy)
		return nil, err
	}
	created := keys.CreatedAt
	if created.IsZero() {
		created = time.Now()
	}
	return &SessionCipher{
		suite:          suite,
		localRxIndex:   keys.LocalRxIndex,
		remoteRxIndex:  keys.RemoteRxIndex,
		createdAt:      created,
		softRekeyAfter: sampleSoftRekeyAfter(),
		txAEAD:         txAEAD,
		txKey:          txKeyCopy,
		txIV:           txIVCopy,
		rxAEAD:         rxAEAD,
		rxKey:          rxKeyCopy,
		rxIV:           rxIVCopy,
		lastRxAt:       created,
	}, nil
}

func sampleSoftRekeyAfter() time.Duration {
	span := uint64(SoftRekeyMax - SoftRekeyMin)
	if span == 0 {
		return SoftRekeyMin
	}
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return SoftRekeyTime
	}
	return SoftRekeyMin + time.Duration(binary.LittleEndian.Uint64(buf[:])%(span+1))
}

// SoftRekeyAfter returns this session's jittered soft rekey duration in [SoftRekeyMin, SoftRekeyMax].
func (s *SessionCipher) SoftRekeyAfter() time.Duration { return s.softRekeyAfter }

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

// SealFrameAt encrypts plaintext using now for hard-ceiling enforcement.
func (s *SessionCipher) SealFrameAt(dst []byte, ft FrameType, plaintext []byte, now time.Time) ([]byte, uint64, error) {
	if ft == FrameKeepalive && len(plaintext) != 0 {
		return nil, 0, fmt.Errorf("%w: keepalive must be empty", ErrInvalidPayload)
	}
	if ft == FramePingProbe && len(plaintext) != PingProbeSize {
		return nil, 0, fmt.Errorf("%w: ping probe must be %d bytes", ErrInvalidPayload, PingProbeSize)
	}
	if ft == FrameReserved || ft > FrameReserved {
		return nil, 0, ErrInvalidFrameType
	}

	s.txMu.Lock()
	defer s.txMu.Unlock()
	if s.closed {
		return nil, 0, ErrSessionClosed
	}
	if !s.createdAt.IsZero() && now.Sub(s.createdAt) >= HardRekeyTime {
		return nil, 0, ErrSessionExpired
	}
	ctr := s.txCounter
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

	s.txCounter = ctr + 1
	s.txBytes += uint64(len(plaintext))
	return out, ctr, nil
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
	if s.rxPkts >= s.suite.RejectAfterMessages() {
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
		return 0, nil, 0, err
	}
	if !s.replay.Accept(hdr.Counter) {
		return 0, nil, 0, ErrReplayDetected
	}
	s.rxPkts++
	s.rxBytes += uint64(len(pt))
	s.lastRxAt = now
	return hdr.FrameType, pt, hdr.Counter, nil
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
	s.txMu.Lock()
	txP := s.txCounter
	txB := s.txBytes
	s.txMu.Unlock()
	if txP >= SoftRekeyPackets || txB >= SoftRekeyBytes {
		return true
	}
	s.rxMu.Lock()
	rxP := s.rxPkts
	rxB := s.rxBytes
	s.rxMu.Unlock()
	return rxP >= SoftRekeyPackets || rxB >= SoftRekeyBytes
}

// IsHardExpired returns true when a hard ceiling has been exceeded.
func (s *SessionCipher) IsHardExpired(now time.Time) bool {
	if now.Sub(s.createdAt) >= HardRekeyTime {
		return true
	}
	limit := s.suite.RejectAfterMessages()
	s.txMu.Lock()
	txP := s.txCounter
	s.txMu.Unlock()
	if txP >= limit {
		return true
	}
	s.rxMu.Lock()
	rxP := s.rxPkts
	s.rxMu.Unlock()
	return rxP >= limit
}

// IsIdleExpired returns true if no authenticated packet was received for IdleWipeTime.
func (s *SessionCipher) IsIdleExpired(now time.Time) bool {
	s.rxMu.Lock()
	defer s.rxMu.Unlock()
	return now.Sub(s.lastRxAt) >= IdleWipeTime
}

// Stats returns a snapshot of packet and byte counters.
func (s *SessionCipher) Stats() DirectionStats {
	s.txMu.Lock()
	st := DirectionStats{TxPackets: s.txCounter, TxBytes: s.txBytes}
	s.txMu.Unlock()
	s.rxMu.Lock()
	st.RxPackets = s.rxPkts
	st.RxBytes = s.rxBytes
	s.rxMu.Unlock()
	return st
}

// Close explicitly zeroes all key and IV material and prevents further use.
func (s *SessionCipher) Close() {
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
}
