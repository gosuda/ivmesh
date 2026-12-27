// Package controlcrypto implements the EncryptedEnvelope 3-direction key/IV
// derivation, AAD binding, replay protection, and auth modes for ivmesh-control
// ConnectRPC sessions.
package controlcrypto

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivmesh/internal/crypto/aead"
	"gosuda.org/ivmesh/internal/crypto/envelope"
)

const (
	// SessionIDSize is the fixed 16-byte control session identifier size.
	SessionIDSize = 16

	// DirectionC2S identifies client-to-server unary/stream-open requests.
	DirectionC2S uint8 = 0x01
	// DirectionS2CUnary identifies server-to-client unary responses.
	DirectionS2CUnary uint8 = 0x02
	// DirectionS2CStream identifies server-to-client SyncStream push messages.
	DirectionS2CStream uint8 = 0x03

	// AuthModeEnroll is server-auth-only for pre-enrollment RPCs (OIDC / Pre-Auth).
	AuthModeEnroll AuthMode = 0x01
	// AuthModeNode is full mutual authentication with SignedNodeCert.
	AuthModeNode AuthMode = 0x02

	// MaxSessionDuration triggers control session rekey (1 hour).
	MaxSessionDuration = time.Hour
	// MaxSessionFrames triggers control session rekey (2^23 frames).
	MaxSessionFrames uint64 = 1 << 23
)

// AuthMode isolates enrollment RPCs from steady-state authenticated node RPCs.
type AuthMode uint8

var (
	// ErrControlSessionExpired signals rekeying or replica failover is required.
	ErrControlSessionExpired = errors.New("controlcrypto: session expired")
	// ErrInvalidSessionID indicates a wrong-length or mismatched 16-byte session_id.
	ErrInvalidSessionID = errors.New("controlcrypto: invalid session_id")
	// ErrReplayDetected indicates a duplicate/stale C2S seq or S2CStream seq.
	ErrReplayDetected = errors.New("controlcrypto: replay detected")
	// ErrInvalidReqSeq indicates an unknown or already-consumed S2CUnary reqSeq.
	ErrInvalidReqSeq = errors.New("controlcrypto: invalid or reused unary reqSeq")
	// ErrAuthFailed indicates AEAD open failure or AAD mismatch.
	ErrAuthFailed = errors.New("controlcrypto: authentication failed")
	// ErrStreamSequence indicates a non-monotonic S2CStream sequence number.
	ErrStreamSequence = errors.New("controlcrypto: non-monotonic stream sequence")
	// ErrSessionClosed indicates the control session has been wiped/closed.
	ErrSessionClosed = errors.New("controlcrypto: session closed")
	// ErrModeDenied indicates an RPC was attempted under the wrong AuthMode.
	ErrModeDenied = errors.New("controlcrypto: auth mode denied")
	// ErrInvalidMasterSecret indicates the master secret is shorter than 32 bytes.
	ErrInvalidMasterSecret = errors.New("controlcrypto: master secret must be at least 32 bytes")
)

// EncryptedFrame mirrors api/ivmesh/v1alpha1 EncryptedEnvelope.
type EncryptedFrame struct {
	SessionID  [SessionIDSize]byte
	Seq        uint64
	Ciphertext []byte
}

// buildAAD constructs (session_id[16], direction[1], u64BE(seq), u64BE(reqSeq), len32(procedure) || procedure).
func buildAAD(sessionID [SessionIDSize]byte, direction uint8, seq, reqSeq uint64, procedure string) []byte {
	out := make([]byte, SessionIDSize+1+8+8+4+len(procedure))
	off := 0
	copy(out[off:], sessionID[:])
	off += SessionIDSize
	out[off] = direction
	off++
	binary.BigEndian.PutUint64(out[off:], seq)
	off += 8
	binary.BigEndian.PutUint64(out[off:], reqSeq)
	off += 8
	binary.BigEndian.PutUint32(out[off:], uint32(len(procedure)))
	off += 4
	copy(out[off:], procedure)
	return out
}

func deriveKeyIV(suite aead.Suite, masterSecret []byte, info []byte) (key []byte, iv []byte, err error) {
	need := suite.KeySize() + suite.NonceSize()
	km, err := hkdf.Expand(sha512.New, masterSecret, string(info), need)
	if err != nil {
		return nil, nil, err
	}
	key = make([]byte, suite.KeySize())
	iv = make([]byte, suite.NonceSize())
	copy(key, km[:suite.KeySize()])
	copy(iv, km[suite.KeySize():])
	clear(km)
	return key, iv, nil
}

// Session manages directional keys, AAD binding, replay protection, and
// expiry for one control-plane EncryptedEnvelope session.
type Session struct {
	mu           sync.Mutex
	isServer     bool
	authMode     AuthMode
	sessionID    [SessionIDSize]byte
	suite        aead.Suite
	masterSecret []byte
	createdAt    time.Time
	closed       bool
	closedFlag   atomic.Bool

	c2sAEAD    cipher.AEAD
	c2sKey     []byte
	c2sIV      []byte
	c2sSeq     uint64 // client TX
	c2sRxCount uint64 // server RX
	c2sWin     envelope.ReplayWindow

	s2cUnaryAEAD cipher.AEAD
	s2cUnaryKey  []byte
	s2cUnaryIV   []byte
	s2cUnarySeq  uint64 // server TX
	inFlight     map[uint64]string

	streams map[uint64]*StreamCipher
}

// NewSession derives C2S and S2CUnary directional keys/IVs from masterSecret (PRK).
func NewSession(sessionID [SessionIDSize]byte, aeadSuiteID uint16, masterSecret []byte, mode AuthMode, isServer bool) (*Session, error) {
	if mode != AuthModeEnroll && mode != AuthModeNode {
		return nil, ErrModeDenied
	}
	if len(masterSecret) < 32 {
		return nil, ErrInvalidMasterSecret
	}
	suite, err := aead.Lookup(aeadSuiteID)
	if err != nil {
		return nil, err
	}
	ms := make([]byte, len(masterSecret))
	copy(ms, masterSecret)

	c2sKey, c2sIV, err := deriveKeyIV(suite, ms, []byte("ivmesh-ctrl-c2s-v1"))
	if err != nil {
		clear(ms)
		return nil, err
	}
	c2sAEAD, err := suite.NewAEAD(c2sKey)
	if err != nil {
		clear(ms)
		clear(c2sKey)
		clear(c2sIV)
		return nil, err
	}
	s2cKey, s2cIV, err := deriveKeyIV(suite, ms, []byte("ivmesh-ctrl-s2c-unary-v1"))
	if err != nil {
		clear(ms)
		clear(c2sKey)
		clear(c2sIV)
		return nil, err
	}
	s2cAEAD, err := suite.NewAEAD(s2cKey)
	if err != nil {
		clear(ms)
		clear(c2sKey)
		clear(c2sIV)
		clear(s2cKey)
		clear(s2cIV)
		return nil, err
	}
	return &Session{
		isServer:     isServer,
		authMode:     mode,
		sessionID:    sessionID,
		suite:        suite,
		masterSecret: ms,
		createdAt:    time.Now(),
		c2sAEAD:      c2sAEAD,
		c2sKey:       c2sKey,
		c2sIV:        c2sIV,
		s2cUnaryAEAD: s2cAEAD,
		s2cUnaryKey:  s2cKey,
		s2cUnaryIV:   s2cIV,
		inFlight:     make(map[uint64]string),
		streams:      make(map[uint64]*StreamCipher),
	}, nil
}

// SessionID returns the fixed 16-byte session ID.
func (s *Session) SessionID() [SessionIDSize]byte { return s.sessionID }

// AuthMode returns AuthModeEnroll or AuthModeNode.
func (s *Session) AuthMode() AuthMode { return s.authMode }

// SuiteID returns the negotiated AEAD suite wire ID.
func (s *Session) SuiteID() uint16 { return s.suite.ID() }

// IsExpired returns true if the session exceeded MaxSessionDuration or MaxSessionFrames.
func (s *Session) IsExpired(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.isExpiredLocked(now)
}

func (s *Session) isExpiredLocked(now time.Time) bool {
	if s.closed {
		return true
	}
	if now.Sub(s.createdAt) >= MaxSessionDuration {
		return true
	}
	if s.c2sSeq >= MaxSessionFrames || s.c2sRxCount >= MaxSessionFrames || s.s2cUnarySeq >= MaxSessionFrames {
		return true
	}
	return false
}

func deriveNonce(iv []byte, seq uint64) ([]byte, error) {
	nonce := make([]byte, len(iv))
	if err := aead.XORNonce(nonce, iv, seq); err != nil {
		clear(nonce)
		return nil, err
	}
	return nonce, nil
}

func sealWithNonce(a cipher.AEAD, iv []byte, seq uint64, plaintext, aad []byte) ([]byte, error) {
	nonce, err := deriveNonce(iv, seq)
	if err != nil {
		return nil, err
	}
	defer clear(nonce)
	return a.Seal(nil, nonce, plaintext, aad), nil
}

func openWithNonce(a cipher.AEAD, iv []byte, seq uint64, ciphertext, aad []byte) ([]byte, error) {
	nonce, err := deriveNonce(iv, seq)
	if err != nil {
		return nil, err
	}
	defer clear(nonce)
	return a.Open(nil, nonce, ciphertext, aad)
}

func (s *Session) checkActiveLocked() error {
	if s.closed {
		return ErrSessionClosed
	}
	if s.isExpiredLocked(time.Now()) {
		return ErrControlSessionExpired
	}
	return nil
}

// SealC2S encrypts a client-to-server request and registers reqSeq as in-flight
// for single-use S2CUnary response matching.
func (s *Session) SealC2S(procedure string, plaintext []byte) (EncryptedFrame, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkActiveLocked(); err != nil {
		return EncryptedFrame{}, err
	}
	seq := s.c2sSeq
	s.c2sSeq++
	aad := buildAAD(s.sessionID, DirectionC2S, seq, 0, procedure)
	ct, err := sealWithNonce(s.c2sAEAD, s.c2sIV, seq, plaintext, aad)
	if err != nil {
		return EncryptedFrame{}, err
	}
	if !s.isServer {
		s.inFlight[seq] = procedure
	}
	return EncryptedFrame{SessionID: s.sessionID, Seq: seq, Ciphertext: ct}, nil
}

// OpenC2S decrypts a client-to-server request with a 2048-packet replay window.
func (s *Session) OpenC2S(procedure string, frame EncryptedFrame) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkActiveLocked(); err != nil {
		return nil, err
	}
	if frame.SessionID != s.sessionID {
		return nil, ErrInvalidSessionID
	}
	if !s.c2sWin.Check(frame.Seq) {
		return nil, ErrReplayDetected
	}
	aad := buildAAD(s.sessionID, DirectionC2S, frame.Seq, 0, procedure)
	pt, err := openWithNonce(s.c2sAEAD, s.c2sIV, frame.Seq, frame.Ciphertext, aad)
	if err != nil {
		return nil, ErrAuthFailed
	}
	if !s.c2sWin.Accept(frame.Seq) {
		clear(pt)
		return nil, ErrReplayDetected
	}
	s.c2sRxCount++
	return pt, nil
}

// SealS2CUnary encrypts a server-to-client unary response bound to reqSeq.
func (s *Session) SealS2CUnary(procedure string, reqSeq uint64, plaintext []byte) (EncryptedFrame, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkActiveLocked(); err != nil {
		return EncryptedFrame{}, err
	}
	seq := s.s2cUnarySeq
	s.s2cUnarySeq++
	aad := buildAAD(s.sessionID, DirectionS2CUnary, seq, reqSeq, procedure)
	ct, err := sealWithNonce(s.s2cUnaryAEAD, s.s2cUnaryIV, seq, plaintext, aad)
	if err != nil {
		return EncryptedFrame{}, err
	}
	return EncryptedFrame{SessionID: s.sessionID, Seq: seq, Ciphertext: ct}, nil
}

// OpenS2CUnary decrypts a server-to-client unary response and enforces single-use reqSeq matching.
func (s *Session) OpenS2CUnary(procedure string, reqSeq uint64, frame EncryptedFrame) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkActiveLocked(); err != nil {
		return nil, err
	}
	if frame.SessionID != s.sessionID {
		return nil, ErrInvalidSessionID
	}
	expectedProc, ok := s.inFlight[reqSeq]
	if !ok || expectedProc != procedure {
		return nil, ErrInvalidReqSeq
	}
	aad := buildAAD(s.sessionID, DirectionS2CUnary, frame.Seq, reqSeq, procedure)
	pt, err := openWithNonce(s.s2cUnaryAEAD, s.s2cUnaryIV, frame.Seq, frame.Ciphertext, aad)
	if err != nil {
		return nil, ErrAuthFailed
	}
	delete(s.inFlight, reqSeq)
	return pt, nil
}

// StreamCipher encrypts/decrypts S2CStream frames for a specific streamReqSeq
// with strictly monotonic 0, 1, 2, ... sequence numbers.
type StreamCipher struct {
	mu           sync.Mutex
	parent       *Session
	parentClosed *atomic.Bool
	expiresAt    time.Time
	sessionID    [SessionIDSize]byte
	streamReqSeq uint64
	procedure    string
	suite        aead.Suite
	aead         cipher.AEAD
	key          []byte
	iv           []byte
	nextSeq      uint64
	closed       bool
}

// OpenStreamCipher derives a per-stream S2CStream cipher bound to streamReqSeq.
func (s *Session) OpenStreamCipher(procedure string, streamReqSeq uint64) (*StreamCipher, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkActiveLocked(); err != nil {
		return nil, err
	}
	if sc, ok := s.streams[streamReqSeq]; ok {
		if sc.procedure != procedure {
			return nil, ErrAuthFailed
		}
		return sc, nil
	}
	if !s.isServer {
		expectedProc, ok := s.inFlight[streamReqSeq]
		if !ok || expectedProc != procedure {
			return nil, ErrInvalidReqSeq
		}
	}
	info := make([]byte, len("ivmesh-ctrl-s2c-stream-v1")+8)
	copy(info, "ivmesh-ctrl-s2c-stream-v1")
	binary.BigEndian.PutUint64(info[len("ivmesh-ctrl-s2c-stream-v1"):], streamReqSeq)
	key, iv, err := deriveKeyIV(s.suite, s.masterSecret, info)
	if err != nil {
		return nil, err
	}
	a, err := s.suite.NewAEAD(key)
	if err != nil {
		clear(key)
		clear(iv)
		return nil, err
	}
	sc := &StreamCipher{
		parent:       s,
		parentClosed: &s.closedFlag,
		expiresAt:    s.createdAt.Add(MaxSessionDuration),
		sessionID:    s.sessionID,
		streamReqSeq: streamReqSeq,
		procedure:    procedure,
		suite:        s.suite,
		aead:         a,
		key:          key,
		iv:           iv,
	}
	s.streams[streamReqSeq] = sc
	// Mark client inFlight entry consumed when stream is promoted.
	delete(s.inFlight, streamReqSeq)
	return sc, nil
}

func (s *Session) removeStream(streamReqSeq uint64, sc *StreamCipher) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.streams[streamReqSeq]; ok && cur == sc {
		delete(s.streams, streamReqSeq)
	}
}

// Seal encrypts the next monotonic S2CStream message.
func (sc *StreamCipher) Seal(plaintext []byte) (EncryptedFrame, error) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if sc.closed || (sc.parentClosed != nil && sc.parentClosed.Load()) {
		return EncryptedFrame{}, ErrSessionClosed
	}
	if !sc.expiresAt.IsZero() && !time.Now().Before(sc.expiresAt) {
		return EncryptedFrame{}, ErrControlSessionExpired
	}
	seq := sc.nextSeq
	if seq >= MaxSessionFrames {
		return EncryptedFrame{}, ErrControlSessionExpired
	}
	sc.nextSeq++
	aad := buildAAD(sc.sessionID, DirectionS2CStream, seq, sc.streamReqSeq, sc.procedure)
	ct, err := sealWithNonce(sc.aead, sc.iv, seq, plaintext, aad)
	if err != nil {
		return EncryptedFrame{}, err
	}
	return EncryptedFrame{SessionID: sc.sessionID, Seq: seq, Ciphertext: ct}, nil
}

// Open decrypts the next strictly monotonic S2CStream message (0, 1, 2, ...).
func (sc *StreamCipher) Open(frame EncryptedFrame) ([]byte, error) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if sc.closed || (sc.parentClosed != nil && sc.parentClosed.Load()) {
		return nil, ErrSessionClosed
	}
	if !sc.expiresAt.IsZero() && !time.Now().Before(sc.expiresAt) {
		return nil, ErrControlSessionExpired
	}
	if sc.nextSeq >= MaxSessionFrames {
		return nil, ErrControlSessionExpired
	}
	if frame.SessionID != sc.sessionID {
		return nil, ErrInvalidSessionID
	}
	if frame.Seq != sc.nextSeq {
		return nil, ErrStreamSequence
	}
	aad := buildAAD(sc.sessionID, DirectionS2CStream, frame.Seq, sc.streamReqSeq, sc.procedure)
	pt, err := openWithNonce(sc.aead, sc.iv, frame.Seq, frame.Ciphertext, aad)
	if err != nil {
		return nil, ErrAuthFailed
	}
	sc.nextSeq++
	return pt, nil
}

func (sc *StreamCipher) closeWithoutDetach() {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	sc.closed = true
	clear(sc.key)
	clear(sc.iv)
	sc.aead = nil
}

// Close explicitly zeroes the stream key and IV and detaches it from the parent session.
func (sc *StreamCipher) Close() {
	sc.closeWithoutDetach()
	if sc.parent != nil {
		sc.parent.removeStream(sc.streamReqSeq, sc)
	}
}

// Close explicitly zeroes all session keys, IVs, master secret, and child streams.
func (s *Session) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.closedFlag.Store(true)
	clear(s.masterSecret)
	clear(s.c2sKey)
	clear(s.c2sIV)
	clear(s.s2cUnaryKey)
	clear(s.s2cUnaryIV)
	s.c2sAEAD = nil
	s.s2cUnaryAEAD = nil
	s.c2sWin.Reset()
	streams := make([]*StreamCipher, 0, len(s.streams))
	for k, sc := range s.streams {
		streams = append(streams, sc)
		delete(s.streams, k)
	}
	clear(s.inFlight)
	s.mu.Unlock()

	for _, sc := range streams {
		sc.closeWithoutDetach()
	}
}
