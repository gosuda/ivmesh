// Package psk implements canonical PairID encoding, PSKMeta (2-value enum),
// the 512-byte PSK commit-then-reveal pairing protocol with SAS derivation,
// psk_fingerprint calculation, and crash-safe 2-slot ratchetPsk state.
package psk

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
)

const (
	// PSKSize is 512 bytes (4096 bits).
	PSKSize = 512
	// RandSize is the per-peer pairing entropy size (512 bytes).
	RandSize = 512
	// CommitmentSize is the SHA-512 commitment size (64 bytes).
	CommitmentSize = 64
	// FingerprintSize is the truncated HMAC-SHA512 fingerprint size (16 bytes).
	FingerprintSize = 16
	// SASSize is the derived Short Authentication String digest size (32 bytes).
	SASSize = 32
	// PSKMetaSize is the fixed canonical wire size: mode[1] || epoch[8 BE] || fingerprint[16].
	PSKMetaSize = 25
	// NodeIDSize is 16 bytes.
	NodeIDSize = 16

	// ModeNone indicates no persisted PSK for PairID.
	ModeNone uint8 = 0x00
	// ModeRequired indicates a persisted PSK is required for PairID.
	ModeRequired uint8 = 0x01
)

var (
	// ErrInvalidMode indicates an unknown PSKMeta mode byte (fail-closed).
	ErrInvalidMode = errors.New("psk: invalid mode byte")
	// ErrInvalidSize indicates a wrong-length PSK, commitment, or metadata buffer.
	ErrInvalidSize = errors.New("psk: invalid buffer size")
	// ErrPSKRequired indicates one peer has a persisted PSK while the other sent ModeNone.
	ErrPSKRequired = errors.New("psk: peer PSK required")
	// ErrPSKMismatch indicates PSK epoch or fingerprint mismatch.
	ErrPSKMismatch = errors.New("psk: fingerprint or epoch mismatch")
	// ErrCommitmentMismatch indicates a revealed random value did not match its commitment.
	ErrCommitmentMismatch = errors.New("psk: commitment mismatch")
	// ErrRatchetBlocked indicates advancing e+1 -> e+2 is blocked while prevPSK is populated.
	ErrRatchetBlocked = errors.New("psk: ratchet blocked while previous epoch slot is still active")
	// ErrInvalidEpoch indicates an unexpected ratchet epoch transition.
	ErrInvalidEpoch = errors.New("psk: invalid epoch")
	// ErrEpochOverflow indicates the PSK ratchet epoch reached math.MaxUint64.
	ErrEpochOverflow = errors.New("psk: ratchet epoch overflow")
)

// PairID returns the canonical scope identifier:
// len32(MeshID) || MeshID || A[16] || B[16], where A = min(idA, idB) and B = max(idA, idB).
func PairID(meshID string, idA, idB [NodeIDSize]byte) []byte {
	a, b := idA, idB
	if bytes.Compare(b[:], a[:]) < 0 {
		a, b = b, a
	}
	out := make([]byte, 4+len(meshID)+2*NodeIDSize)
	binary.BigEndian.PutUint32(out[:4], uint32(len(meshID)))
	copy(out[4:], meshID)
	copy(out[4+len(meshID):], a[:])
	copy(out[4+len(meshID)+NodeIDSize:], b[:])
	return out
}

// Meta is the canonical 25-byte handshake PSK descriptor.
type Meta struct {
	Mode        uint8
	Epoch       uint64
	Fingerprint [FingerprintSize]byte
}

// NoneMeta returns the canonical ModeNone descriptor (epoch=0, fingerprint=0x00*16).
func NoneMeta() Meta {
	return Meta{Mode: ModeNone}
}

// ComputeFingerprint computes Trunc16(HMAC-SHA512(psk, "ivmesh-psk-fp-v1" || pairID || u64BE(epoch))).
func ComputeFingerprint(secret, pairID []byte, epoch uint64) ([FingerprintSize]byte, error) {
	var fp [FingerprintSize]byte
	if len(secret) != PSKSize {
		return fp, fmt.Errorf("%w: got %d, want %d", ErrInvalidSize, len(secret), PSKSize)
	}
	mac := hmac.New(sha512.New, secret)
	mac.Write([]byte("ivmesh-psk-fp-v1"))
	mac.Write(pairID)
	var ep [8]byte
	binary.BigEndian.PutUint64(ep[:], epoch)
	mac.Write(ep[:])
	sum := mac.Sum(nil)
	copy(fp[:], sum[:FingerprintSize])
	clear(sum)
	return fp, nil
}

// RequiredMeta builds a ModeRequired Meta with its computed fingerprint.
func RequiredMeta(secret, pairID []byte, epoch uint64) (Meta, error) {
	fp, err := ComputeFingerprint(secret, pairID, epoch)
	if err != nil {
		return Meta{}, err
	}
	return Meta{Mode: ModeRequired, Epoch: epoch, Fingerprint: fp}, nil
}

// Marshal encodes Meta into exactly 25 bytes.
func (m Meta) Marshal() ([PSKMetaSize]byte, error) {
	var out [PSKMetaSize]byte
	if m.Mode != ModeNone && m.Mode != ModeRequired {
		return out, fmt.Errorf("%w: 0x%02x", ErrInvalidMode, m.Mode)
	}
	if m.Mode == ModeNone {
		if m.Epoch != 0 || m.Fingerprint != ([FingerprintSize]byte{}) {
			return out, ErrPSKMismatch
		}
	}
	out[0] = m.Mode
	binary.BigEndian.PutUint64(out[1:9], m.Epoch)
	copy(out[9:25], m.Fingerprint[:])
	return out, nil
}

// UnmarshalMeta decodes and strictly validates the 25-byte canonical PSKMeta.
func UnmarshalMeta(b []byte) (Meta, error) {
	if len(b) != PSKMetaSize {
		return Meta{}, fmt.Errorf("%w: meta len %d != %d", ErrInvalidSize, len(b), PSKMetaSize)
	}
	mode := b[0]
	if mode != ModeNone && mode != ModeRequired {
		return Meta{}, fmt.Errorf("%w: 0x%02x", ErrInvalidMode, mode)
	}
	m := Meta{
		Mode:  mode,
		Epoch: binary.BigEndian.Uint64(b[1:9]),
	}
	copy(m.Fingerprint[:], b[9:25])
	if mode == ModeNone && (m.Epoch != 0 || m.Fingerprint != ([FingerprintSize]byte{})) {
		return Meta{}, ErrPSKMismatch
	}
	return m, nil
}

// Commit-then-reveal 512-byte pairing protocol.

// GenerateRandom draws 512 bytes of CSPRNG pairing entropy.
func GenerateRandom(rand io.Reader) ([RandSize]byte, error) {
	var r [RandSize]byte
	_, err := io.ReadFull(rand, r[:])
	return r, err
}

// Commit computes SHA-512("ivmesh-pair-commit-v1" || PairID || SenderNodeID[16] || len32(ephemPub) || rand).
func Commit(pairID []byte, senderNodeID [NodeIDSize]byte, ephemPub, randVal []byte) ([CommitmentSize]byte, error) {
	var out [CommitmentSize]byte
	if len(randVal) != RandSize {
		return out, fmt.Errorf("%w: rand len %d != %d", ErrInvalidSize, len(randVal), RandSize)
	}
	h := sha512.New()
	h.Write([]byte("ivmesh-pair-commit-v1"))
	h.Write(pairID)
	h.Write(senderNodeID[:])
	writeLen32(h, ephemPub)
	h.Write(randVal)
	h.Sum(out[:0])
	return out, nil
}

// VerifyCommit verifies revealed randVal against expected commitment in constant time.
func VerifyCommit(expected [CommitmentSize]byte, pairID []byte, senderNodeID [NodeIDSize]byte, ephemPub, randVal []byte) error {
	got, err := Commit(pairID, senderNodeID, ephemPub, randVal)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(expected[:], got[:]) != 1 {
		return ErrCommitmentMismatch
	}
	return nil
}

// PairingTranscriptInput contains all fields committed in PairingTranscriptHash.
type PairingTranscriptInput struct {
	PairID       []byte
	IdentityPubA []byte
	IdentityPubB []byte
	EphemPubC    []byte
	EphemPubPQ   []byte
	CTClassical  []byte
	CTPQ         []byte
	CommA        [CommitmentSize]byte
	CommB        [CommitmentSize]byte
}

// TranscriptHash computes the canonical pairing transcript SHA-512 digest.
func TranscriptHash(in PairingTranscriptInput) [64]byte {
	h := sha512.New()
	h.Write([]byte("ivmesh-pair-transcript-v1"))
	h.Write(in.PairID)
	writeLen32(h, in.IdentityPubA)
	writeLen32(h, in.IdentityPubB)
	writeLen32(h, in.EphemPubC)
	writeLen32(h, in.EphemPubPQ)
	writeLen32(h, in.CTClassical)
	writeLen32(h, in.CTPQ)
	h.Write(in.CommA[:])
	h.Write(in.CommB[:])
	var out [64]byte
	h.Sum(out[:0])
	return out
}

// DeriveSASAndPSK derives the 32-byte SAS digest and 512-byte PSK from the
// pairing transcript hash and both revealed 512-byte random values.
func DeriveSASAndPSK(pairID []byte, transcriptHash [64]byte, randA, randB []byte) (sas [SASSize]byte, secret [PSKSize]byte, err error) {
	if len(randA) != RandSize || len(randB) != RandSize {
		return sas, secret, ErrInvalidSize
	}
	ikm := make([]byte, 2*RandSize)
	copy(ikm, randA)
	copy(ikm[RandSize:], randB)
	defer clear(ikm)

	prk, err := hkdf.Extract(sha512.New, ikm, transcriptHash[:])
	if err != nil {
		return sas, secret, err
	}
	defer clear(prk)

	sasBytes, err := hkdf.Expand(sha512.New, prk, "ivmesh-pair-sas-v1"+string(pairID), SASSize)
	if err != nil {
		return sas, secret, err
	}
	copy(sas[:], sasBytes)
	clear(sasBytes)

	pskBytes, err := hkdf.Expand(sha512.New, prk, "ivmesh-psk-v1"+string(pairID), PSKSize)
	if err != nil {
		clear(sas[:])
		return sas, secret, err
	}
	copy(secret[:], pskBytes)
	clear(pskBytes)
	return sas, secret, nil
}

// Crash-safe 2-slot ratchetPsk state.

// DeriveNextEpoch computes:
// PSK(e+1) = HKDF-SHA512-Expand(HKDF-Extract(PairID, PSK(e)), "ivmesh-psk-ratchet-v1" || u64BE(e+1), 512).
func DeriveNextEpoch(pairID, currPSK []byte, nextEpoch uint64) ([PSKSize]byte, error) {
	var out [PSKSize]byte
	if len(currPSK) != PSKSize {
		return out, ErrInvalidSize
	}
	prk, err := hkdf.Extract(sha512.New, currPSK, pairID)
	if err != nil {
		return out, err
	}
	defer clear(prk)
	info := make([]byte, len("ivmesh-psk-ratchet-v1")+8)
	copy(info, "ivmesh-psk-ratchet-v1")
	binary.BigEndian.PutUint64(info[len("ivmesh-psk-ratchet-v1"):], nextEpoch)
	derived, err := hkdf.Expand(sha512.New, prk, string(info), PSKSize)
	if err != nil {
		return out, err
	}
	copy(out[:], derived)
	clear(derived)
	return out, nil
}

type pendingRatchet struct {
	epoch uint64
	psk   [PSKSize]byte
}

// RatchetSlot stores the crash-safe 2-slot (pskEpoch, currPSK, prevPSK) state
// for one PairID. Callers persist updates via KeyStore.
type RatchetSlot struct {
	mu         sync.Mutex
	Epoch      uint64
	CurrPSK    [PSKSize]byte
	HasPrev    bool
	PrevPSK    [PSKSize]byte
	tentative  bool
	pendingPSK [PSKSize]byte
	pendingEp  uint64
	nextToken  uint64
	pending    map[uint64]pendingRatchet
}

// NewRatchetSlot initializes a slot at epoch 0 (or initialEpoch) with no prevPSK.
func NewRatchetSlot(initialEpoch uint64, secret [PSKSize]byte) *RatchetSlot {
	return &RatchetSlot{
		Epoch:   initialEpoch,
		CurrPSK: secret,
	}
}

// Meta returns the canonical PSKMeta for the current slot epoch.
func (r *RatchetSlot) Meta(pairID []byte) (Meta, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return RequiredMeta(r.CurrPSK[:], pairID, r.Epoch)
}

// SnapshotMetaAndKey atomically returns the current PSKMeta and a copy of CurrPSK.
func (r *RatchetSlot) SnapshotMetaAndKey(pairID []byte) (Meta, [PSKSize]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	m, err := RequiredMeta(r.CurrPSK[:], pairID, r.Epoch)
	if err != nil {
		var zero [PSKSize]byte
		return Meta{}, zero, err
	}
	return m, r.CurrPSK, nil
}

// Advance moves the slot from epoch e to e+1, keeping PSK(e) in PrevPSK until
// ConfirmCurr is called. Refuses to advance while PrevPSK is still populated.
func (r *RatchetSlot) Advance(pairID []byte) (uint64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.HasPrev {
		return r.Epoch, ErrRatchetBlocked
	}
	if r.Epoch == math.MaxUint64 {
		return r.Epoch, ErrEpochOverflow
	}
	nextEpoch := r.Epoch + 1
	nextPSK, err := DeriveNextEpoch(pairID, r.CurrPSK[:], nextEpoch)
	if err != nil {
		return r.Epoch, err
	}
	r.PrevPSK = r.CurrPSK
	r.HasPrev = true
	r.CurrPSK = nextPSK
	r.Epoch = nextEpoch
	return r.Epoch, nil
}

// ResolveForPeer matches an incoming peer PSKMeta against currPSK, prevPSK (if set),
// or a tentative +1 step-forward (verified against peerMeta.Fingerprint).
// Returns (matchedPSK, isTentative, err). When isTentative is true, call
// CommitTentative only on HandshakeCommit.
func (r *RatchetSlot) ResolveForPeer(pairID []byte, peerMeta Meta) ([PSKSize]byte, bool, error) {
	matched, token, err := r.ResolveForPeerToken(pairID, peerMeta)
	return matched, token != 0, err
}

func verifyPSKFingerprint(secret *[PSKSize]byte, pairID []byte, epoch uint64, want [FingerprintSize]byte) error {
	fp, err := ComputeFingerprint(secret[:], pairID, epoch)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(fp[:], want[:]) != 1 {
		return ErrPSKMismatch
	}
	return nil
}

func (r *RatchetSlot) resolveTentativeNextLocked(pairID []byte, peerMeta Meta) ([PSKSize]byte, uint64, error) {
	var zero [PSKSize]byte
	// Refuse tentative advance if prevPSK is still populated (|epochA - epochB| <= 1 invariant).
	if r.HasPrev {
		return zero, 0, ErrRatchetBlocked
	}
	cand, err := DeriveNextEpoch(pairID, r.CurrPSK[:], peerMeta.Epoch)
	if err != nil {
		return zero, 0, err
	}
	if err := verifyPSKFingerprint(&cand, pairID, peerMeta.Epoch, peerMeta.Fingerprint); err != nil {
		clear(cand[:])
		return zero, 0, err
	}
	if r.pending == nil {
		r.pending = make(map[uint64]pendingRatchet)
	}
	r.nextToken++
	tok := r.nextToken
	r.pending[tok] = pendingRatchet{epoch: peerMeta.Epoch, psk: cand}
	r.tentative = true
	r.pendingPSK = cand
	r.pendingEp = peerMeta.Epoch
	return cand, tok, nil
}

// ResolveForPeerToken matches an incoming peer PSKMeta and returns an opaque
// per-handshake tentative token (0 if not tentative) for CommitTentativeToken / AbortTentativeToken.
func (r *RatchetSlot) ResolveForPeerToken(pairID []byte, peerMeta Meta) ([PSKSize]byte, uint64, error) {
	var zero [PSKSize]byte
	if peerMeta.Mode != ModeRequired {
		return zero, 0, ErrPSKRequired
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if peerMeta.Epoch == r.Epoch {
		if err := verifyPSKFingerprint(&r.CurrPSK, pairID, r.Epoch, peerMeta.Fingerprint); err != nil {
			return zero, 0, err
		}
		return r.CurrPSK, 0, nil
	}

	if r.Epoch > 0 && peerMeta.Epoch == r.Epoch-1 {
		if !r.HasPrev {
			return zero, 0, ErrPSKMismatch
		}
		if err := verifyPSKFingerprint(&r.PrevPSK, pairID, r.Epoch-1, peerMeta.Fingerprint); err != nil {
			return zero, 0, err
		}
		return r.PrevPSK, 0, nil
	}

	if r.Epoch < math.MaxUint64 && peerMeta.Epoch == r.Epoch+1 {
		return r.resolveTentativeNextLocked(pairID, peerMeta)
	}

	return zero, 0, ErrPSKMismatch
}

// CommitTentative promotes a previously verified tentative +1 step on HandshakeCommit.
func (r *RatchetSlot) CommitTentative() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.tentative {
		return
	}
	if r.Epoch < r.pendingEp && !r.HasPrev {
		r.PrevPSK = r.CurrPSK
		r.HasPrev = true
		r.CurrPSK = r.pendingPSK
		r.Epoch = r.pendingEp
	}
	r.clearAllPendingLocked()
}

// CommitTentativeToken promotes the tentative +1 step identified by token.
func (r *RatchetSlot) CommitTentativeToken(token uint64) {
	if token == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	step, ok := r.pending[token]
	if !ok {
		return
	}
	delete(r.pending, token)
	if r.Epoch < step.epoch && !r.HasPrev {
		r.PrevPSK = r.CurrPSK
		r.HasPrev = true
		r.CurrPSK = step.psk
		r.Epoch = step.epoch
	}
	clear(step.psk[:])
	for k, p := range r.pending {
		if p.epoch <= r.Epoch {
			clear(p.psk[:])
			delete(r.pending, k)
		}
	}
	if len(r.pending) == 0 {
		r.tentative = false
		clear(r.pendingPSK[:])
		r.pendingEp = 0
	}
}

// AbortTentative discards any unconfirmed tentative +1 derivation.
func (r *RatchetSlot) AbortTentative() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.clearAllPendingLocked()
}

// AbortTentativeToken discards only the tentative derivation identified by token.
func (r *RatchetSlot) AbortTentativeToken(token uint64) {
	if token == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if step, ok := r.pending[token]; ok {
		clear(step.psk[:])
		delete(r.pending, token)
	}
	if len(r.pending) == 0 {
		r.tentative = false
		clear(r.pendingPSK[:])
		r.pendingEp = 0
	}
}

func (r *RatchetSlot) clearAllPendingLocked() {
	for k, p := range r.pending {
		clear(p.psk[:])
		delete(r.pending, k)
	}
	r.tentative = false
	clear(r.pendingPSK[:])
	r.pendingEp = 0
}

// ConfirmCurr wipes prevPSK after receiving an authenticated packet or RekeyCommit under currPSK.
func (r *RatchetSlot) ConfirmCurr() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.HasPrev {
		clear(r.PrevPSK[:])
		r.HasPrev = false
	}
}

// Clear wipes all secret key material in the slot.
func (r *RatchetSlot) Clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	clear(r.CurrPSK[:])
	clear(r.PrevPSK[:])
	r.clearAllPendingLocked()
	r.HasPrev = false
}

func writeLen32(w io.Writer, b []byte) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
	_, _ = w.Write(lenBuf[:])
	_, _ = w.Write(b)
}
