package pair

import (
	"context"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/crypto/aead"
	"gosuda.org/ivmesh/internal/crypto/kem"
	"gosuda.org/ivmesh/internal/crypto/psk"
	"gosuda.org/ivmesh/internal/crypto/sign"
)

const (
	maxPairFrameBytes = 256 << 10
	pairTimeout       = 60 * time.Second
)

var (
	ErrPeerRejectedSAS     = errors.New("pair: peer rejected SAS confirmation")
	ErrLocalRejectedSAS    = errors.New("pair: local operator rejected SAS confirmation")
	ErrSignatureVerifyFail = errors.New("pair: peer identity signature verification failed")
	ErrInvalidIdentity     = errors.New("pair: invalid node identity or mesh mismatch")
	ErrSASDigestMismatch   = errors.New("pair: SAS digest mismatch")
)

// Identity holds a local node's cryptographic identity for LAN PSK pairing.
type Identity struct {
	MeshID      string
	NodeID      [psk.NodeIDSize]byte
	KEMSuiteID  uint16 // defaults to kem.SuiteP521MLKEM1024
	SignSuiteID uint16 // defaults to sign.SuiteMLDSA87Ed448
	SignPubKey  []byte
	SignPrivKey []byte
}

// SASInfo exposes operator-verifiable Short Authentication String representations
// (>= 32 bits entropy: 4 words, 8 hex chars, and full 256-bit QR digest).
type SASInfo struct {
	Digest   [psk.SASSize]byte
	Hex8     string
	Words4   string
	QRDigest string
}

// Result contains the confirmed 512-byte PSK, PairID, peer NodeID, and SAS info.
// Callers must persist PSK in KeyStore and call Wipe() when done.
type Result struct {
	PairID     []byte
	PeerNodeID [psk.NodeIDSize]byte
	PeerPubKey []byte
	SAS        SASInfo
	PSK        [psk.PSKSize]byte
}

// Wipe zeroes the derived 512-byte PSK in memory.
func (r *Result) Wipe() {
	clear(r.PSK[:])
}

// ConfirmFunc prompts the operator to confirm the SAS match before persisting the PSK.
type ConfirmFunc func(ctx context.Context, peerNodeID [psk.NodeIDSize]byte, sas SASInfo) (bool, error)

// PeerVerifier optionally validates that a remote peer's (NodeID, IdentityPubKey) is
// known/authorized in the mesh before accepting a pairing exchange.
type PeerVerifier func(meshID string, peerNodeID [psk.NodeIDSize]byte, signSuiteID uint16, pubKey []byte) error

// FormatSAS computes human-verifiable 4-word, 8-hex-char, and 256-bit QR digest strings
// from the 32-byte HKDF-derived SAS digest.
func FormatSAS(digest [psk.SASSize]byte) SASInfo {
	hex8 := strings.ToUpper(hex.EncodeToString(digest[:4]))
	words := [4]string{
		sasWordList[digest[0]],
		sasWordList[digest[1]],
		sasWordList[digest[2]],
		sasWordList[digest[3]],
	}
	return SASInfo{
		Digest:   digest,
		Hex8:     hex8,
		Words4:   strings.Join(words[:], "-"),
		QRDigest: hex.EncodeToString(digest[:]),
	}
}

// RunInitiator performs the initiator side of `ivmesh pair --lan` over conn
// (dialed via mDNS discovery or explicit `--addr host:port`).
func RunInitiator(ctx context.Context, conn net.Conn, id Identity, confirm ConfirmFunc, verifyPeer PeerVerifier) (*Result, error) {
	if confirm == nil {
		return nil, fmt.Errorf("pair: ConfirmFunc is required")
	}
	if err := applyDeadline(ctx, conn); err != nil {
		return nil, err
	}
	kemSuite, signSuite, err := resolveSuites(id)
	if err != nil {
		return nil, err
	}

	ephemKP, err := kemSuite.GenerateKeySplit(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("pair: kem keygen: %w", err)
	}
	defer ephemKP.Clear()

	randI, err := psk.GenerateRandom(rand.Reader)
	if err != nil {
		return nil, err
	}
	defer clear(randI[:])

	// Bind commitment to ephemeral public key + local MeshID/NodeID.
	// Note: because initiator may not know responder NodeID until PskPairResp arrives
	// on an explicit --addr dial, we bind the preliminary commitment to local scope
	// and re-verify full PairID commitment in transcript + reveal!
	ephemCombined := concatBytes(ephemKP.PubClassical, ephemKP.PubPQ)
	initScope := psk.PairID(id.MeshID, id.NodeID, id.NodeID)
	commI, err := psk.Commit(initScope, id.NodeID, ephemCombined, randI[:])
	if err != nil {
		return nil, err
	}

	initMsg := &v1alpha1.PskPairInit{
		MeshId:              id.MeshID,
		SenderNodeId:        id.NodeID[:],
		KemSuiteId:          uint32(kemSuite.ID()),
		IdentitySignSuiteId: uint32(signSuite.ID()),
		IdentityPubKey:      id.SignPubKey,
		EphemPubClassical:   ephemKP.PubClassical,
		EphemPubPq:          ephemKP.PubPQ,
		Commitment:          commI[:],
	}
	initSig, err := signSuite.Sign(rand.Reader, id.SignPrivKey, pairInitSignInput(initMsg))
	if err != nil {
		return nil, fmt.Errorf("pair: sign init: %w", err)
	}
	initMsg.Signature = initSig

	if err := writeProtoFrame(conn, initMsg); err != nil {
		return nil, fmt.Errorf("pair: write init: %w", err)
	}

	// Flight 2: receive PskPairResp.
	respMsg := &v1alpha1.PskPairResp{}
	if err := readProtoFrame(conn, respMsg); err != nil {
		return nil, fmt.Errorf("pair: read resp: %w", err)
	}
	if len(respMsg.ResponderNodeId) != psk.NodeIDSize || len(respMsg.Commitment) != psk.CommitmentSize {
		return nil, ErrInvalidIdentity
	}
	var peerNodeID [psk.NodeIDSize]byte
	copy(peerNodeID[:], respMsg.ResponderNodeId)
	if peerNodeID == id.NodeID {
		return nil, fmt.Errorf("%w: cannot pair with self", ErrInvalidIdentity)
	}

	peerSignSuite, err := sign.Lookup(uint16(respMsg.IdentitySignSuiteId))
	if err != nil {
		return nil, err
	}
	if verifyPeer != nil {
		if err := verifyPeer(id.MeshID, peerNodeID, uint16(respMsg.IdentitySignSuiteId), respMsg.IdentityPubKey); err != nil {
			return nil, err
		}
	}
	if !peerSignSuite.Verify(respMsg.IdentityPubKey, pairRespSignInput(initMsg, respMsg), respMsg.Signature) {
		return nil, ErrSignatureVerifyFail
	}

	// Decapsulate Cat-5 ephemeral shared secrets to protect Reveal and Confirm flights.
	ssC, ssPQ, err := kemSuite.DecapsulateSplit(ephemKP.PrivClassical, ephemKP.PrivPQ, respMsg.CiphertextClassical, respMsg.CiphertextPq)
	if err != nil {
		return nil, fmt.Errorf("pair: kem decap: %w", err)
	}
	defer clear(ssC)
	defer clear(ssPQ)

	pairID := psk.PairID(id.MeshID, id.NodeID, peerNodeID)
	var commR [psk.CommitmentSize]byte
	copy(commR[:], respMsg.Commitment)

	txCipher, rxCipher, th, err := deriveChannelAndTranscript(pairID, true, id.NodeID, peerNodeID,
		id.SignPubKey, respMsg.IdentityPubKey, ephemKP.PubClassical, ephemKP.PubPQ,
		respMsg.CiphertextClassical, respMsg.CiphertextPq, commI, commR, ssC, ssPQ)
	if err != nil {
		return nil, err
	}

	// Flight 3: reveal randI over authenticated ephemeral Cat-5 AEAD channel (only AFTER both commitments arrived).
	revealI := &v1alpha1.PskPairReveal{
		SenderNodeId: id.NodeID[:],
		RandomNonce:  randI[:],
	}
	if err := writeEncryptedFrame(conn, txCipher, 1, revealI); err != nil {
		return nil, fmt.Errorf("pair: send reveal: %w", err)
	}

	revealR := &v1alpha1.PskPairReveal{}
	if err := readEncryptedFrame(conn, rxCipher, 1, revealR); err != nil {
		return nil, fmt.Errorf("pair: read peer reveal: %w", err)
	}
	if len(revealR.RandomNonce) != psk.RandSize {
		return nil, psk.ErrInvalidSize
	}
	defer clear(revealR.RandomNonce)

	// Verify responder commitment matches revealed 512-byte random entropy!
	ctCombined := concatBytes(respMsg.CiphertextClassical, respMsg.CiphertextPq)
	if err := psk.VerifyCommit(commR, pairID, peerNodeID, ctCombined, revealR.RandomNonce); err != nil {
		return nil, err
	}

	// Canonical randA / randB ordering by min/max NodeID so both sides derive identical SAS & PSK.
	randA, randB := orderByNodeID(id.NodeID, peerNodeID, randI[:], revealR.RandomNonce)
	sasDigest, derivedPSK, err := psk.DeriveSASAndPSK(pairID, th, randA, randB)
	if err != nil {
		return nil, err
	}
	sasInfo := FormatSAS(sasDigest)

	// Operator SAS confirmation BEFORE persisting PSK.
	accepted, err := confirm(ctx, peerNodeID, sasInfo)
	confirmMsg := &v1alpha1.PskPairConfirm{
		SenderNodeId: id.NodeID[:],
		Accepted:     err == nil && accepted,
		SasDigest:    sasDigest[:],
	}
	_ = writeEncryptedFrame(conn, txCipher, 2, confirmMsg)
	if err != nil {
		clear(derivedPSK[:])
		return nil, err
	}
	if !accepted {
		clear(derivedPSK[:])
		return nil, ErrLocalRejectedSAS
	}

	peerConfirm := &v1alpha1.PskPairConfirm{}
	if err := readEncryptedFrame(conn, rxCipher, 2, peerConfirm); err != nil {
		clear(derivedPSK[:])
		return nil, fmt.Errorf("pair: read peer confirm: %w", err)
	}
	if !peerConfirm.Accepted {
		clear(derivedPSK[:])
		return nil, ErrPeerRejectedSAS
	}
	if subtle.ConstantTimeCompare(peerConfirm.SasDigest, sasDigest[:]) != 1 {
		clear(derivedPSK[:])
		return nil, ErrSASDigestMismatch
	}

	return &Result{
		PairID:     pairID,
		PeerNodeID: peerNodeID,
		PeerPubKey: append([]byte(nil), respMsg.IdentityPubKey...),
		SAS:        sasInfo,
		PSK:        derivedPSK,
	}, nil
}

// RunResponder performs the responder side of `ivmesh pair --lan` on an accepted conn.
func RunResponder(ctx context.Context, conn net.Conn, id Identity, confirm ConfirmFunc, verifyPeer PeerVerifier) (*Result, error) {
	if confirm == nil {
		return nil, fmt.Errorf("pair: ConfirmFunc is required")
	}
	if err := applyDeadline(ctx, conn); err != nil {
		return nil, err
	}
	_, signSuite, err := resolveSuites(id)
	if err != nil {
		return nil, err
	}

	// Flight 1: receive PskPairInit.
	initMsg := &v1alpha1.PskPairInit{}
	if err := readProtoFrame(conn, initMsg); err != nil {
		return nil, fmt.Errorf("pair: read init: %w", err)
	}
	if initMsg.MeshId != id.MeshID || len(initMsg.SenderNodeId) != psk.NodeIDSize || len(initMsg.Commitment) != psk.CommitmentSize {
		return nil, ErrInvalidIdentity
	}
	var peerNodeID [psk.NodeIDSize]byte
	copy(peerNodeID[:], initMsg.SenderNodeId)
	if peerNodeID == id.NodeID {
		return nil, fmt.Errorf("%w: cannot pair with self", ErrInvalidIdentity)
	}

	kemSuite, err := kem.Lookup(uint16(initMsg.KemSuiteId), false)
	if err != nil {
		return nil, err
	}
	peerSignSuite, err := sign.Lookup(uint16(initMsg.IdentitySignSuiteId))
	if err != nil {
		return nil, err
	}
	if verifyPeer != nil {
		if err := verifyPeer(id.MeshID, peerNodeID, uint16(initMsg.IdentitySignSuiteId), initMsg.IdentityPubKey); err != nil {
			return nil, err
		}
	}
	if !peerSignSuite.Verify(initMsg.IdentityPubKey, pairInitSignInput(initMsg), initMsg.Signature) {
		return nil, ErrSignatureVerifyFail
	}

	encap, err := kemSuite.EncapsulateSplit(rand.Reader, initMsg.EphemPubClassical, initMsg.EphemPubPq)
	if err != nil {
		return nil, fmt.Errorf("pair: kem encap: %w", err)
	}
	defer encap.Clear()

	randR, err := psk.GenerateRandom(rand.Reader)
	if err != nil {
		return nil, err
	}
	defer clear(randR[:])

	pairID := psk.PairID(id.MeshID, id.NodeID, peerNodeID)
	ctCombined := concatBytes(encap.CTClassical, encap.CTPQ)
	commR, err := psk.Commit(pairID, id.NodeID, ctCombined, randR[:])
	if err != nil {
		return nil, err
	}

	respMsg := &v1alpha1.PskPairResp{
		ResponderNodeId:     id.NodeID[:],
		IdentitySignSuiteId: uint32(signSuite.ID()),
		IdentityPubKey:      id.SignPubKey,
		CiphertextClassical: encap.CTClassical,
		CiphertextPq:        encap.CTPQ,
		Commitment:          commR[:],
	}
	respSig, err := signSuite.Sign(rand.Reader, id.SignPrivKey, pairRespSignInput(initMsg, respMsg))
	if err != nil {
		return nil, fmt.Errorf("pair: sign resp: %w", err)
	}
	respMsg.Signature = respSig

	if err := writeProtoFrame(conn, respMsg); err != nil {
		return nil, fmt.Errorf("pair: write resp: %w", err)
	}

	var commI [psk.CommitmentSize]byte
	copy(commI[:], initMsg.Commitment)

	txCipher, rxCipher, th, err := deriveChannelAndTranscript(pairID, false, peerNodeID, id.NodeID,
		initMsg.IdentityPubKey, id.SignPubKey, initMsg.EphemPubClassical, initMsg.EphemPubPq,
		encap.CTClassical, encap.CTPQ, commI, commR, encap.SSClassical, encap.SSPQ)
	if err != nil {
		return nil, err
	}

	// Flight 3: read initiator reveal, verify initiator commitment, then send responder reveal.
	revealI := &v1alpha1.PskPairReveal{}
	if err := readEncryptedFrame(conn, rxCipher, 1, revealI); err != nil {
		return nil, fmt.Errorf("pair: read init reveal: %w", err)
	}
	if len(revealI.RandomNonce) != psk.RandSize {
		return nil, psk.ErrInvalidSize
	}
	defer clear(revealI.RandomNonce)

	initScope := psk.PairID(id.MeshID, peerNodeID, peerNodeID)
	ephemCombined := concatBytes(initMsg.EphemPubClassical, initMsg.EphemPubPq)
	if err := psk.VerifyCommit(commI, initScope, peerNodeID, ephemCombined, revealI.RandomNonce); err != nil {
		return nil, err
	}

	revealR := &v1alpha1.PskPairReveal{
		SenderNodeId: id.NodeID[:],
		RandomNonce:  randR[:],
	}
	if err := writeEncryptedFrame(conn, txCipher, 1, revealR); err != nil {
		return nil, fmt.Errorf("pair: send resp reveal: %w", err)
	}

	randA, randB := orderByNodeID(peerNodeID, id.NodeID, revealI.RandomNonce, randR[:])
	sasDigest, derivedPSK, err := psk.DeriveSASAndPSK(pairID, th, randA, randB)
	if err != nil {
		return nil, err
	}
	sasInfo := FormatSAS(sasDigest)

	accepted, err := confirm(ctx, peerNodeID, sasInfo)

	// Read initiator confirm first (alternating half-duplex turns avoid unbuffered pipe deadlocks).
	peerConfirm := &v1alpha1.PskPairConfirm{}
	readErr := readEncryptedFrame(conn, rxCipher, 2, peerConfirm)

	confirmMsg := &v1alpha1.PskPairConfirm{
		SenderNodeId: id.NodeID[:],
		Accepted:     err == nil && accepted,
		SasDigest:    sasDigest[:],
	}
	_ = writeEncryptedFrame(conn, txCipher, 2, confirmMsg)
	if err != nil {
		clear(derivedPSK[:])
		return nil, err
	}
	if !accepted {
		clear(derivedPSK[:])
		return nil, ErrLocalRejectedSAS
	}
	if readErr != nil {
		clear(derivedPSK[:])
		return nil, fmt.Errorf("pair: read init confirm: %w", readErr)
	}
	if !peerConfirm.Accepted {
		clear(derivedPSK[:])
		return nil, ErrPeerRejectedSAS
	}
	if subtle.ConstantTimeCompare(peerConfirm.SasDigest, sasDigest[:]) != 1 {
		clear(derivedPSK[:])
		return nil, ErrSASDigestMismatch
	}

	return &Result{
		PairID:     pairID,
		PeerNodeID: peerNodeID,
		PeerPubKey: append([]byte(nil), initMsg.IdentityPubKey...),
		SAS:        sasInfo,
		PSK:        derivedPSK,
	}, nil
}

func resolveSuites(id Identity) (kem.Suite, sign.Suite, error) {
	kemID := id.KEMSuiteID
	if kemID == 0 {
		kemID = kem.SuiteP521MLKEM1024
	}
	signID := id.SignSuiteID
	if signID == 0 {
		signID = sign.SuiteMLDSA87Ed448
	}
	ks, err := kem.Lookup(kemID, false)
	if err != nil {
		return nil, nil, err
	}
	ss, err := sign.Lookup(signID)
	if err != nil {
		return nil, nil, err
	}
	return ks, ss, nil
}

type channelCipher struct {
	aead cipher.AEAD
	iv   []byte
}

func deriveChannelAndTranscript(
	pairID []byte,
	isInitiator bool,
	initID, respID [psk.NodeIDSize]byte,
	initPub, respPub, ePubC, ePubPQ, ctC, ctPQ []byte,
	commI, commR [psk.CommitmentSize]byte,
	ssC, ssPQ []byte,
) (tx, rx *channelCipher, transcriptHash [64]byte, err error) {
	// Order A/B canonically by NodeID for PairingTranscriptInput.
	var pubA, pubB []byte
	var commA, commB [psk.CommitmentSize]byte
	if string(initID[:]) <= string(respID[:]) {
		pubA, pubB = initPub, respPub
		commA, commB = commI, commR
	} else {
		pubA, pubB = respPub, initPub
		commA, commB = commR, commI
	}
	transcriptHash = psk.TranscriptHash(psk.PairingTranscriptInput{
		PairID:       pairID,
		IdentityPubA: pubA,
		IdentityPubB: pubB,
		EphemPubC:    ePubC,
		EphemPubPQ:   ePubPQ,
		CTClassical:  ctC,
		CTPQ:         ctPQ,
		CommA:        commA,
		CommB:        commB,
	})

	// Chained HKDF-Extract over classical + PQ shared secrets for channel AEAD protection.
	ck1, err := hkdf.Extract(sha512.New, ssC, transcriptHash[:])
	if err != nil {
		return nil, nil, transcriptHash, err
	}
	defer clear(ck1)
	ck2, err := hkdf.Extract(sha512.New, ssPQ, ck1)
	if err != nil {
		return nil, nil, transcriptHash, err
	}
	defer clear(ck2)

	i2rMat, err := hkdf.Expand(sha512.New, ck2, "ivmesh-pair-chan-i2r-v1", 32+12)
	if err != nil {
		return nil, nil, transcriptHash, err
	}
	defer clear(i2rMat)
	r2iMat, err := hkdf.Expand(sha512.New, ck2, "ivmesh-pair-chan-r2i-v1", 32+12)
	if err != nil {
		return nil, nil, transcriptHash, err
	}
	defer clear(r2iMat)

	aeadSuite, err := aead.Lookup(aead.SuiteAES256GCM)
	if err != nil {
		return nil, nil, transcriptHash, err
	}
	cI2R, err := aeadSuite.NewAEAD(i2rMat[:32])
	if err != nil {
		return nil, nil, transcriptHash, err
	}
	cR2I, err := aeadSuite.NewAEAD(r2iMat[:32])
	if err != nil {
		return nil, nil, transcriptHash, err
	}

	chI2R := &channelCipher{aead: cI2R, iv: append([]byte(nil), i2rMat[32:]...)}
	chR2I := &channelCipher{aead: cR2I, iv: append([]byte(nil), r2iMat[32:]...)}
	if isInitiator {
		return chI2R, chR2I, transcriptHash, nil
	}
	return chR2I, chI2R, transcriptHash, nil
}

func pairInitSignInput(m *v1alpha1.PskPairInit) []byte {
	h := sha512.New()
	h.Write([]byte("ivmesh-pair-init-sig-v1"))
	writeLenPrefixed(h, []byte(m.MeshId))
	writeLenPrefixed(h, m.SenderNodeId)
	var u [8]byte
	binary.BigEndian.PutUint32(u[:4], m.KemSuiteId)
	binary.BigEndian.PutUint32(u[4:8], m.IdentitySignSuiteId)
	h.Write(u[:])
	writeLenPrefixed(h, m.IdentityPubKey)
	writeLenPrefixed(h, m.EphemPubClassical)
	writeLenPrefixed(h, m.EphemPubPq)
	writeLenPrefixed(h, m.Commitment)
	return h.Sum(nil)
}

func pairRespSignInput(initMsg *v1alpha1.PskPairInit, respMsg *v1alpha1.PskPairResp) []byte {
	h := sha512.New()
	h.Write([]byte("ivmesh-pair-resp-sig-v1"))
	h.Write(pairInitSignInput(initMsg))
	writeLenPrefixed(h, respMsg.ResponderNodeId)
	var u [4]byte
	binary.BigEndian.PutUint32(u[:], respMsg.IdentitySignSuiteId)
	h.Write(u[:])
	writeLenPrefixed(h, respMsg.IdentityPubKey)
	writeLenPrefixed(h, respMsg.CiphertextClassical)
	writeLenPrefixed(h, respMsg.CiphertextPq)
	writeLenPrefixed(h, respMsg.Commitment)
	return h.Sum(nil)
}

func orderByNodeID(id1, id2 [psk.NodeIDSize]byte, v1, v2 []byte) ([]byte, []byte) {
	if string(id1[:]) <= string(id2[:]) {
		return v1, v2
	}
	return v2, v1
}

func writeLenPrefixed(w io.Writer, b []byte) {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(b)))
	_, _ = w.Write(l[:])
	_, _ = w.Write(b)
}

func concatBytes(a, b []byte) []byte {
	out := make([]byte, len(a)+len(b))
	copy(out, a)
	copy(out[len(a):], b)
	return out
}

func writeProtoFrame(w io.Writer, msg v1alpha1.VTMessage) error {
	raw, err := msg.MarshalVT()
	if err != nil {
		return err
	}
	if len(raw) > maxPairFrameBytes {
		return fmt.Errorf("pair: frame too large (%d)", len(raw))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(raw)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(raw)
	return err
}

func readProtoFrame(r io.Reader, msg v1alpha1.VTMessage) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > maxPairFrameBytes {
		return fmt.Errorf("pair: invalid frame length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	return msg.UnmarshalVT(buf)
}

func writeEncryptedFrame(w io.Writer, ch *channelCipher, seq uint64, msg v1alpha1.VTMessage) error {
	pt, err := msg.MarshalVT()
	if err != nil {
		return err
	}
	defer clear(pt)
	var aad [8]byte
	binary.BigEndian.PutUint64(aad[:], seq)
	nonce := xorSeqNonce(ch.iv, seq)
	ct := ch.aead.Seal(nil, nonce, pt, aad[:])

	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(ct)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(ct)
	return err
}

func readEncryptedFrame(r io.Reader, ch *channelCipher, seq uint64, msg v1alpha1.VTMessage) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > maxPairFrameBytes {
		return fmt.Errorf("pair: invalid encrypted frame length %d", n)
	}
	ct := make([]byte, n)
	if _, err := io.ReadFull(r, ct); err != nil {
		return err
	}
	var aad [8]byte
	binary.BigEndian.PutUint64(aad[:], seq)
	nonce := xorSeqNonce(ch.iv, seq)
	pt, err := ch.aead.Open(nil, nonce, ct, aad[:])
	if err != nil {
		return fmt.Errorf("pair: decrypt frame: %w", err)
	}
	defer clear(pt)
	return msg.UnmarshalVT(pt)
}

func xorSeqNonce(iv []byte, seq uint64) []byte {
	nonce := append([]byte(nil), iv...)
	var seqLE [8]byte
	binary.LittleEndian.PutUint64(seqLE[:], seq)
	off := len(nonce) - 8
	for i := 0; i < 8; i++ {
		nonce[off+i] ^= seqLE[i]
	}
	return nonce
}

func applyDeadline(ctx context.Context, conn net.Conn) error {
	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(pairTimeout)
	}
	return conn.SetDeadline(dl)
}

// 256-entry deterministic phonetic word list for 32-bit 4-word SAS display.
var sasWordList = [256]string{
	"acorn", "agate", "alder", "amber", "anchor", "anise", "anvil", "apex",
	"apron", "arbor", "arrow", "aspen", "atlas", "atoll", "audio", "aurora",
	"badge", "balsa", "banjo", "baron", "basil", "bayou", "beach", "beech",
	"berry", "bison", "blade", "blaze", "bloom", "board", "bongo", "boxer",
	"braid", "brass", "breeze", "brick", "brine", "brook", "brush", "bugle",
	"cabin", "cable", "cacti", "cairn", "camel", "canal", "canoe", "caper",
	"cargo", "carob", "cedar", "cello", "chalk", "charm", "chess", "chime",
	"cider", "citrus", "clasp", "cliff", "cloak", "clock", "cloud", "clover",
	"cobra", "cocoa", "comet", "conch", "coral", "cornet", "crane", "creek",
	"crest", "crisp", "crown", "cubic", "cumin", "curry", "cycle", "cypress",
	"daisy", "dance", "delta", "depot", "derby", "diner", "dingo", "diver",
	"dodge", "donor", "donut", "dowel", "draft", "drake", "drift", "drill",
	"druid", "dunes", "dusk", "eagle", "earth", "ebony", "egret", "elder",
	"ember", "enamel", "epoch", "equinox", "ermine", "fable", "facet", "falcon",
	"ferry", "fiber", "field", "finch", "fjord", "flame", "flask", "flint",
	"flora", "flute", "focus", "forge", "fossil", "fox", "frame", "frost",
	"gable", "galley", "garnet", "gavel", "gecko", "geode", "ginger", "glade",
	"glaze", "gleam", "glint", "globe", "gorge", "grain", "grape", "gravel",
	"grove", "guise", "gully", "harbor", "harp", "haven", "hazel", "heath",
	"helix", "heron", "hickory", "honey", "horizon", "hound", "ibis", "icicle",
	"igloo", "index", "indigo", "inlet", "ivory", "jackal", "jade", "jasper",
	"jaunt", "jetty", "jigsaw", "jockey", "juniper", "kayak", "kelp", "kestrel",
	"kettle", "khaki", "kiln", "kite", "knoll", "koala", "larch", "laser",
	"latch", "laurel", "ledge", "lemon", "lemur", "lilac", "linen", "lizard",
	"llama", "locket", "lodge", "lotus", "lunar", "lynx", "macaw", "magnet",
	"mango", "manor", "maple", "marble", "marsh", "marten", "meadow", "medal",
	"melon", "merlin", "mesa", "metric", "mica", "mirth", "mitten", "mocha",
	"molar", "monarch", "moose", "moss", "mural", "myrtle", "nadir", "nectar",
	"nettle", "nickel", "nimbus", "noble", "north", "nutmeg", "oasis", "oboe",
	"ochre", "octave", "olive", "omega", "onion", "onyx", "opal", "orbit",
	"orchid", "oriole", "osprey", "otter", "ovoid", "owl", "oxide", "ozone",
	"paddle", "pagoda", "palace", "panda", "panel", "papaya", "parrot", "pastel",
}
