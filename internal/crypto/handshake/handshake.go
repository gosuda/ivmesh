// Package handshake implements the 3-flight Cat-5 port-1 peer handshake,
// length-prefixed stream framing, glare resolution, chained HKDF-Extract
// IND-CCA2 combiner, hitless authenticated soft rekeying, and CRL sync messages.
package handshake

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"gosuda.org/ivmesh/internal/crypto/aead"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/envelope"
	"gosuda.org/ivmesh/internal/crypto/kem"
	"gosuda.org/ivmesh/internal/crypto/psk"
	"gosuda.org/ivmesh/internal/crypto/sign"
)

const (
	// ProtocolVersion is the current Cat-5 peer handshake wire version.
	ProtocolVersion uint16 = 1
	// MaxFrameSize is the hard maximum length-prefixed frame size on port 1 (256 KiB).
	MaxFrameSize = 256 * 1024
	// StreamTimeout is the default handshake stream deadline (15s).
	StreamTimeout = 15 * time.Second
	// ConfirmSize is the length of ConfirmI and ConfirmR tags (32 bytes).
	ConfirmSize = 32
	// RekeyAuthKeySize is the length of RekeyAuthKey (32 bytes).
	RekeyAuthKeySize = 32
	// ChainKeySize is the length of ChainKey (64 bytes).
	ChainKeySize = 64

	// Frame kind prefixes inside port-1 length-prefixed payloads.
	MsgHandshakeInit   uint8 = 0x01
	MsgHandshakeResp   uint8 = 0x02
	MsgHandshakeCommit uint8 = 0x03
	MsgRekeyInit       uint8 = 0x04
	MsgRekeyResp       uint8 = 0x05
	MsgRekeyCommit     uint8 = 0x06
	MsgCRLSyncReq      uint8 = 0x07
	MsgCRLSyncResp     uint8 = 0x08
)

var (
	// ErrFrameTooLarge indicates a port-1 frame exceeded MaxFrameSize (256 KiB).
	ErrFrameTooLarge = errors.New("handshake: frame exceeds 256 KiB limit")
	// ErrUnexpectedMessage indicates an out-of-order or wrong message kind.
	ErrUnexpectedMessage = errors.New("handshake: unexpected message kind")
	// ErrProtocolVersion indicates an unsupported protocol version.
	ErrProtocolVersion = errors.New("handshake: unsupported protocol version")
	// ErrMeshMismatch indicates peer MeshID does not match local MeshID.
	ErrMeshMismatch = errors.New("handshake: mesh ID mismatch")
	// ErrKEMMismatch indicates peer offered a KEM suite not matching MeshProfile.
	ErrKEMMismatch = errors.New("handshake: KEM suite mismatch")
	// ErrDestHashMismatch indicates SignedNodeCert.IVNPDestHash != IVNP remote dest hash.
	ErrDestHashMismatch = errors.New("handshake: IVNP destination hash mismatch")
	// ErrInvalidConfirmation indicates ConfirmI or ConfirmR verification failed.
	ErrInvalidConfirmation = errors.New("handshake: confirmation MAC mismatch")
	// ErrInvalidSignature indicates peer identity signature verification failed.
	ErrInvalidSignature = errors.New("handshake: invalid peer signature")
	// ErrInvalidRekeyMAC indicates RekeyInit authentication MAC verification failed.
	ErrInvalidRekeyMAC = errors.New("handshake: invalid rekey MAC")
	// ErrReflection indicates SenderNodeID == LocalNodeID on RekeyInit.
	ErrReflection = errors.New("handshake: rekey reflection detected")
	// ErrStaleRekeyEpoch indicates duplicate, stale, or unexpected RekeyEpoch.
	ErrStaleRekeyEpoch = errors.New("handshake: stale or duplicate rekey epoch")
	// ErrSessionIDMismatch indicates previous session IDs did not match active session.
	ErrSessionIDMismatch = errors.New("handshake: session ID mismatch")
	// ErrInvalidSessionID indicates a zero or out-of-range 30-bit session index.
	ErrInvalidSessionID = errors.New("handshake: invalid session index")
	// ErrPeerCertExpired indicates the peer certificate expired before rekey completion.
	ErrPeerCertExpired = errors.New("handshake: peer cert expired")
)

// ShouldKeepDial resolves simultaneous-dial glare by keeping the stream initiated
// by the lexicographically greater NodeID.
func ShouldKeepDial(initiatorID, responderID [cert.NodeIDSize]byte) bool {
	return bytes.Compare(initiatorID[:], responderID[:]) > 0
}

// WriteFrame writes a length-prefixed (uint32 BE, max 256 KiB) typed message to w.
func WriteFrame(w io.Writer, msgType uint8, payload []byte) error {
	total := 1 + len(payload)
	if total > MaxFrameSize {
		return ErrFrameTooLarge
	}
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[0:4], uint32(total))
	hdr[4] = msgType
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

// ReadFrame reads a length-prefixed (uint32 BE, max 256 KiB) typed message from r.
func ReadFrame(r io.Reader) (uint8, []byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n == 0 || n > MaxFrameSize {
		return 0, nil, ErrFrameTooLarge
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	return buf[0], buf[1:], nil
}

// --- Wire messages ---

type HandshakeInit struct {
	ProtocolVersion uint16         `json:"proto_ver"`
	MeshID          string         `json:"mesh_id"`
	KEMSuiteID      uint16         `json:"kem_suite_id"`
	OfferedAEADs    []uint16       `json:"offered_aeads"`
	EphemPubC       []byte         `json:"e_pk_c"`
	EphemPubPQ      []byte         `json:"e_pk_pq,omitempty"`
	SessionIDI      uint32         `json:"session_id_i"`
	NodeCertI       *cert.NodeCert `json:"node_cert_i"`
	CRLEpoch        uint64         `json:"crl_epoch"`
	CRLDigest       [32]byte       `json:"crl_digest"`
	PSKMeta         [25]byte       `json:"psk_meta"`
}

type HandshakeResp struct {
	SelectedAEAD uint16         `json:"selected_aead"`
	PSKApplied   uint8          `json:"psk_applied"`
	CTClassical  []byte         `json:"ct_c"`
	CTPQ         []byte         `json:"ct_pq,omitempty"`
	SessionIDR   uint32         `json:"session_id_r"`
	NodeCertR    *cert.NodeCert `json:"node_cert_r"`
	CRLEpoch     uint64         `json:"crl_epoch"`
	CRLDigest    [32]byte       `json:"crl_digest"`
	Signature    []byte         `json:"signature"`
	ConfirmR     [32]byte       `json:"confirm_r"`
}

type HandshakeCommit struct {
	Signature []byte   `json:"signature"`
	ConfirmI  [32]byte `json:"confirm_i"`
}

type RekeyInit struct {
	SenderNodeID          [cert.NodeIDSize]byte `json:"sender_node_id"`
	ReceiverNodeID        [cert.NodeIDSize]byte `json:"receiver_node_id"`
	PrevLocalRxSessionID  uint32                `json:"prev_local_rx_session_id"`
	PrevRemoteRxSessionID uint32                `json:"prev_remote_rx_session_id"`
	RekeyEpoch            uint64                `json:"rekey_epoch"`
	NewSessionIDI         uint32                `json:"new_session_id_i"`
	EphemPubC             []byte                `json:"e_pk_c"`
	EphemPubPQ            []byte                `json:"e_pk_pq,omitempty"`
	PSKMeta               [25]byte              `json:"psk_meta"`
	UpdatedNodeCertI      *cert.NodeCert        `json:"updated_node_cert_i,omitempty"`
	CRLEpoch              uint64                `json:"crl_epoch"`
	CRLDigest             [32]byte              `json:"crl_digest"`
	MAC                   [64]byte              `json:"mac"`
}

type RekeyResp struct {
	CTClassical      []byte         `json:"ct_c"`
	CTPQ             []byte         `json:"ct_pq,omitempty"`
	NewSessionIDR    uint32         `json:"new_session_id_r"`
	UpdatedNodeCertR *cert.NodeCert `json:"updated_node_cert_r,omitempty"`
	ConfirmR         [32]byte       `json:"confirm_r"`
}

type RekeyCommit struct {
	ConfirmI [32]byte `json:"confirm_i"`
}

type CRLSyncReq struct {
	MeshID    string `json:"mesh_id"`
	HaveEpoch uint64 `json:"have_epoch"`
}

type CRLSyncResp struct {
	CRL *cert.CRL `json:"crl"`
}

func marshalMsg(w io.Writer, msgType uint8, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return WriteFrame(w, msgType, b)
}

func unmarshalMsg(r io.Reader, wantType uint8, out any) error {
	gotType, payload, err := ReadFrame(r)
	if err != nil {
		return err
	}
	if gotType != wantType {
		return fmt.Errorf("%w: got 0x%02x, want 0x%02x", ErrUnexpectedMessage, gotType, wantType)
	}
	return json.Unmarshal(payload, out)
}

// --- Transcript and chained HKDF-Extract combiner ---

type bw struct {
	b bytes.Buffer
}

func (w *bw) u8(v uint8) { w.b.WriteByte(v) }
func (w *bw) u16(v uint16) {
	var buf [2]byte
	binary.BigEndian.PutUint16(buf[:], v)
	w.b.Write(buf[:])
}
func (w *bw) u32(v uint32) {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], v)
	w.b.Write(buf[:])
}
func (w *bw) u64(v uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	w.b.Write(buf[:])
}
func (w *bw) len32(p []byte) {
	w.u32(uint32(len(p)))
	w.b.Write(p)
}
func (w *bw) raw(p []byte) { w.b.Write(p) }

func chainKey0(meshID string) [ChainKeySize]byte {
	var w bw
	w.raw([]byte("ivmesh-cat5-chain0-v1"))
	w.len32([]byte(meshID))
	return sha512.Sum512(w.b.Bytes())
}

func computeTranscriptHash(
	protoVer, kemSuite, selectedAEAD uint16,
	pskApplied uint8,
	meshID string,
	certI, certR []byte,
	ePKC, ePKPQ, ctC, ctPQ []byte,
	sessIDI, sessIDR uint32,
	pskMeta [25]byte,
) [64]byte {
	var w bw
	w.raw([]byte("ivmesh-cat5-transcript-v1"))
	w.u16(protoVer)
	w.u16(kemSuite)
	w.u16(selectedAEAD)
	w.u8(pskApplied)
	w.len32([]byte(meshID))
	w.len32(certI)
	w.len32(certR)
	w.len32(ePKC)
	w.len32(ePKPQ)
	w.len32(ctC)
	w.len32(ctPQ)
	w.u32(sessIDI)
	w.u32(sessIDR)
	w.raw(pskMeta[:])
	return sha512.Sum512(w.b.Bytes())
}

func computeRekeyInitMACInput(
	senderID, receiverID [cert.NodeIDSize]byte,
	prevLocalRx, prevRemoteRx uint32,
	rekeyEpoch uint64,
	newSessIDI uint32,
	ePKC, ePKPQ []byte,
	pskMeta [25]byte,
	updatedCertI []byte,
) []byte {
	var w bw
	w.raw([]byte("ivmesh-cat5-rekey-init-v1"))
	w.raw(senderID[:])
	w.raw(receiverID[:])
	w.u32(prevLocalRx)
	w.u32(prevRemoteRx)
	w.u64(rekeyEpoch)
	w.u32(newSessIDI)
	w.len32(ePKC)
	w.len32(ePKPQ)
	w.raw(pskMeta[:])
	w.len32(updatedCertI)
	return w.b.Bytes()
}

func computeRekeyMAC(authKey [RekeyAuthKeySize]byte, input []byte) [64]byte {
	mac := hmac.New(sha512.New, authKey[:])
	mac.Write(input)
	var out [64]byte
	mac.Sum(out[:0])
	return out
}

func computeRekeyTranscriptHash(
	senderID, receiverID [cert.NodeIDSize]byte,
	prevChainKey [ChainKeySize]byte,
	prevLocalRx, prevRemoteRx uint32,
	rekeyEpoch uint64,
	newSessIDI, newSessIDR uint32,
	ePKC, ePKPQ, ctC, ctPQ []byte,
	pskMeta [25]byte,
	updatedCertI, updatedCertR []byte,
) [64]byte {
	var w bw
	w.raw([]byte("ivmesh-cat5-rekey-transcript-v1"))
	w.raw(senderID[:])
	w.raw(receiverID[:])
	w.raw(prevChainKey[:])
	w.u32(prevLocalRx)
	w.u32(prevRemoteRx)
	w.u64(rekeyEpoch)
	w.u32(newSessIDI)
	w.u32(newSessIDR)
	w.len32(ePKC)
	w.len32(ePKPQ)
	w.len32(ctC)
	w.len32(ctPQ)
	w.raw(pskMeta[:])
	w.len32(updatedCertI)
	w.len32(updatedCertR)
	return sha512.Sum512(w.b.Bytes())
}

type derivedMaterial struct {
	txKeyI2R     []byte
	txIVI2R      []byte
	txKeyR2I     []byte
	txIVR2I      []byte
	confirmI     [ConfirmSize]byte
	confirmR     [ConfirmSize]byte
	rekeyAuthKey [RekeyAuthKeySize]byte
	nextChainKey [ChainKeySize]byte
}

func (d *derivedMaterial) Clear() {
	clear(d.txKeyI2R)
	clear(d.txIVI2R)
	clear(d.txKeyR2I)
	clear(d.txIVR2I)
	clear(d.confirmI[:])
	clear(d.confirmR[:])
	clear(d.rekeyAuthKey[:])
	clear(d.nextChainKey[:])
}

func len32Wrap(b []byte) []byte {
	out := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(out[:4], uint32(len(b)))
	copy(out[4:], b)
	return out
}

func deriveSessionKeys(
	aeadSuite aead.Suite,
	isHybrid bool,
	chainPrev [ChainKeySize]byte,
	ssC, ssPQ, pskBytes []byte,
	transcriptHash [64]byte,
) (*derivedMaterial, error) {
	wC := len32Wrap(ssC)
	defer clear(wC)
	ck1, err := hkdf.Extract(sha512.New, wC, chainPrev[:])
	if err != nil {
		return nil, err
	}
	ck := ck1
	if isHybrid {
		wPQ := len32Wrap(ssPQ)
		defer clear(wPQ)
		ck2, err := hkdf.Extract(sha512.New, wPQ, ck1)
		clear(ck1)
		if err != nil {
			return nil, err
		}
		ck = ck2
	}
	wPSK := len32Wrap(pskBytes)
	defer clear(wPSK)
	ck3, err := hkdf.Extract(sha512.New, wPSK, ck)
	clear(ck)
	if err != nil {
		return nil, err
	}
	defer clear(ck3)

	expand := func(label string, n int) ([]byte, error) {
		info := make([]byte, len(label)+len(transcriptHash))
		copy(info, label)
		copy(info[len(label):], transcriptHash[:])
		return hkdf.Expand(sha512.New, ck3, string(info), n)
	}

	dm := &derivedMaterial{}
	var e error
	if dm.txKeyI2R, e = expand("tx-key-i2r", aeadSuite.KeySize()); e != nil {
		dm.Clear()
		return nil, e
	}
	if dm.txIVI2R, e = expand("tx-iv-i2r", aeadSuite.NonceSize()); e != nil {
		dm.Clear()
		return nil, e
	}
	if dm.txKeyR2I, e = expand("tx-key-r2i", aeadSuite.KeySize()); e != nil {
		dm.Clear()
		return nil, e
	}
	if dm.txIVR2I, e = expand("tx-iv-r2i", aeadSuite.NonceSize()); e != nil {
		dm.Clear()
		return nil, e
	}
	ci, e := expand("confirm-i", ConfirmSize)
	if e != nil {
		dm.Clear()
		return nil, e
	}
	copy(dm.confirmI[:], ci)
	clear(ci)
	cr, e := expand("confirm-r", ConfirmSize)
	if e != nil {
		dm.Clear()
		return nil, e
	}
	copy(dm.confirmR[:], cr)
	clear(cr)
	rk, e := expand("rekey-auth", RekeyAuthKeySize)
	if e != nil {
		dm.Clear()
		return nil, e
	}
	copy(dm.rekeyAuthKey[:], rk)
	clear(rk)
	nc, e := expand("next-chain", ChainKeySize)
	if e != nil {
		dm.Clear()
		return nil, e
	}
	copy(dm.nextChainKey[:], nc)
	clear(nc)
	return dm, nil
}

func sigInput(prefix string, th [64]byte) []byte {
	out := make([]byte, len(prefix)+len(th))
	copy(out, prefix)
	copy(out[len(prefix):], th[:])
	return out
}

// --- Configuration and Session result ---

// Config supplies local identity, pinned trust bundle, crypto policy, and optional PSK lookup.
type Config struct {
	MeshID                  string
	KEMSuiteID              uint16
	OfferedAEADs            []uint16
	PreferredAEADs          []uint16
	AllowClassicalDowngrade bool

	LocalCert     *cert.NodeCert
	LocalPrivKey  []byte
	TrustBundle   *cert.ReplicaTrustBundle
	CRL           *cert.CRL
	Now           func() time.Time
	Rand          io.Reader
	RemoteDestHash *[cert.DestHashSize]byte // if non-nil, enforces SignedNodeCert.IVNPDestHash == remote IVNP dest hash

	// PSKLookup returns the RatchetSlot for pairID, or nil if no PSK is persisted.
	PSKLookup func(pairID []byte) *psk.RatchetSlot
}

func (c *Config) nowUnix() int64 {
	if c.Now != nil {
		return c.Now().Unix()
	}
	return time.Now().Unix()
}

func (c *Config) nowTime() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Config) randReader() io.Reader {
	if c.Rand != nil {
		return c.Rand
	}
	return rand.Reader
}

// SessionState holds the established Cat-5 session cipher and rekey material.
type SessionState struct {
	Cipher        *envelope.SessionCipher
	PeerCert      *cert.NodeCert
	LocalCert     *cert.NodeCert
	SelectedAEAD  uint16
	KEMSuiteID    uint16
	PSKApplied    bool
	RekeyEpoch    uint64
	RekeyAuthKey  [RekeyAuthKeySize]byte
	NextChainKey  [ChainKeySize]byte
	RemoteCRLEpoch uint64
	RemoteCRLDigest [32]byte
}

// Clear wipes sensitive rekeying keys and closes the underlying SessionCipher.
func (s *SessionState) Clear() {
	if s.Cipher != nil {
		s.Cipher.Close()
	}
	clear(s.RekeyAuthKey[:])
	clear(s.NextChainKey[:])
}

func validSessionID(id uint32) bool {
	return id != 0 && id <= envelope.MaxReceiverIndex
}

// --- Full 3-flight handshake ---

// Initiate runs the Initiator side of the 3-flight peer handshake on stream.
func Initiate(stream io.ReadWriter, cfg Config, localSessionID uint32) (*SessionState, error) {
	if !validSessionID(localSessionID) {
		return nil, ErrInvalidSessionID
	}
	kemSuite, err := kem.Lookup(cfg.KEMSuiteID, cfg.AllowClassicalDowngrade)
	if err != nil {
		return nil, err
	}
	sigSuite, err := sign.Lookup(cfg.LocalCert.IdentitySuiteID)
	if err != nil {
		return nil, err
	}
	offered := cfg.OfferedAEADs
	if len(offered) == 0 {
		offered = aead.SupportedIDs()
	}

	if conn, ok := stream.(net.Conn); ok {
		_ = conn.SetDeadline(time.Now().Add(StreamTimeout))
		defer conn.SetDeadline(time.Time{})
	}

	kp, err := kemSuite.GenerateKeySplit(cfg.randReader())
	if err != nil {
		return nil, err
	}
	defer kp.Clear()

	var pskMeta psk.Meta
	pskMeta = psk.NoneMeta()
	var localSlot *psk.RatchetSlot
	var localPSKBytes []byte
	// Note: Initiator doesn't know PeerNodeID before HandshakeResp unless caller
	// pre-bound PSK via a separate callback. When PeerNodeID isn't known ahead,
	// Initiator sends ModeNone and Responder rejects if it holds a PSK.
	// If cfg.PSKLookup != nil and caller passes known peer ID in RemoteDestHash,
	// Responder enforces match strictly on HandshakeInit.
	metaBytes, err := pskMeta.Marshal()
	if err != nil {
		return nil, err
	}

	var crlEpoch uint64
	var crlDigest [32]byte
	if cfg.CRL != nil {
		crlEpoch = cfg.CRL.CRLEpoch
		crlDigest = cfg.CRL.SummaryDigest()
	}

	initMsg := HandshakeInit{
		ProtocolVersion: ProtocolVersion,
		MeshID:          cfg.MeshID,
		KEMSuiteID:      kemSuite.ID(),
		OfferedAEADs:    offered,
		EphemPubC:       kp.PubClassical,
		EphemPubPQ:      kp.PubPQ,
		SessionIDI:      localSessionID,
		NodeCertI:       cfg.LocalCert,
		CRLEpoch:        crlEpoch,
		CRLDigest:       crlDigest,
		PSKMeta:         metaBytes,
	}
	if err := marshalMsg(stream, MsgHandshakeInit, &initMsg); err != nil {
		return nil, err
	}

	var resp HandshakeResp
	if err := unmarshalMsg(stream, MsgHandshakeResp, &resp); err != nil {
		return nil, err
	}
	if !validSessionID(resp.SessionIDR) {
		return nil, ErrInvalidSessionID
	}
	aeadSuite, err := aead.Negotiate(offered, []uint16{resp.SelectedAEAD})
	if err != nil {
		return nil, err
	}
	if err := cert.VerifyNodeCert(resp.NodeCertR, cfg.TrustBundle, cfg.CRL, cfg.nowUnix()); err != nil {
		return nil, err
	}
	if resp.NodeCertR.NodeID == cfg.LocalCert.NodeID {
		return nil, ErrReflection
	}
	if cfg.RemoteDestHash != nil && resp.NodeCertR.IVNPDestHash != *cfg.RemoteDestHash {
		return nil, ErrDestHashMismatch
	}
	// Check PSK symmetry against peer NodeID now that NodeCertR is verified.
	if cfg.PSKLookup != nil {
		pairID := psk.PairID(cfg.MeshID, cfg.LocalCert.NodeID, resp.NodeCertR.NodeID)
		localSlot = cfg.PSKLookup(pairID)
	}
	if localSlot != nil && resp.PSKApplied != psk.ModeRequired {
		return nil, psk.ErrPSKRequired
	}
	if localSlot == nil && resp.PSKApplied != psk.ModeNone {
		return nil, psk.ErrPSKRequired
	}
	if resp.PSKApplied != psk.ModeNone && resp.PSKApplied != psk.ModeRequired {
		return nil, psk.ErrInvalidMode
	}

	th := computeTranscriptHash(
		ProtocolVersion, kemSuite.ID(), aeadSuite.ID(), resp.PSKApplied,
		cfg.MeshID, cfg.LocalCert.CanonicalBytes(), resp.NodeCertR.CanonicalBytes(),
		kp.PubClassical, kp.PubPQ, resp.CTClassical, resp.CTPQ,
		localSessionID, resp.SessionIDR, metaBytes,
	)

	peerSigSuite, err := sign.Lookup(resp.NodeCertR.IdentitySuiteID)
	if err != nil {
		return nil, err
	}
	if !peerSigSuite.Verify(resp.NodeCertR.IdentityPubKey, sigInput("ivmesh-cat5-sig-resp-v1", th), resp.Signature) {
		return nil, ErrInvalidSignature
	}

	ssC, ssPQ, err := kemSuite.DecapsulateSplit(kp.PrivClassical, kp.PrivPQ, resp.CTClassical, resp.CTPQ)
	if err != nil {
		return nil, err
	}
	defer clear(ssC)
	defer clear(ssPQ)

	dm, err := deriveSessionKeys(aeadSuite, kemSuite.IsHybrid(), chainKey0(cfg.MeshID), ssC, ssPQ, localPSKBytes, th)
	if err != nil {
		return nil, err
	}
	defer dm.Clear()

	if subtle.ConstantTimeCompare(dm.confirmR[:], resp.ConfirmR[:]) != 1 {
		return nil, ErrInvalidConfirmation
	}

	commitSig, err := sigSuite.Sign(cfg.randReader(), cfg.LocalPrivKey, sigInput("ivmesh-cat5-sig-init-v1", th))
	if err != nil {
		return nil, err
	}

	sc, err := envelope.NewSessionCipher(envelope.SessionKeys{
		SuiteID:       aeadSuite.ID(),
		LocalRxIndex:  localSessionID,
		RemoteRxIndex: resp.SessionIDR,
		TxKey:         dm.txKeyI2R,
		TxIV:          dm.txIVI2R,
		RxKey:         dm.txKeyR2I,
		RxIV:          dm.txIVR2I,
		CreatedAt:     cfg.nowTime(),
	})
	if err != nil {
		return nil, err
	}

	commit := HandshakeCommit{
		Signature: commitSig,
		ConfirmI:  dm.confirmI,
	}
	if err := marshalMsg(stream, MsgHandshakeCommit, &commit); err != nil {
		sc.Close()
		return nil, err
	}

	return &SessionState{
		Cipher:          sc,
		PeerCert:        resp.NodeCertR,
		LocalCert:       cfg.LocalCert,
		SelectedAEAD:    aeadSuite.ID(),
		KEMSuiteID:      kemSuite.ID(),
		PSKApplied:      resp.PSKApplied == psk.ModeRequired,
		RekeyEpoch:      0,
		RekeyAuthKey:    dm.rekeyAuthKey,
		NextChainKey:    dm.nextChainKey,
		RemoteCRLEpoch:  resp.CRLEpoch,
		RemoteCRLDigest: resp.CRLDigest,
	}, nil
}

// InitiateWithPSK runs the Initiator handshake when the peer's NodeID is known
// up front so PSKMeta(mode=0x01) is sent in flight 1.
func InitiateWithPSK(stream io.ReadWriter, cfg Config, peerNodeID [cert.NodeIDSize]byte, localSessionID uint32) (*SessionState, error) {
	if !validSessionID(localSessionID) {
		return nil, ErrInvalidSessionID
	}
	kemSuite, err := kem.Lookup(cfg.KEMSuiteID, cfg.AllowClassicalDowngrade)
	if err != nil {
		return nil, err
	}
	sigSuite, err := sign.Lookup(cfg.LocalCert.IdentitySuiteID)
	if err != nil {
		return nil, err
	}
	offered := cfg.OfferedAEADs
	if len(offered) == 0 {
		offered = aead.SupportedIDs()
	}

	if conn, ok := stream.(net.Conn); ok {
		_ = conn.SetDeadline(time.Now().Add(StreamTimeout))
		defer conn.SetDeadline(time.Time{})
	}

	kp, err := kemSuite.GenerateKeySplit(cfg.randReader())
	if err != nil {
		return nil, err
	}
	defer kp.Clear()

	pskMeta := psk.NoneMeta()
	var localSlot *psk.RatchetSlot
	var localPSKBytes []byte
	if cfg.PSKLookup != nil {
		pairID := psk.PairID(cfg.MeshID, cfg.LocalCert.NodeID, peerNodeID)
		if localSlot = cfg.PSKLookup(pairID); localSlot != nil {
			m, err := localSlot.Meta(pairID)
			if err != nil {
				return nil, err
			}
			pskMeta = m
			localPSKBytes = make([]byte, psk.PSKSize)
			copy(localPSKBytes, localSlot.CurrPSK[:])
			defer clear(localPSKBytes)
		}
	}
	metaBytes, err := pskMeta.Marshal()
	if err != nil {
		return nil, err
	}

	var crlEpoch uint64
	var crlDigest [32]byte
	if cfg.CRL != nil {
		crlEpoch = cfg.CRL.CRLEpoch
		crlDigest = cfg.CRL.SummaryDigest()
	}

	initMsg := HandshakeInit{
		ProtocolVersion: ProtocolVersion,
		MeshID:          cfg.MeshID,
		KEMSuiteID:      kemSuite.ID(),
		OfferedAEADs:    offered,
		EphemPubC:       kp.PubClassical,
		EphemPubPQ:      kp.PubPQ,
		SessionIDI:      localSessionID,
		NodeCertI:       cfg.LocalCert,
		CRLEpoch:        crlEpoch,
		CRLDigest:       crlDigest,
		PSKMeta:         metaBytes,
	}
	if err := marshalMsg(stream, MsgHandshakeInit, &initMsg); err != nil {
		return nil, err
	}

	var resp HandshakeResp
	if err := unmarshalMsg(stream, MsgHandshakeResp, &resp); err != nil {
		return nil, err
	}
	if !validSessionID(resp.SessionIDR) {
		return nil, ErrInvalidSessionID
	}
	aeadSuite, err := aead.Negotiate(offered, []uint16{resp.SelectedAEAD})
	if err != nil {
		return nil, err
	}
	if err := cert.VerifyNodeCert(resp.NodeCertR, cfg.TrustBundle, cfg.CRL, cfg.nowUnix()); err != nil {
		return nil, err
	}
	if resp.NodeCertR.NodeID == cfg.LocalCert.NodeID {
		return nil, ErrReflection
	}
	if resp.NodeCertR.NodeID != peerNodeID {
		return nil, ErrMeshMismatch
	}
	if cfg.RemoteDestHash != nil && resp.NodeCertR.IVNPDestHash != *cfg.RemoteDestHash {
		return nil, ErrDestHashMismatch
	}
	if resp.PSKApplied != pskMeta.Mode {
		return nil, psk.ErrPSKMismatch
	}

	th := computeTranscriptHash(
		ProtocolVersion, kemSuite.ID(), aeadSuite.ID(), resp.PSKApplied,
		cfg.MeshID, cfg.LocalCert.CanonicalBytes(), resp.NodeCertR.CanonicalBytes(),
		kp.PubClassical, kp.PubPQ, resp.CTClassical, resp.CTPQ,
		localSessionID, resp.SessionIDR, metaBytes,
	)

	peerSigSuite, err := sign.Lookup(resp.NodeCertR.IdentitySuiteID)
	if err != nil {
		return nil, err
	}
	if !peerSigSuite.Verify(resp.NodeCertR.IdentityPubKey, sigInput("ivmesh-cat5-sig-resp-v1", th), resp.Signature) {
		return nil, ErrInvalidSignature
	}

	ssC, ssPQ, err := kemSuite.DecapsulateSplit(kp.PrivClassical, kp.PrivPQ, resp.CTClassical, resp.CTPQ)
	if err != nil {
		return nil, err
	}
	defer clear(ssC)
	defer clear(ssPQ)

	dm, err := deriveSessionKeys(aeadSuite, kemSuite.IsHybrid(), chainKey0(cfg.MeshID), ssC, ssPQ, localPSKBytes, th)
	if err != nil {
		return nil, err
	}
	defer dm.Clear()

	if subtle.ConstantTimeCompare(dm.confirmR[:], resp.ConfirmR[:]) != 1 {
		return nil, ErrInvalidConfirmation
	}

	commitSig, err := sigSuite.Sign(cfg.randReader(), cfg.LocalPrivKey, sigInput("ivmesh-cat5-sig-init-v1", th))
	if err != nil {
		return nil, err
	}

	sc, err := envelope.NewSessionCipher(envelope.SessionKeys{
		SuiteID:       aeadSuite.ID(),
		LocalRxIndex:  localSessionID,
		RemoteRxIndex: resp.SessionIDR,
		TxKey:         dm.txKeyI2R,
		TxIV:          dm.txIVI2R,
		RxKey:         dm.txKeyR2I,
		RxIV:          dm.txIVR2I,
		CreatedAt:     cfg.nowTime(),
	})
	if err != nil {
		return nil, err
	}

	if err := marshalMsg(stream, MsgHandshakeCommit, &HandshakeCommit{Signature: commitSig, ConfirmI: dm.confirmI}); err != nil {
		sc.Close()
		return nil, err
	}

	return &SessionState{
		Cipher:          sc,
		PeerCert:        resp.NodeCertR,
		LocalCert:       cfg.LocalCert,
		SelectedAEAD:    aeadSuite.ID(),
		KEMSuiteID:      kemSuite.ID(),
		PSKApplied:      resp.PSKApplied == psk.ModeRequired,
		RekeyEpoch:      0,
		RekeyAuthKey:    dm.rekeyAuthKey,
		NextChainKey:    dm.nextChainKey,
		RemoteCRLEpoch:  resp.CRLEpoch,
		RemoteCRLDigest: resp.CRLDigest,
	}, nil
}

// Respond runs the Responder side of the 3-flight peer handshake on stream.
func Respond(stream io.ReadWriter, cfg Config, localSessionID uint32) (*SessionState, error) {
	if !validSessionID(localSessionID) {
		return nil, ErrInvalidSessionID
	}
	if conn, ok := stream.(net.Conn); ok {
		_ = conn.SetDeadline(time.Now().Add(StreamTimeout))
		defer conn.SetDeadline(time.Time{})
	}

	var initMsg HandshakeInit
	if err := unmarshalMsg(stream, MsgHandshakeInit, &initMsg); err != nil {
		return nil, err
	}
	if initMsg.ProtocolVersion != ProtocolVersion {
		return nil, ErrProtocolVersion
	}
	if initMsg.MeshID != cfg.MeshID {
		return nil, ErrMeshMismatch
	}
	if initMsg.KEMSuiteID != cfg.KEMSuiteID {
		return nil, ErrKEMMismatch
	}
	if !validSessionID(initMsg.SessionIDI) {
		return nil, ErrInvalidSessionID
	}
	kemSuite, err := kem.Lookup(initMsg.KEMSuiteID, cfg.AllowClassicalDowngrade)
	if err != nil {
		return nil, err
	}
	aeadSuite, err := aead.Negotiate(initMsg.OfferedAEADs, cfg.PreferredAEADs)
	if err != nil {
		return nil, err
	}
	if err := cert.VerifyNodeCert(initMsg.NodeCertI, cfg.TrustBundle, cfg.CRL, cfg.nowUnix()); err != nil {
		return nil, err
	}
	if initMsg.NodeCertI.NodeID == cfg.LocalCert.NodeID {
		return nil, ErrReflection
	}
	if cfg.RemoteDestHash != nil && initMsg.NodeCertI.IVNPDestHash != *cfg.RemoteDestHash {
		return nil, ErrDestHashMismatch
	}

	peerMeta, err := psk.UnmarshalMeta(initMsg.PSKMeta[:])
	if err != nil {
		return nil, err
	}
	var slot *psk.RatchetSlot
	var pskBytes []byte
	var isTentative bool
	pskApplied := psk.ModeNone
	if cfg.PSKLookup != nil {
		pairID := psk.PairID(cfg.MeshID, cfg.LocalCert.NodeID, initMsg.NodeCertI.NodeID)
		slot = cfg.PSKLookup(pairID)
		if slot != nil {
			matched, tent, err := slot.ResolveForPeer(pairID, peerMeta)
			if err != nil {
				return nil, err
			}
			isTentative = tent
			pskBytes = matched[:]
			defer clear(matched[:])
			pskApplied = psk.ModeRequired
		} else if peerMeta.Mode == psk.ModeRequired {
			return nil, psk.ErrPSKRequired
		}
	} else if peerMeta.Mode == psk.ModeRequired {
		return nil, psk.ErrPSKRequired
	}

	encap, err := kemSuite.EncapsulateSplit(cfg.randReader(), initMsg.EphemPubC, initMsg.EphemPubPQ)
	if err != nil {
		if isTentative {
			slot.AbortTentative()
		}
		return nil, err
	}
	defer encap.Clear()

	th := computeTranscriptHash(
		ProtocolVersion, kemSuite.ID(), aeadSuite.ID(), pskApplied,
		cfg.MeshID, initMsg.NodeCertI.CanonicalBytes(), cfg.LocalCert.CanonicalBytes(),
		initMsg.EphemPubC, initMsg.EphemPubPQ, encap.CTClassical, encap.CTPQ,
		initMsg.SessionIDI, localSessionID, initMsg.PSKMeta,
	)

	sigSuite, err := sign.Lookup(cfg.LocalCert.IdentitySuiteID)
	if err != nil {
		if isTentative {
			slot.AbortTentative()
		}
		return nil, err
	}
	respSig, err := sigSuite.Sign(cfg.randReader(), cfg.LocalPrivKey, sigInput("ivmesh-cat5-sig-resp-v1", th))
	if err != nil {
		if isTentative {
			slot.AbortTentative()
		}
		return nil, err
	}

	dm, err := deriveSessionKeys(aeadSuite, kemSuite.IsHybrid(), chainKey0(cfg.MeshID), encap.SSClassical, encap.SSPQ, pskBytes, th)
	if err != nil {
		if isTentative {
			slot.AbortTentative()
		}
		return nil, err
	}
	defer dm.Clear()

	var crlEpoch uint64
	var crlDigest [32]byte
	if cfg.CRL != nil {
		crlEpoch = cfg.CRL.CRLEpoch
		crlDigest = cfg.CRL.SummaryDigest()
	}

	resp := HandshakeResp{
		SelectedAEAD: aeadSuite.ID(),
		PSKApplied:   pskApplied,
		CTClassical:  encap.CTClassical,
		CTPQ:         encap.CTPQ,
		SessionIDR:   localSessionID,
		NodeCertR:    cfg.LocalCert,
		CRLEpoch:     crlEpoch,
		CRLDigest:    crlDigest,
		Signature:    respSig,
		ConfirmR:     dm.confirmR,
	}
	if err := marshalMsg(stream, MsgHandshakeResp, &resp); err != nil {
		if isTentative {
			slot.AbortTentative()
		}
		return nil, err
	}

	var commit HandshakeCommit
	if err := unmarshalMsg(stream, MsgHandshakeCommit, &commit); err != nil {
		if isTentative {
			slot.AbortTentative()
		}
		return nil, err
	}
	if subtle.ConstantTimeCompare(dm.confirmI[:], commit.ConfirmI[:]) != 1 {
		if isTentative {
			slot.AbortTentative()
		}
		return nil, ErrInvalidConfirmation
	}
	peerSigSuite, err := sign.Lookup(initMsg.NodeCertI.IdentitySuiteID)
	if err != nil {
		if isTentative {
			slot.AbortTentative()
		}
		return nil, err
	}
	if !peerSigSuite.Verify(initMsg.NodeCertI.IdentityPubKey, sigInput("ivmesh-cat5-sig-init-v1", th), commit.Signature) {
		if isTentative {
			slot.AbortTentative()
		}
		return nil, ErrInvalidSignature
	}

	// Commit tentative +1 PSK ratchet step strictly on authenticated HandshakeCommit.
	if isTentative {
		slot.CommitTentative()
	}

	sc, err := envelope.NewSessionCipher(envelope.SessionKeys{
		SuiteID:       aeadSuite.ID(),
		LocalRxIndex:  localSessionID,
		RemoteRxIndex: initMsg.SessionIDI,
		TxKey:         dm.txKeyR2I,
		TxIV:          dm.txIVR2I,
		RxKey:         dm.txKeyI2R,
		RxIV:          dm.txIVI2R,
		CreatedAt:     cfg.nowTime(),
	})
	if err != nil {
		return nil, err
	}

	return &SessionState{
		Cipher:          sc,
		PeerCert:        initMsg.NodeCertI,
		LocalCert:       cfg.LocalCert,
		SelectedAEAD:    aeadSuite.ID(),
		KEMSuiteID:      kemSuite.ID(),
		PSKApplied:      pskApplied == psk.ModeRequired,
		RekeyEpoch:      0,
		RekeyAuthKey:    dm.rekeyAuthKey,
		NextChainKey:    dm.nextChainKey,
		RemoteCRLEpoch:  initMsg.CRLEpoch,
		RemoteCRLDigest: initMsg.CRLDigest,
	}, nil
}

// --- Hitless authenticated soft rekeying ---

// InitiateRekey runs the initiator side of authenticated soft rekeying over stream.
// updatedLocalCert is optional (nil keeps existing cert).
func InitiateRekey(
	stream io.ReadWriter,
	cfg Config,
	prev *SessionState,
	newLocalSessionID uint32,
	updatedLocalCert *cert.NodeCert,
) (*SessionState, error) {
	if !validSessionID(newLocalSessionID) {
		return nil, ErrInvalidSessionID
	}
	nowUnix := cfg.nowUnix()
	if nowUnix >= prev.PeerCert.NotAfter {
		return nil, ErrPeerCertExpired
	}
	if conn, ok := stream.(net.Conn); ok {
		_ = conn.SetDeadline(time.Now().Add(StreamTimeout))
		defer conn.SetDeadline(time.Time{})
	}
	kemSuite, err := kem.Lookup(prev.KEMSuiteID, cfg.AllowClassicalDowngrade)
	if err != nil {
		return nil, err
	}
	aeadSuite, err := aead.Lookup(prev.SelectedAEAD)
	if err != nil {
		return nil, err
	}
	kp, err := kemSuite.GenerateKeySplit(cfg.randReader())
	if err != nil {
		return nil, err
	}
	defer kp.Clear()

	pskMeta := psk.NoneMeta()
	var pskBytes []byte
	if cfg.PSKLookup != nil {
		pairID := psk.PairID(cfg.MeshID, cfg.LocalCert.NodeID, prev.PeerCert.NodeID)
		if slot := cfg.PSKLookup(pairID); slot != nil {
			m, err := slot.Meta(pairID)
			if err != nil {
				return nil, err
			}
			pskMeta = m
			pskBytes = make([]byte, psk.PSKSize)
			copy(pskBytes, slot.CurrPSK[:])
			defer clear(pskBytes)
		}
	}
	metaBytes, err := pskMeta.Marshal()
	if err != nil {
		return nil, err
	}

	var updCertIBytes []byte
	if updatedLocalCert != nil {
		updCertIBytes = updatedLocalCert.CanonicalBytes()
	}
	nextEpoch := prev.RekeyEpoch + 1
	macInput := computeRekeyInitMACInput(
		cfg.LocalCert.NodeID, prev.PeerCert.NodeID,
		prev.Cipher.LocalRxIndex(), prev.Cipher.RemoteRxIndex(),
		nextEpoch, newLocalSessionID,
		kp.PubClassical, kp.PubPQ, metaBytes, updCertIBytes,
	)
	mac := computeRekeyMAC(prev.RekeyAuthKey, macInput)

	var crlEpoch uint64
	var crlDigest [32]byte
	if cfg.CRL != nil {
		crlEpoch = cfg.CRL.CRLEpoch
		crlDigest = cfg.CRL.SummaryDigest()
	}

	req := RekeyInit{
		SenderNodeID:          cfg.LocalCert.NodeID,
		ReceiverNodeID:        prev.PeerCert.NodeID,
		PrevLocalRxSessionID:  prev.Cipher.LocalRxIndex(),
		PrevRemoteRxSessionID: prev.Cipher.RemoteRxIndex(),
		RekeyEpoch:            nextEpoch,
		NewSessionIDI:         newLocalSessionID,
		EphemPubC:             kp.PubClassical,
		EphemPubPQ:            kp.PubPQ,
		PSKMeta:               metaBytes,
		UpdatedNodeCertI:      updatedLocalCert,
		CRLEpoch:              crlEpoch,
		CRLDigest:             crlDigest,
		MAC:                   mac,
	}
	if err := marshalMsg(stream, MsgRekeyInit, &req); err != nil {
		return nil, err
	}

	var resp RekeyResp
	if err := unmarshalMsg(stream, MsgRekeyResp, &resp); err != nil {
		return nil, err
	}
	if !validSessionID(resp.NewSessionIDR) {
		return nil, ErrInvalidSessionID
	}

	peerCert := prev.PeerCert
	var updCertRBytes []byte
	if resp.UpdatedNodeCertR != nil {
		if err := cert.VerifyNodeCertRenewal(prev.PeerCert, resp.UpdatedNodeCertR, cfg.TrustBundle, cfg.CRL, nowUnix); err != nil {
			return nil, err
		}
		peerCert = resp.UpdatedNodeCertR
		updCertRBytes = resp.UpdatedNodeCertR.CanonicalBytes()
	}

	th := computeRekeyTranscriptHash(
		cfg.LocalCert.NodeID, prev.PeerCert.NodeID,
		prev.NextChainKey,
		prev.Cipher.LocalRxIndex(), prev.Cipher.RemoteRxIndex(),
		nextEpoch, newLocalSessionID, resp.NewSessionIDR,
		kp.PubClassical, kp.PubPQ, resp.CTClassical, resp.CTPQ,
		metaBytes, updCertIBytes, updCertRBytes,
	)

	ssC, ssPQ, err := kemSuite.DecapsulateSplit(kp.PrivClassical, kp.PrivPQ, resp.CTClassical, resp.CTPQ)
	if err != nil {
		return nil, err
	}
	defer clear(ssC)
	defer clear(ssPQ)

	dm, err := deriveSessionKeys(aeadSuite, kemSuite.IsHybrid(), prev.NextChainKey, ssC, ssPQ, pskBytes, th)
	if err != nil {
		return nil, err
	}
	defer dm.Clear()

	if subtle.ConstantTimeCompare(dm.confirmR[:], resp.ConfirmR[:]) != 1 {
		return nil, ErrInvalidConfirmation
	}

	sc, err := envelope.NewSessionCipher(envelope.SessionKeys{
		SuiteID:       aeadSuite.ID(),
		LocalRxIndex:  newLocalSessionID,
		RemoteRxIndex: resp.NewSessionIDR,
		TxKey:         dm.txKeyI2R,
		TxIV:          dm.txIVI2R,
		RxKey:         dm.txKeyR2I,
		RxIV:          dm.txIVR2I,
		CreatedAt:     cfg.nowTime(),
	})
	if err != nil {
		return nil, err
	}

	if err := marshalMsg(stream, MsgRekeyCommit, &RekeyCommit{ConfirmI: dm.confirmI}); err != nil {
		sc.Close()
		return nil, err
	}

	localCert := prev.LocalCert
	if updatedLocalCert != nil {
		localCert = updatedLocalCert
	}
	return &SessionState{
		Cipher:       sc,
		PeerCert:     peerCert,
		LocalCert:    localCert,
		SelectedAEAD: aeadSuite.ID(),
		KEMSuiteID:   kemSuite.ID(),
		PSKApplied:   pskMeta.Mode == psk.ModeRequired,
		RekeyEpoch:   nextEpoch,
		RekeyAuthKey: dm.rekeyAuthKey,
		NextChainKey: dm.nextChainKey,
	}, nil
}

// RespondRekey runs the responder side of authenticated soft rekeying over stream.
func RespondRekey(
	stream io.ReadWriter,
	cfg Config,
	prev *SessionState,
	newLocalSessionID uint32,
	updatedLocalCert *cert.NodeCert,
) (*SessionState, error) {
	if !validSessionID(newLocalSessionID) {
		return nil, ErrInvalidSessionID
	}
	nowUnix := cfg.nowUnix()
	if nowUnix >= prev.PeerCert.NotAfter {
		return nil, ErrPeerCertExpired
	}
	if conn, ok := stream.(net.Conn); ok {
		_ = conn.SetDeadline(time.Now().Add(StreamTimeout))
		defer conn.SetDeadline(time.Time{})
	}

	var req RekeyInit
	if err := unmarshalMsg(stream, MsgRekeyInit, &req); err != nil {
		return nil, err
	}
	// Anti-reflection and binding checks.
	if req.SenderNodeID == cfg.LocalCert.NodeID {
		return nil, ErrReflection
	}
	if req.SenderNodeID != prev.PeerCert.NodeID || req.ReceiverNodeID != cfg.LocalCert.NodeID {
		return nil, ErrMeshMismatch
	}
	if req.PrevLocalRxSessionID != prev.Cipher.RemoteRxIndex() || req.PrevRemoteRxSessionID != prev.Cipher.LocalRxIndex() {
		return nil, ErrSessionIDMismatch
	}
	if req.RekeyEpoch != prev.RekeyEpoch+1 {
		return nil, ErrStaleRekeyEpoch
	}
	if !validSessionID(req.NewSessionIDI) {
		return nil, ErrInvalidSessionID
	}

	var updCertIBytes []byte
	if req.UpdatedNodeCertI != nil {
		updCertIBytes = req.UpdatedNodeCertI.CanonicalBytes()
	}
	macInput := computeRekeyInitMACInput(
		req.SenderNodeID, req.ReceiverNodeID,
		req.PrevLocalRxSessionID, req.PrevRemoteRxSessionID,
		req.RekeyEpoch, req.NewSessionIDI,
		req.EphemPubC, req.EphemPubPQ, req.PSKMeta, updCertIBytes,
	)
	expectedMAC := computeRekeyMAC(prev.RekeyAuthKey, macInput)
	if subtle.ConstantTimeCompare(expectedMAC[:], req.MAC[:]) != 1 {
		return nil, ErrInvalidRekeyMAC
	}

	peerCert := prev.PeerCert
	if req.UpdatedNodeCertI != nil {
		if err := cert.VerifyNodeCertRenewal(prev.PeerCert, req.UpdatedNodeCertI, cfg.TrustBundle, cfg.CRL, nowUnix); err != nil {
			return nil, err
		}
		peerCert = req.UpdatedNodeCertI
	}

	kemSuite, err := kem.Lookup(prev.KEMSuiteID, cfg.AllowClassicalDowngrade)
	if err != nil {
		return nil, err
	}
	aeadSuite, err := aead.Lookup(prev.SelectedAEAD)
	if err != nil {
		return nil, err
	}

	peerMeta, err := psk.UnmarshalMeta(req.PSKMeta[:])
	if err != nil {
		return nil, err
	}
	var slot *psk.RatchetSlot
	var pskBytes []byte
	var isTentative bool
	if cfg.PSKLookup != nil {
		pairID := psk.PairID(cfg.MeshID, cfg.LocalCert.NodeID, peerCert.NodeID)
		slot = cfg.PSKLookup(pairID)
		if slot != nil {
			matched, tent, err := slot.ResolveForPeer(pairID, peerMeta)
			if err != nil {
				return nil, err
			}
			isTentative = tent
			pskBytes = matched[:]
			defer clear(matched[:])
		} else if peerMeta.Mode == psk.ModeRequired {
			return nil, psk.ErrPSKRequired
		}
	} else if peerMeta.Mode == psk.ModeRequired {
		return nil, psk.ErrPSKRequired
	}

	encap, err := kemSuite.EncapsulateSplit(cfg.randReader(), req.EphemPubC, req.EphemPubPQ)
	if err != nil {
		if isTentative {
			slot.AbortTentative()
		}
		return nil, err
	}
	defer encap.Clear()

	var updCertRBytes []byte
	if updatedLocalCert != nil {
		updCertRBytes = updatedLocalCert.CanonicalBytes()
	}
	th := computeRekeyTranscriptHash(
		req.SenderNodeID, req.ReceiverNodeID,
		prev.NextChainKey,
		req.PrevLocalRxSessionID, req.PrevRemoteRxSessionID,
		req.RekeyEpoch, req.NewSessionIDI, newLocalSessionID,
		req.EphemPubC, req.EphemPubPQ, encap.CTClassical, encap.CTPQ,
		req.PSKMeta, updCertIBytes, updCertRBytes,
	)

	dm, err := deriveSessionKeys(aeadSuite, kemSuite.IsHybrid(), prev.NextChainKey, encap.SSClassical, encap.SSPQ, pskBytes, th)
	if err != nil {
		if isTentative {
			slot.AbortTentative()
		}
		return nil, err
	}
	defer dm.Clear()

	resp := RekeyResp{
		CTClassical:      encap.CTClassical,
		CTPQ:             encap.CTPQ,
		NewSessionIDR:    newLocalSessionID,
		UpdatedNodeCertR: updatedLocalCert,
		ConfirmR:         dm.confirmR,
	}
	if err := marshalMsg(stream, MsgRekeyResp, &resp); err != nil {
		if isTentative {
			slot.AbortTentative()
		}
		return nil, err
	}

	var commit RekeyCommit
	if err := unmarshalMsg(stream, MsgRekeyCommit, &commit); err != nil {
		if isTentative {
			slot.AbortTentative()
		}
		return nil, err
	}
	if subtle.ConstantTimeCompare(dm.confirmI[:], commit.ConfirmI[:]) != 1 {
		if isTentative {
			slot.AbortTentative()
		}
		return nil, ErrInvalidConfirmation
	}
	if isTentative {
		slot.CommitTentative()
	}

	sc, err := envelope.NewSessionCipher(envelope.SessionKeys{
		SuiteID:       aeadSuite.ID(),
		LocalRxIndex:  newLocalSessionID,
		RemoteRxIndex: req.NewSessionIDI,
		TxKey:         dm.txKeyR2I,
		TxIV:          dm.txIVR2I,
		RxKey:         dm.txKeyI2R,
		RxIV:          dm.txIVI2R,
		CreatedAt:     cfg.nowTime(),
	})
	if err != nil {
		return nil, err
	}

	localCert := prev.LocalCert
	if updatedLocalCert != nil {
		localCert = updatedLocalCert
	}
	return &SessionState{
		Cipher:       sc,
		PeerCert:     peerCert,
		LocalCert:    localCert,
		SelectedAEAD: aeadSuite.ID(),
		KEMSuiteID:   kemSuite.ID(),
		PSKApplied:   peerMeta.Mode == psk.ModeRequired,
		RekeyEpoch:   req.RekeyEpoch,
		RekeyAuthKey: dm.rekeyAuthKey,
		NextChainKey: dm.nextChainKey,
	}, nil
}

// WriteCRLSyncReq writes a CRLSyncReq frame on stream.
func WriteCRLSyncReq(w io.Writer, req CRLSyncReq) error {
	return marshalMsg(w, MsgCRLSyncReq, &req)
}

// WriteCRLSyncResp writes a CRLSyncResp frame on stream.
func WriteCRLSyncResp(w io.Writer, resp CRLSyncResp) error {
	return marshalMsg(w, MsgCRLSyncResp, &resp)
}
