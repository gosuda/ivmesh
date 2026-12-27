package handshake

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/crypto/cert"
)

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

// Wire messages.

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
	CRLEpoch         uint64         `json:"crl_epoch"`
	CRLDigest        [32]byte       `json:"crl_digest"`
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

func encodeQuorumSigs(sigs []cert.QuorumSignature) []*v1alpha1.QuorumSignature {
	if len(sigs) == 0 {
		return nil
	}
	out := make([]*v1alpha1.QuorumSignature, len(sigs))
	for i, s := range sigs {
		out[i] = &v1alpha1.QuorumSignature{
			SignerReplicaId: []byte(s.SignerReplicaID),
			SignSuiteId:     uint32(s.SuiteID),
			Signature:       s.Signature,
		}
	}
	return out
}

func decodeQuorumSigs(sigs []*v1alpha1.QuorumSignature) ([]cert.QuorumSignature, error) {
	if len(sigs) == 0 {
		return nil, nil
	}
	if len(sigs) > 64 {
		return nil, ErrMalformedWireFrame
	}
	out := make([]cert.QuorumSignature, len(sigs))
	for i, s := range sigs {
		if s == nil || s.SignSuiteId > 0xffff {
			return nil, ErrMalformedWireFrame
		}
		out[i] = cert.QuorumSignature{
			SignerReplicaID: string(s.SignerReplicaId),
			SuiteID:         uint16(s.SignSuiteId),
			Signature:       s.Signature,
		}
	}
	return out, nil
}

var (
	canonicalNodeCertPrefix = []byte("\x00\x00\x00\x13ivmesh-node-cert-v1")
	canonicalCRLPrefix      = []byte("\x00\x00\x00\x0divmesh-crl-v1")
)

func encodeSignedNodeCert(nc *cert.NodeCert) *v1alpha1.SignedNodeCert {
	if nc == nil {
		return nil
	}
	body := nc.RawProtoBody()
	if len(body) == 0 {
		body = nc.SigningBytes()
	}
	return &v1alpha1.SignedNodeCert{
		BodyBytes:        body,
		QuorumSignatures: encodeQuorumSigs(nc.QuorumSigs),
	}
}

func decodeSignedNodeCert(snc *v1alpha1.SignedNodeCert) (*cert.NodeCert, error) {
	if snc == nil {
		return nil, nil
	}
	if bytes.HasPrefix(snc.BodyBytes, canonicalNodeCertPrefix) {
		nc, err := cert.UnmarshalNodeCertBody(snc.BodyBytes)
		if err != nil {
			return nil, err
		}
		sigs, err := decodeQuorumSigs(snc.QuorumSignatures)
		if err != nil {
			return nil, err
		}
		nc.QuorumSigs = sigs
		return nc, nil
	}
	return cert.NodeCertFromProto(snc)
}

func encodeSignedCRL(c *cert.CRL) *v1alpha1.SignedCRL {
	if c == nil {
		return nil
	}
	body := c.RawProtoBody()
	if len(body) == 0 {
		body = c.SigningBytes()
	}
	return &v1alpha1.SignedCRL{
		BodyBytes:        body,
		QuorumSignatures: encodeQuorumSigs(c.QuorumSigs),
	}
}

func decodeSignedCRL(sc *v1alpha1.SignedCRL) (*cert.CRL, error) {
	if sc == nil {
		return nil, nil
	}
	if bytes.HasPrefix(sc.BodyBytes, canonicalCRLPrefix) {
		c, err := cert.UnmarshalCRLBody(sc.BodyBytes)
		if err != nil {
			return nil, err
		}
		sigs, err := decodeQuorumSigs(sc.QuorumSignatures)
		if err != nil {
			return nil, err
		}
		c.QuorumSigs = sigs
		return c, nil
	}
	return cert.CRLFromProto(sc)
}

func encodePSKMeta(raw [25]byte) *v1alpha1.PskMeta {
	fp := make([]byte, 16)
	copy(fp, raw[9:25])
	return &v1alpha1.PskMeta{
		Mode:        uint32(raw[0]),
		Epoch:       binary.BigEndian.Uint64(raw[1:9]),
		Fingerprint: fp,
	}
}

func decodePSKMeta(pm *v1alpha1.PskMeta) ([25]byte, error) {
	var out [25]byte
	if pm == nil {
		return out, nil
	}
	if pm.Mode > 0xff {
		return out, ErrMalformedWireFrame
	}
	if len(pm.Fingerprint) != 0 && len(pm.Fingerprint) != 16 {
		return out, ErrMalformedWireFrame
	}
	out[0] = uint8(pm.Mode)
	binary.BigEndian.PutUint64(out[1:9], pm.Epoch)
	copy(out[9:25], pm.Fingerprint)
	return out, nil
}

func optionalDigestBytes(d [32]byte) []byte {
	if d == ([32]byte{}) {
		return nil
	}
	return append([]byte(nil), d[:]...)
}

func copyDigest32(in []byte) ([32]byte, error) {
	var out [32]byte
	if len(in) == 0 {
		return out, nil
	}
	if len(in) != 32 {
		return out, ErrMalformedWireFrame
	}
	copy(out[:], in)
	return out, nil
}

func copyExact32(in []byte) ([32]byte, error) {
	var out [32]byte
	if len(in) != 32 {
		return out, ErrMalformedWireFrame
	}
	copy(out[:], in)
	return out, nil
}

func copyExact64(in []byte) ([64]byte, error) {
	var out [64]byte
	if len(in) != 64 {
		return out, ErrMalformedWireFrame
	}
	copy(out[:], in)
	return out, nil
}

func copyNodeID(in []byte) ([cert.NodeIDSize]byte, error) {
	var out [cert.NodeIDSize]byte
	if len(in) != cert.NodeIDSize {
		return out, ErrMalformedWireFrame
	}
	copy(out[:], in)
	return out, nil
}

func encodeHandshakeInitFrame(v any) (*v1alpha1.PeerStreamFrame, error) {
	m, ok := v.(*HandshakeInit)
	if !ok || m == nil {
		return nil, ErrMalformedWireFrame
	}
	offered := make([]uint32, len(m.OfferedAEADs))
	for i, id := range m.OfferedAEADs {
		offered[i] = uint32(id)
	}
	return &v1alpha1.PeerStreamFrame{
		Payload: &v1alpha1.PeerStreamFrame_HandshakeInit{
			HandshakeInit: &v1alpha1.HandshakeInit{
				ProtocolVersion:   uint32(m.ProtocolVersion),
				MeshId:            m.MeshID,
				KemSuiteId:        uint32(m.KEMSuiteID),
				OfferedAeads:      offered,
				EphemPubClassical: m.EphemPubC,
				EphemPubPq:        m.EphemPubPQ,
				SessionIdI:        m.SessionIDI,
				NodeCertI:         encodeSignedNodeCert(m.NodeCertI),
				CrlEpoch:          m.CRLEpoch,
				PskMeta:           encodePSKMeta(m.PSKMeta),
				CrlDigest:         optionalDigestBytes(m.CRLDigest),
			},
		},
	}, nil
}

func encodeHandshakeRespFrame(v any) (*v1alpha1.PeerStreamFrame, error) {
	m, ok := v.(*HandshakeResp)
	if !ok || m == nil {
		return nil, ErrMalformedWireFrame
	}
	return &v1alpha1.PeerStreamFrame{
		Payload: &v1alpha1.PeerStreamFrame_HandshakeResp{
			HandshakeResp: &v1alpha1.HandshakeResp{
				SelectedAead:        uint32(m.SelectedAEAD),
				PskApplied:          uint32(m.PSKApplied),
				CiphertextClassical: m.CTClassical,
				CiphertextPq:        m.CTPQ,
				SessionIdR:          m.SessionIDR,
				NodeCertR:           encodeSignedNodeCert(m.NodeCertR),
				ResponderSignature:  m.Signature,
				ConfirmR:            append([]byte(nil), m.ConfirmR[:]...),
				CrlEpoch:            m.CRLEpoch,
				CrlDigest:           optionalDigestBytes(m.CRLDigest),
			},
		},
	}, nil
}

func encodeHandshakeCommitFrame(v any) (*v1alpha1.PeerStreamFrame, error) {
	m, ok := v.(*HandshakeCommit)
	if !ok || m == nil {
		return nil, ErrMalformedWireFrame
	}
	return &v1alpha1.PeerStreamFrame{
		Payload: &v1alpha1.PeerStreamFrame_HandshakeCommit{
			HandshakeCommit: &v1alpha1.HandshakeCommit{
				InitiatorSignature: m.Signature,
				ConfirmI:           append([]byte(nil), m.ConfirmI[:]...),
			},
		},
	}, nil
}

func encodeRekeyInitFrame(v any) (*v1alpha1.PeerStreamFrame, error) {
	m, ok := v.(*RekeyInit)
	if !ok || m == nil {
		return nil, ErrMalformedWireFrame
	}
	return &v1alpha1.PeerStreamFrame{
		Payload: &v1alpha1.PeerStreamFrame_RekeyInit{
			RekeyInit: &v1alpha1.RekeyInit{
				SenderNodeId:          append([]byte(nil), m.SenderNodeID[:]...),
				ReceiverNodeId:        append([]byte(nil), m.ReceiverNodeID[:]...),
				PrevLocalRxSessionId:  m.PrevLocalRxSessionID,
				PrevRemoteRxSessionId: m.PrevRemoteRxSessionID,
				RekeyEpoch:            m.RekeyEpoch,
				NewSessionIdI:         m.NewSessionIDI,
				EphemPubClassical:     m.EphemPubC,
				EphemPubPq:            m.EphemPubPQ,
				PskMeta:               encodePSKMeta(m.PSKMeta),
				UpdatedNodeCertI:      encodeSignedNodeCert(m.UpdatedNodeCertI),
				CrlEpoch:              m.CRLEpoch,
				AuthMac:               append([]byte(nil), m.MAC[:]...),
				CrlDigest:             optionalDigestBytes(m.CRLDigest),
			},
		},
	}, nil
}

func encodeRekeyRespFrame(v any) (*v1alpha1.PeerStreamFrame, error) {
	m, ok := v.(*RekeyResp)
	if !ok || m == nil {
		return nil, ErrMalformedWireFrame
	}
	return &v1alpha1.PeerStreamFrame{
		Payload: &v1alpha1.PeerStreamFrame_RekeyResp{
			RekeyResp: &v1alpha1.RekeyResp{
				CiphertextClassical: m.CTClassical,
				CiphertextPq:        m.CTPQ,
				NewSessionIdR:       m.NewSessionIDR,
				UpdatedNodeCertR:    encodeSignedNodeCert(m.UpdatedNodeCertR),
				ConfirmR:            append([]byte(nil), m.ConfirmR[:]...),
				CrlEpoch:            m.CRLEpoch,
				CrlDigest:           optionalDigestBytes(m.CRLDigest),
			},
		},
	}, nil
}

func encodeRekeyCommitFrame(v any) (*v1alpha1.PeerStreamFrame, error) {
	m, ok := v.(*RekeyCommit)
	if !ok || m == nil {
		return nil, ErrMalformedWireFrame
	}
	return &v1alpha1.PeerStreamFrame{
		Payload: &v1alpha1.PeerStreamFrame_RekeyCommit{
			RekeyCommit: &v1alpha1.RekeyCommit{
				ConfirmI: append([]byte(nil), m.ConfirmI[:]...),
			},
		},
	}, nil
}

func encodeCRLSyncReqFrame(v any) (*v1alpha1.PeerStreamFrame, error) {
	m, ok := v.(*CRLSyncReq)
	if !ok || m == nil {
		return nil, ErrMalformedWireFrame
	}
	return &v1alpha1.PeerStreamFrame{
		Payload: &v1alpha1.PeerStreamFrame_CrlSyncReq{
			CrlSyncReq: &v1alpha1.CRLSyncReq{
				MeshId:        m.MeshID,
				KnownCrlEpoch: m.HaveEpoch,
			},
		},
	}, nil
}

func encodeCRLSyncRespFrame(v any) (*v1alpha1.PeerStreamFrame, error) {
	m, ok := v.(*CRLSyncResp)
	if !ok || m == nil {
		return nil, ErrMalformedWireFrame
	}
	return &v1alpha1.PeerStreamFrame{
		Payload: &v1alpha1.PeerStreamFrame_CrlSyncResp{
			CrlSyncResp: &v1alpha1.CRLSyncResp{
				Crl: encodeSignedCRL(m.CRL),
			},
		},
	}, nil
}

func toProtoFrame(msgType uint8, v any) (*v1alpha1.PeerStreamFrame, error) {
	switch msgType {
	case MsgHandshakeInit:
		return encodeHandshakeInitFrame(v)
	case MsgHandshakeResp:
		return encodeHandshakeRespFrame(v)
	case MsgHandshakeCommit:
		return encodeHandshakeCommitFrame(v)
	case MsgRekeyInit:
		return encodeRekeyInitFrame(v)
	case MsgRekeyResp:
		return encodeRekeyRespFrame(v)
	case MsgRekeyCommit:
		return encodeRekeyCommitFrame(v)
	case MsgCRLSyncReq:
		return encodeCRLSyncReqFrame(v)
	case MsgCRLSyncResp:
		return encodeCRLSyncRespFrame(v)
	default:
		return nil, ErrUnexpectedMessage
	}
}

func decodeOfferedAEADs(raw []uint32) ([]uint16, error) {
	if len(raw) > 32 {
		return nil, ErrMalformedWireFrame
	}
	offered := make([]uint16, len(raw))
	for i, a := range raw {
		if a > 0xffff {
			return nil, ErrMalformedWireFrame
		}
		offered[i] = uint16(a)
	}
	return offered, nil
}

func decodeHandshakeInitFrame(frame *v1alpha1.PeerStreamFrame, out any) error {
	p := frame.GetHandshakeInit()
	dst, ok := out.(*HandshakeInit)
	if p == nil || !ok || dst == nil {
		return ErrUnexpectedMessage
	}
	if p.ProtocolVersion > 0xffff || p.KemSuiteId > 0xffff {
		return ErrMalformedWireFrame
	}
	offered, err := decodeOfferedAEADs(p.OfferedAeads)
	if err != nil {
		return err
	}
	nc, err := decodeSignedNodeCert(p.NodeCertI)
	if err != nil {
		return err
	}
	pm, err := decodePSKMeta(p.PskMeta)
	if err != nil {
		return err
	}
	dig, err := copyDigest32(p.CrlDigest)
	if err != nil {
		return err
	}
	*dst = HandshakeInit{
		ProtocolVersion: uint16(p.ProtocolVersion),
		MeshID:          p.MeshId,
		KEMSuiteID:      uint16(p.KemSuiteId),
		OfferedAEADs:    offered,
		EphemPubC:       p.EphemPubClassical,
		EphemPubPQ:      p.EphemPubPq,
		SessionIDI:      p.SessionIdI,
		NodeCertI:       nc,
		CRLEpoch:        p.CrlEpoch,
		CRLDigest:       dig,
		PSKMeta:         pm,
	}
	return nil
}

func decodeHandshakeRespFrame(frame *v1alpha1.PeerStreamFrame, out any) error {
	p := frame.GetHandshakeResp()
	dst, ok := out.(*HandshakeResp)
	if p == nil || !ok || dst == nil {
		return ErrUnexpectedMessage
	}
	if p.SelectedAead > 0xffff || p.PskApplied > 0xff {
		return ErrMalformedWireFrame
	}
	nc, err := decodeSignedNodeCert(p.NodeCertR)
	if err != nil {
		return err
	}
	conf, err := copyExact32(p.ConfirmR)
	if err != nil {
		return err
	}
	dig, err := copyDigest32(p.CrlDigest)
	if err != nil {
		return err
	}
	*dst = HandshakeResp{
		SelectedAEAD: uint16(p.SelectedAead),
		PSKApplied:   uint8(p.PskApplied),
		CTClassical:  p.CiphertextClassical,
		CTPQ:         p.CiphertextPq,
		SessionIDR:   p.SessionIdR,
		NodeCertR:    nc,
		CRLEpoch:     p.CrlEpoch,
		CRLDigest:    dig,
		Signature:    p.ResponderSignature,
		ConfirmR:     conf,
	}
	return nil
}

func decodeHandshakeCommitFrame(frame *v1alpha1.PeerStreamFrame, out any) error {
	p := frame.GetHandshakeCommit()
	dst, ok := out.(*HandshakeCommit)
	if p == nil || !ok || dst == nil {
		return ErrUnexpectedMessage
	}
	conf, err := copyExact32(p.ConfirmI)
	if err != nil {
		return err
	}
	*dst = HandshakeCommit{
		Signature: p.InitiatorSignature,
		ConfirmI:  conf,
	}
	return nil
}

func decodeRekeyInitFrame(frame *v1alpha1.PeerStreamFrame, out any) error {
	p := frame.GetRekeyInit()
	dst, ok := out.(*RekeyInit)
	if p == nil || !ok || dst == nil {
		return ErrUnexpectedMessage
	}
	snd, err := copyNodeID(p.SenderNodeId)
	if err != nil {
		return err
	}
	rcv, err := copyNodeID(p.ReceiverNodeId)
	if err != nil {
		return err
	}
	pm, err := decodePSKMeta(p.PskMeta)
	if err != nil {
		return err
	}
	nc, err := decodeSignedNodeCert(p.UpdatedNodeCertI)
	if err != nil {
		return err
	}
	mac, err := copyExact64(p.AuthMac)
	if err != nil {
		return err
	}
	dig, err := copyDigest32(p.CrlDigest)
	if err != nil {
		return err
	}
	*dst = RekeyInit{
		SenderNodeID:          snd,
		ReceiverNodeID:        rcv,
		PrevLocalRxSessionID:  p.PrevLocalRxSessionId,
		PrevRemoteRxSessionID: p.PrevRemoteRxSessionId,
		RekeyEpoch:            p.RekeyEpoch,
		NewSessionIDI:         p.NewSessionIdI,
		EphemPubC:             p.EphemPubClassical,
		EphemPubPQ:            p.EphemPubPq,
		PSKMeta:               pm,
		UpdatedNodeCertI:      nc,
		CRLEpoch:              p.CrlEpoch,
		CRLDigest:             dig,
		MAC:                   mac,
	}
	return nil
}

func decodeRekeyRespFrame(frame *v1alpha1.PeerStreamFrame, out any) error {
	p := frame.GetRekeyResp()
	dst, ok := out.(*RekeyResp)
	if p == nil || !ok || dst == nil {
		return ErrUnexpectedMessage
	}
	nc, err := decodeSignedNodeCert(p.UpdatedNodeCertR)
	if err != nil {
		return err
	}
	conf, err := copyExact32(p.ConfirmR)
	if err != nil {
		return err
	}
	dig, err := copyDigest32(p.CrlDigest)
	if err != nil {
		return err
	}
	*dst = RekeyResp{
		CTClassical:      p.CiphertextClassical,
		CTPQ:             p.CiphertextPq,
		NewSessionIDR:    p.NewSessionIdR,
		UpdatedNodeCertR: nc,
		CRLEpoch:         p.CrlEpoch,
		CRLDigest:        dig,
		ConfirmR:         conf,
	}
	return nil
}

func decodeRekeyCommitFrame(frame *v1alpha1.PeerStreamFrame, out any) error {
	p := frame.GetRekeyCommit()
	dst, ok := out.(*RekeyCommit)
	if p == nil || !ok || dst == nil {
		return ErrUnexpectedMessage
	}
	conf, err := copyExact32(p.ConfirmI)
	if err != nil {
		return err
	}
	*dst = RekeyCommit{ConfirmI: conf}
	return nil
}

func decodeCRLSyncReqFrame(frame *v1alpha1.PeerStreamFrame, out any) error {
	p := frame.GetCrlSyncReq()
	dst, ok := out.(*CRLSyncReq)
	if p == nil || !ok || dst == nil {
		return ErrUnexpectedMessage
	}
	*dst = CRLSyncReq{
		MeshID:    p.MeshId,
		HaveEpoch: p.KnownCrlEpoch,
	}
	return nil
}

func decodeCRLSyncRespFrame(frame *v1alpha1.PeerStreamFrame, out any) error {
	p := frame.GetCrlSyncResp()
	dst, ok := out.(*CRLSyncResp)
	if p == nil || !ok || dst == nil {
		return ErrUnexpectedMessage
	}
	c, err := decodeSignedCRL(p.Crl)
	if err != nil {
		return err
	}
	*dst = CRLSyncResp{CRL: c}
	return nil
}

func fromProtoFrame(wantType uint8, frame *v1alpha1.PeerStreamFrame, out any) error {
	if frame == nil {
		return ErrMalformedWireFrame
	}
	switch wantType {
	case MsgHandshakeInit:
		return decodeHandshakeInitFrame(frame, out)
	case MsgHandshakeResp:
		return decodeHandshakeRespFrame(frame, out)
	case MsgHandshakeCommit:
		return decodeHandshakeCommitFrame(frame, out)
	case MsgRekeyInit:
		return decodeRekeyInitFrame(frame, out)
	case MsgRekeyResp:
		return decodeRekeyRespFrame(frame, out)
	case MsgRekeyCommit:
		return decodeRekeyCommitFrame(frame, out)
	case MsgCRLSyncReq:
		return decodeCRLSyncReqFrame(frame, out)
	case MsgCRLSyncResp:
		return decodeCRLSyncRespFrame(frame, out)
	default:
		return ErrUnexpectedMessage
	}
}

func maxPaddingForAvailable(avail int) int {
	switch {
	case avail <= 2:
		return 0
	case avail <= 130:
		return min(avail-2, 127)
	default:
		return min(maxFramePadding, avail-3)
	}
}

func marshalMsg(w io.Writer, msgType uint8, v any) error {
	pf, err := toProtoFrame(msgType, v)
	if err != nil {
		return err
	}
	avail := MaxFrameSize - 1 - pf.SizeVT()
	if maxPad := maxPaddingForAvailable(avail); maxPad > 0 {
		var rnd [2]byte
		if _, err := rand.Read(rnd[:]); err == nil {
			padLen := int(binary.LittleEndian.Uint16(rnd[:])) % (maxPad + 1)
			if padLen > 0 {
				pf.Padding = make([]byte, padLen)
			}
		}
	}
	b, err := pf.MarshalVT()
	if err != nil {
		return err
	}
	return WriteFrame(w, msgType, b)
}

func unmarshalPayload(wantType uint8, payload []byte, out any) error {
	var pf v1alpha1.PeerStreamFrame
	if err := pf.UnmarshalVT(payload); err != nil {
		return fmt.Errorf("%w: %w", ErrMalformedWireFrame, err)
	}
	if len(pf.Padding) > maxFramePadding {
		return fmt.Errorf("%w: padding length %d exceeds max %d", ErrMalformedWireFrame, len(pf.Padding), maxFramePadding)
	}
	return fromProtoFrame(wantType, &pf, out)
}

func unmarshalMsg(r io.Reader, wantType uint8, out any) error {
	gotType, payload, err := ReadFrame(r)
	if err != nil {
		return err
	}
	if gotType != wantType {
		return fmt.Errorf("%w: got 0x%02x, want 0x%02x", ErrUnexpectedMessage, gotType, wantType)
	}
	return unmarshalPayload(wantType, payload, out)
}

// WriteCRLSyncReq writes a CRLSyncReq frame on stream.
func WriteCRLSyncReq(w io.Writer, req CRLSyncReq) error {
	return marshalMsg(w, MsgCRLSyncReq, &req)
}

// WriteCRLSyncResp writes a CRLSyncResp frame on stream.
func WriteCRLSyncResp(w io.Writer, resp CRLSyncResp) error {
	return marshalMsg(w, MsgCRLSyncResp, &resp)
}

// ReadCRLSyncReq reads a vtprotobuf-encoded CRLSyncReq frame from r.
func ReadCRLSyncReq(r io.Reader) (CRLSyncReq, error) {
	var req CRLSyncReq
	err := unmarshalMsg(r, MsgCRLSyncReq, &req)
	return req, err
}

// ReadCRLSyncResp reads a vtprotobuf-encoded CRLSyncResp frame from r.
func ReadCRLSyncResp(r io.Reader) (CRLSyncResp, error) {
	var resp CRLSyncResp
	err := unmarshalMsg(r, MsgCRLSyncResp, &resp)
	return resp, err
}

// UnmarshalCRLSyncReq decodes a vtprotobuf CRLSyncReq frame payload.
func UnmarshalCRLSyncReq(payload []byte) (CRLSyncReq, error) {
	var req CRLSyncReq
	err := unmarshalPayload(MsgCRLSyncReq, payload, &req)
	return req, err
}

// UnmarshalCRLSyncResp decodes a vtprotobuf CRLSyncResp frame payload.
func UnmarshalCRLSyncResp(payload []byte) (CRLSyncResp, error) {
	var resp CRLSyncResp
	err := unmarshalPayload(MsgCRLSyncResp, payload, &resp)
	return resp, err
}
