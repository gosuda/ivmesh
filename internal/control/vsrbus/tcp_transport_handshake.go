package vsrbus

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"gosuda.org/ivmesh/internal/crypto/aead"
	"gosuda.org/ivmesh/internal/crypto/kem"
	"gosuda.org/ivmesh/internal/crypto/sign"
	"z.gfire.dev/supervsr/replication/protocol"
)

type flight1BodyInput struct {
	clusterID uint64
	fromIdx   protocol.ReplicaIndex
	toIdx     protocol.ReplicaIndex
	kemID     uint16
	aeadID    uint16
	nonceI    [32]byte
	epkC      []byte
	epkPQ     []byte
}

type tcpMasterSecretInput struct {
	clusterID uint64
	initIdx   protocol.ReplicaIndex
	respIdx   protocol.ReplicaIndex
	f1Body    []byte
	ctC       []byte
	ctPQ      []byte
	nonceI    []byte
	nonceR    []byte
	ssC       []byte
	ssPQ      []byte
}

func (t *TCPTransport) runInitiatorHandshake(conn net.Conn, peer PeerEndpoint) (*tcpPeerConn, error) {
	_ = conn.SetDeadline(time.Now().Add(tcpHandshakeTimeout))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	kemSuite := kem.Default()
	kp, err := kemSuite.GenerateKeySplit(rand.Reader)
	if err != nil {
		return nil, err
	}
	defer kp.Clear()

	var nonceI [32]byte
	if _, err := rand.Read(nonceI[:]); err != nil {
		return nil, err
	}
	f1Body := encodeFlight1Body(flight1BodyInput{
		clusterID: t.cfg.ClusterID,
		fromIdx:   t.cfg.LocalIndex,
		toIdx:     peer.Index,
		kemID:     kemSuite.ID(),
		aeadID:    aead.SuiteAES256GCM,
		nonceI:    nonceI,
		epkC:      kp.PubClassical,
		epkPQ:     kp.PubPQ,
	})
	sigI, err := t.signSuite.Sign(rand.Reader, t.privKey, flight1SignDigest(f1Body))
	if err != nil {
		return nil, err
	}
	if err := writeHSFrame(conn, appendLenPrefixed(f1Body, sigI)); err != nil {
		return nil, err
	}

	f2Raw, err := readHSFrame(conn)
	if err != nil {
		return nil, err
	}
	prk, f2, err := t.completeInitiatorFlight2(f1Body, f2Raw, peer, kemSuite, kp, nonceI[:])
	if err != nil {
		return nil, err
	}
	defer clear(prk)

	confirmI := computeTCPConfirm(prk, "ivmesh-vsrbus-confirm-i-v1", f1Body, f2.ctC, f2.ctPQ, f2.nonceR[:])
	if err := writeHSFrame(conn, confirmI); err != nil {
		return nil, err
	}
	tx, rx, err := deriveTCPStreamHalves(prk, true)
	if err != nil {
		return nil, err
	}
	return &tcpPeerConn{
		conn:        conn,
		remoteIdx:   peer.Index,
		clusterID:   t.cfg.ClusterID,
		localIdx:    t.cfg.LocalIndex,
		createdAt:   time.Now(),
		hdrOverhead: tx.hdrAEAD.Overhead(),
		tx:          tx,
		rx:          rx,
	}, nil
}

func (t *TCPTransport) completeInitiatorFlight2(
	f1Body, f2Raw []byte,
	peer PeerEndpoint,
	kemSuite kem.Suite,
	kp *kem.KeyPair,
	nonceI []byte,
) ([]byte, decodedFlight2, error) {
	f2, err := decodeFlight2(f2Raw)
	if err != nil {
		return nil, decodedFlight2{}, err
	}
	peerSuite, err := sign.Lookup(peer.SignSuiteID)
	if err != nil {
		return nil, decodedFlight2{}, err
	}
	if !peerSuite.Verify(peer.PublicKey, flight2SignDigest(f1Body, f2.ctC, f2.ctPQ, f2.nonceR), f2.sigR) {
		return nil, decodedFlight2{}, ErrAuthFailed
	}
	ssC, ssPQ, err := kemSuite.DecapsulateSplit(kp.PrivClassical, kp.PrivPQ, f2.ctC, f2.ctPQ)
	if err != nil {
		return nil, decodedFlight2{}, err
	}
	defer clear(ssC)
	defer clear(ssPQ)

	prk := deriveTCPMasterSecret(tcpMasterSecretInput{
		clusterID: t.cfg.ClusterID,
		initIdx:   t.cfg.LocalIndex,
		respIdx:   peer.Index,
		f1Body:    f1Body,
		ctC:       f2.ctC,
		ctPQ:      f2.ctPQ,
		nonceI:    nonceI,
		nonceR:    f2.nonceR[:],
		ssC:       ssC,
		ssPQ:      ssPQ,
	})
	wantConfirmR := computeTCPConfirm(prk, "ivmesh-vsrbus-confirm-r-v1", f1Body, f2.ctC, f2.ctPQ, f2.nonceR[:])
	if subtle.ConstantTimeCompare(f2.confirmR[:], wantConfirmR) != 1 {
		clear(prk)
		return nil, decodedFlight2{}, ErrAuthFailed
	}
	return prk, f2, nil
}

func (t *TCPTransport) verifyResponderFlight1(raw []byte) (decodedFlight1, PeerEndpoint, kem.Suite, error) {
	f1, err := decodeFlight1(raw)
	if err != nil {
		return decodedFlight1{}, PeerEndpoint{}, nil, err
	}
	if f1.protoVer != tcpProtoVersion || f1.clusterID != t.cfg.ClusterID || f1.toIdx != t.cfg.LocalIndex || f1.fromIdx == t.cfg.LocalIndex {
		return decodedFlight1{}, PeerEndpoint{}, nil, ErrAuthFailed
	}
	peer, ok := t.peers[f1.fromIdx]
	if !ok || t.hasSeenNonce(f1.fromIdx, f1.nonceI) {
		return decodedFlight1{}, PeerEndpoint{}, nil, ErrAuthFailed
	}
	peerSuite, err := sign.Lookup(peer.SignSuiteID)
	if err != nil || !peerSuite.Verify(peer.PublicKey, flight1SignDigest(f1.bodyRaw), f1.sigI) {
		return decodedFlight1{}, PeerEndpoint{}, nil, ErrAuthFailed
	}
	// Record nonce ONLY after authenticating the peer's Flight-1 signature so
	// unauthenticated packets cannot poison or evict replayCache entries.
	if !t.recordNonce(f1.fromIdx, f1.nonceI) {
		return decodedFlight1{}, PeerEndpoint{}, nil, ErrAuthFailed
	}
	kemSuite, err := kem.Lookup(f1.kemID, false)
	if err != nil || f1.aeadID != aead.SuiteAES256GCM {
		return decodedFlight1{}, PeerEndpoint{}, nil, ErrAuthFailed
	}
	return f1, peer, kemSuite, nil
}

func (t *TCPTransport) runResponderHandshake(conn net.Conn) (*tcpPeerConn, PeerEndpoint, error) {
	_ = conn.SetDeadline(time.Now().Add(tcpHandshakeTimeout))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	f1Raw, err := readHSFrame(conn)
	if err != nil {
		return nil, PeerEndpoint{}, err
	}
	f1, peer, kemSuite, err := t.verifyResponderFlight1(f1Raw)
	if err != nil {
		return nil, PeerEndpoint{}, err
	}
	encap, err := kemSuite.EncapsulateSplit(rand.Reader, f1.epkC, f1.epkPQ)
	if err != nil {
		return nil, PeerEndpoint{}, err
	}
	defer clear(encap.SSClassical)
	defer clear(encap.SSPQ)

	var nonceR [32]byte
	if _, err := rand.Read(nonceR[:]); err != nil {
		return nil, PeerEndpoint{}, err
	}
	sigR, err := t.signSuite.Sign(rand.Reader, t.privKey, flight2SignDigest(f1.bodyRaw, encap.CTClassical, encap.CTPQ, nonceR))
	if err != nil {
		return nil, PeerEndpoint{}, err
	}
	prk := deriveTCPMasterSecret(tcpMasterSecretInput{
		clusterID: t.cfg.ClusterID,
		initIdx:   f1.fromIdx,
		respIdx:   t.cfg.LocalIndex,
		f1Body:    f1.bodyRaw,
		ctC:       encap.CTClassical,
		ctPQ:      encap.CTPQ,
		nonceI:    f1.nonceI[:],
		nonceR:    nonceR[:],
		ssC:       encap.SSClassical,
		ssPQ:      encap.SSPQ,
	})
	defer clear(prk)

	confirmR := computeTCPConfirm(prk, "ivmesh-vsrbus-confirm-r-v1", f1.bodyRaw, encap.CTClassical, encap.CTPQ, nonceR[:])
	if err := writeHSFrame(conn, encodeFlight2(encap.CTClassical, encap.CTPQ, nonceR, sigR, confirmR)); err != nil {
		return nil, PeerEndpoint{}, err
	}
	confirmIRaw, err := readHSFrame(conn)
	if err != nil || len(confirmIRaw) != 32 {
		return nil, PeerEndpoint{}, ErrAuthFailed
	}
	wantConfirmI := computeTCPConfirm(prk, "ivmesh-vsrbus-confirm-i-v1", f1.bodyRaw, encap.CTClassical, encap.CTPQ, nonceR[:])
	if subtle.ConstantTimeCompare(confirmIRaw, wantConfirmI) != 1 {
		return nil, PeerEndpoint{}, ErrAuthFailed
	}
	tx, rx, err := deriveTCPStreamHalves(prk, false)
	if err != nil {
		return nil, PeerEndpoint{}, err
	}
	return &tcpPeerConn{
		conn:        conn,
		remoteIdx:   peer.Index,
		clusterID:   t.cfg.ClusterID,
		localIdx:    t.cfg.LocalIndex,
		createdAt:   time.Now(),
		hdrOverhead: tx.hdrAEAD.Overhead(),
		tx:          tx,
		rx:          rx,
	}, peer, nil
}

func (t *TCPTransport) hasSeenNonce(from protocol.ReplicaIndex, nonce [32]byte) bool {
	now := time.Now()
	key := tcpReplayKey{from: from, nonce: nonce}
	t.replayMu.Lock()
	defer t.replayMu.Unlock()
	exp, seen := t.replayCache[key]
	return seen && now.Before(exp)
}

func (t *TCPTransport) recordNonce(from protocol.ReplicaIndex, nonce [32]byte) bool {
	now := time.Now()
	key := tcpReplayKey{from: from, nonce: nonce}
	t.replayMu.Lock()
	defer t.replayMu.Unlock()
	if exp, seen := t.replayCache[key]; seen && now.Before(exp) {
		return false
	}
	if len(t.replayRing) < tcpMaxReplayEntries {
		t.replayRing = append(t.replayRing, key)
	} else {
		oldest := t.replayRing[t.replayHead]
		delete(t.replayCache, oldest)
		t.replayRing[t.replayHead] = key
		t.replayHead = (t.replayHead + 1) % tcpMaxReplayEntries
	}
	t.replayCache[key] = now.Add(tcpReplayTTL)
	return true
}

func deriveTCPMasterSecret(in tcpMasterSecretInput) []byte {
	h := sha512.New()
	_, _ = h.Write([]byte("ivmesh-vsrbus-master-v1"))
	var b [10]byte
	binary.BigEndian.PutUint64(b[0:8], in.clusterID)
	b[8] = uint8(in.initIdx)
	b[9] = uint8(in.respIdx)
	_, _ = h.Write(b[:])
	writeLP(h, in.f1Body)
	writeLP(h, in.ctC)
	writeLP(h, in.ctPQ)
	_, _ = h.Write(in.nonceI)
	_, _ = h.Write(in.nonceR)
	writeLP(h, in.ssC)
	writeLP(h, in.ssPQ)
	return h.Sum(nil)
}

func computeTCPConfirm(prk []byte, label string, f1Body, ctC, ctPQ, nonceR []byte) []byte {
	m := hmac.New(sha512.New, prk)
	_, _ = m.Write([]byte(label))
	writeLP(m, f1Body)
	writeLP(m, ctC)
	writeLP(m, ctPQ)
	_, _ = m.Write(nonceR)
	return m.Sum(nil)[:32]
}

func deriveTCPStreamHalves(prk []byte, isInitiator bool) (*tcpStreamHalf, *tcpStreamHalf, error) {
	suite, err := aead.Lookup(aead.SuiteAES256GCM)
	if err != nil {
		return nil, nil, err
	}
	i2r, err := buildStreamHalf(suite, prk, "ivmesh-vsrbus-i2r-hdr-v1", "ivmesh-vsrbus-i2r-body-v1", 0x01)
	if err != nil {
		return nil, nil, err
	}
	r2i, err := buildStreamHalf(suite, prk, "ivmesh-vsrbus-r2i-hdr-v1", "ivmesh-vsrbus-r2i-body-v1", 0x02)
	if err != nil {
		i2r.close()
		return nil, nil, err
	}
	if isInitiator {
		return i2r, r2i, nil
	}
	return r2i, i2r, nil
}

func buildStreamHalf(suite aead.Suite, prk []byte, hdrInfo, bodyInfo string, dir uint8) (*tcpStreamHalf, error) {
	need := suite.KeySize() + suite.NonceSize()
	hKM, err := hkdf.Expand(sha512.New, prk, hdrInfo, need)
	if err != nil {
		return nil, err
	}
	hdrKey := bytes.Clone(hKM[:suite.KeySize()])
	hdrIV := bytes.Clone(hKM[suite.KeySize():])
	clear(hKM)

	bKM, err := hkdf.Expand(sha512.New, prk, bodyInfo, need)
	if err != nil {
		clear(hdrKey)
		clear(hdrIV)
		return nil, err
	}
	bodyKey := bytes.Clone(bKM[:suite.KeySize()])
	bodyIV := bytes.Clone(bKM[suite.KeySize():])
	clear(bKM)

	hdrAEAD, err := suite.NewAEAD(hdrKey)
	if err != nil {
		clear(hdrKey)
		clear(hdrIV)
		clear(bodyKey)
		clear(bodyIV)
		return nil, err
	}
	bodyAEAD, err := suite.NewAEAD(bodyKey)
	if err != nil {
		clear(hdrKey)
		clear(hdrIV)
		clear(bodyKey)
		clear(bodyIV)
		return nil, err
	}
	return &tcpStreamHalf{
		hdrAEAD:  hdrAEAD,
		hdrKey:   hdrKey,
		hdrIV:    hdrIV,
		bodyAEAD: bodyAEAD,
		bodyKey:  bodyKey,
		bodyIV:   bodyIV,
		dir:      dir,
	}, nil
}

type decodedFlight1 struct {
	protoVer  uint16
	clusterID uint64
	fromIdx   protocol.ReplicaIndex
	toIdx     protocol.ReplicaIndex
	kemID     uint16
	aeadID    uint16
	nonceI    [32]byte
	epkC      []byte
	epkPQ     []byte
	bodyRaw   []byte
	sigI      []byte
}

type decodedFlight2 struct {
	ctC      []byte
	ctPQ     []byte
	nonceR   [32]byte
	sigR     []byte
	confirmR [32]byte
}

func encodeFlight1Body(in flight1BodyInput) []byte {
	var buf bytes.Buffer
	var hdr [16]byte
	binary.BigEndian.PutUint16(hdr[0:2], tcpProtoVersion)
	binary.BigEndian.PutUint64(hdr[2:10], in.clusterID)
	hdr[10] = uint8(in.fromIdx)
	hdr[11] = uint8(in.toIdx)
	binary.BigEndian.PutUint16(hdr[12:14], in.kemID)
	binary.BigEndian.PutUint16(hdr[14:16], in.aeadID)
	buf.Write(hdr[:])
	buf.Write(in.nonceI[:])
	writeLP(&buf, in.epkC)
	writeLP(&buf, in.epkPQ)
	return buf.Bytes()
}

func decodeFlight1(raw []byte) (decodedFlight1, error) {
	if len(raw) < 48 {
		return decodedFlight1{}, ErrAuthFailed
	}
	var out decodedFlight1
	out.protoVer = binary.BigEndian.Uint16(raw[0:2])
	out.clusterID = binary.BigEndian.Uint64(raw[2:10])
	out.fromIdx = protocol.ReplicaIndex(raw[10])
	out.toIdx = protocol.ReplicaIndex(raw[11])
	out.kemID = binary.BigEndian.Uint16(raw[12:14])
	out.aeadID = binary.BigEndian.Uint16(raw[14:16])
	copy(out.nonceI[:], raw[16:48])
	pos := 48
	var ok bool
	out.epkC, pos, ok = readLP(raw, pos)
	if !ok {
		return decodedFlight1{}, ErrAuthFailed
	}
	out.epkPQ, pos, ok = readLP(raw, pos)
	if !ok {
		return decodedFlight1{}, ErrAuthFailed
	}
	out.bodyRaw = raw[:pos]
	out.sigI, pos, ok = readLP(raw, pos)
	if !ok || pos != len(raw) {
		return decodedFlight1{}, ErrAuthFailed
	}
	return out, nil
}

func encodeFlight2(ctC, ctPQ []byte, nonceR [32]byte, sigR, confirmR []byte) []byte {
	var buf bytes.Buffer
	writeLP(&buf, ctC)
	writeLP(&buf, ctPQ)
	buf.Write(nonceR[:])
	writeLP(&buf, sigR)
	buf.Write(confirmR[:32])
	return buf.Bytes()
}

func decodeFlight2(raw []byte) (decodedFlight2, error) {
	var out decodedFlight2
	pos := 0
	var ok bool
	out.ctC, pos, ok = readLP(raw, pos)
	if !ok {
		return decodedFlight2{}, ErrAuthFailed
	}
	out.ctPQ, pos, ok = readLP(raw, pos)
	if !ok || pos+32 > len(raw) {
		return decodedFlight2{}, ErrAuthFailed
	}
	copy(out.nonceR[:], raw[pos:pos+32])
	pos += 32
	out.sigR, pos, ok = readLP(raw, pos)
	if !ok || pos+32 != len(raw) {
		return decodedFlight2{}, ErrAuthFailed
	}
	copy(out.confirmR[:], raw[pos:pos+32])
	return out, nil
}

func flight1SignDigest(f1Body []byte) []byte {
	h := sha512.New()
	_, _ = h.Write([]byte("ivmesh-vsrbus-f1-sig-v1"))
	_, _ = h.Write(f1Body)
	return h.Sum(nil)
}

func flight2SignDigest(f1Body, ctC, ctPQ []byte, nonceR [32]byte) []byte {
	h := sha512.New()
	_, _ = h.Write([]byte("ivmesh-vsrbus-f2-sig-v1"))
	writeLP(h, f1Body)
	writeLP(h, ctC)
	writeLP(h, ctPQ)
	_, _ = h.Write(nonceR[:])
	return h.Sum(nil)
}

func writeLP(w io.Writer, b []byte) {
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(b)))
	_, _ = w.Write(lb[:])
	_, _ = w.Write(b)
}

func readLP(raw []byte, pos int) ([]byte, int, bool) {
	if pos+4 > len(raw) {
		return nil, 0, false
	}
	n := int(binary.BigEndian.Uint32(raw[pos : pos+4]))
	pos += 4
	if n < 0 || pos+n > len(raw) {
		return nil, 0, false
	}
	return raw[pos : pos+n], pos + n, true
}

func appendLenPrefixed(base, extra []byte) []byte {
	out := make([]byte, len(base)+4+len(extra))
	copy(out, base)
	binary.BigEndian.PutUint32(out[len(base):len(base)+4], uint32(len(extra)))
	copy(out[len(base)+4:], extra)
	return out
}

func writeHSFrame(w io.Writer, payload []byte) error {
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(payload)))
	if err := writeFull(w, lb[:]); err != nil {
		return err
	}
	return writeFull(w, payload)
}

func readHSFrame(r io.Reader) ([]byte, error) {
	var lb [4]byte
	if _, err := io.ReadFull(r, lb[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(lb[:])
	if n == 0 || n > tcpMaxHandshakeSize {
		return nil, ErrAuthFailed
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

func validatePrivateListenAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%w: invalid address %q: %w", ErrPublicBindDisallowed, addr, err)
	}
	if host == "" {
		return fmt.Errorf("%w: wildcard bind %q requires AllowPublicBind", ErrPublicBindDisallowed, addr)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		if host == "localhost" {
			return nil
		}
		return fmt.Errorf("%w: non-IP bind host %q", ErrPublicBindDisallowed, host)
	}
	u := ip.Unmap()
	if u.IsLoopback() || u.IsPrivate() {
		return nil
	}
	return fmt.Errorf("%w: public address %q", ErrPublicBindDisallowed, addr)
}
