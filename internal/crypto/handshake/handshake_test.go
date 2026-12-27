package handshake

import (
	"bytes"
	"crypto/rand"
	"errors"
	"net"
	"testing"
	"time"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/crypto/aead"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/envelope"
	"gosuda.org/ivmesh/internal/crypto/kem"
	"gosuda.org/ivmesh/internal/crypto/psk"
	"gosuda.org/ivmesh/internal/crypto/sign"
)

type testFixture struct {
	tb     *cert.ReplicaTrustBundle
	rPrivs [][]byte
	certA  *cert.NodeCert
	privA  []byte
	certB  *cert.NodeCert
	privB  []byte
	now    int64
}

func makeFixture(t *testing.T) *testFixture {
	t.Helper()
	now := time.Now().Unix()
	ss := sign.Default()
	_, rootPriv, err := ss.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var voters []cert.ReplicaCert
	var rPrivs [][]byte
	for _, id := range []string{"r1", "r2"} {
		pub, priv, err := ss.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		rc := cert.ReplicaCert{
			MeshID: "ops", ReplicaID: id, SuiteID: ss.ID(), PubKey: pub,
			CanSignCA: true, NotBefore: now - 60, NotAfter: now + 3600, Serial: uint64(len(voters) + 1),
		}
		if err := cert.SignReplicaCert(rand.Reader, &rc, ss.ID(), rootPriv); err != nil {
			t.Fatal(err)
		}
		voters = append(voters, rc)
		rPrivs = append(rPrivs, priv)
	}
	tb := &cert.ReplicaTrustBundle{
		RootEpoch: 1, MeshID: "ops", RequiredQuorum: 2,
		ActiveVotingReplicaCerts: voters,
		NotBefore:                now - 60, NotAfter: now + 3600,
	}
	if err := cert.SignTrustBundle(rand.Reader, tb, ss.ID(), rootPriv); err != nil {
		t.Fatal(err)
	}
	issueNode := func(seed byte, ip string, serial uint64) (*cert.NodeCert, []byte) {
		pub, priv, err := ss.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		var nid [cert.NodeIDSize]byte
		var dh [cert.DestHashSize]byte
		nid[0] = seed
		dh[0] = seed
		nc := &cert.NodeCert{
			MeshID: "ops", NodeID: nid, IdentitySuiteID: ss.ID(), IdentityPubKey: pub,
			IVNPDestHash: dh, MeshIPv4: ip, NotBefore: now - 60, NotAfter: now + 3600, Serial: serial, KeyEpoch: 1,
		}
		s1, err := cert.SignNodeCert(rand.Reader, nc, "r1", ss.ID(), rPrivs[0])
		if err != nil {
			t.Fatal(err)
		}
		s2, err := cert.SignNodeCert(rand.Reader, nc, "r2", ss.ID(), rPrivs[1])
		if err != nil {
			t.Fatal(err)
		}
		nc.QuorumSigs = []cert.QuorumSignature{s1, s2}
		return nc, priv
	}
	cA, pA := issueNode(0x01, "10.240.0.10", 10)
	cB, pB := issueNode(0x02, "10.240.0.20", 20)
	return &testFixture{tb: tb, rPrivs: rPrivs, certA: cA, privA: pA, certB: cB, privB: pB, now: now}
}

func TestFullHandshakeAndRekey(t *testing.T) {
	fix := makeFixture(t)
	suites := []uint16{kem.SuiteP521MLKEM1024, kem.SuiteX448SNTRUP1277}

	for _, kemID := range suites {
		verifyHandshakeAndRekeyForSuite(t, fix, kemID)
	}
}

func verifyHandshakeAndRekeyForSuite(t *testing.T, fix *testFixture, kemID uint16) {
	t.Helper()
	c1, c2 := net.Pipe()
	cfgA := Config{
		MeshID: "ops", KEMSuiteID: kemID, OfferedAEADs: aead.SupportedIDs(),
		LocalCert: fix.certA, LocalPrivKey: fix.privA, TrustBundle: fix.tb,
		Rand: rand.Reader, RemoteDestHash: &fix.certB.IVNPDestHash,
	}
	cfgB := Config{
		MeshID: "ops", KEMSuiteID: kemID, PreferredAEADs: []uint16{aead.SuiteXChaCha20Poly1305},
		LocalCert: fix.certB, LocalPrivKey: fix.privB, TrustBundle: fix.tb,
		Rand: rand.Reader, RemoteDestHash: &fix.certA.IVNPDestHash,
	}

	var sessA, sessB *SessionState
	var errA, errB error
	done := make(chan struct{})
	go func() {
		defer close(done)
		sessB, errB = Respond(c2, cfgB, 200)
	}()
	sessA, errA = Initiate(c1, cfgA, 100)
	<-done
	_ = c1.Close()
	_ = c2.Close()
	if errA != nil || errB != nil {
		t.Fatalf("kem=0x%04x handshake failed: A=%v B=%v", kemID, errA, errB)
	}
	defer sessA.Clear()
	defer sessB.Clear()

	if sessA.SelectedAEAD != aead.SuiteXChaCha20Poly1305 || sessB.SelectedAEAD != aead.SuiteXChaCha20Poly1305 {
		t.Fatalf("AEAD negotiation mismatch")
	}
	verifySessionMessage(t, sessA, sessB, "ping-cat5")

	verifySoftRekeyWithRenewal(t, fix, kemID, rekeyPeer{cfg: cfgA, sess: sessA}, rekeyPeer{cfg: cfgB, sess: sessB})
}

type rekeyPeer struct {
	cfg  Config
	sess *SessionState
}

func verifySessionMessage(t *testing.T, tx, rx *SessionState, msg string) {
	t.Helper()
	pkt, _, err := tx.Cipher.SealFrame(nil, envelope.FrameData, []byte(msg))
	if err != nil {
		t.Fatal(err)
	}
	_, pt, _, err := rx.Cipher.OpenFrame(nil, pkt)
	if err != nil || string(pt) != msg {
		t.Fatalf("decrypt %q failed: %v", msg, err)
	}
}

func verifySoftRekeyWithRenewal(t *testing.T, fix *testFixture, kemID uint16, peerA, peerB rekeyPeer) {
	t.Helper()
	rc1, rc2 := net.Pipe()
	renewedA := *fix.certA
	renewedA.Serial = 11
	renewedA.NotAfter = fix.now + 7200
	renewedA.QuorumSigs = nil
	ss := sign.Default()
	rs1, _ := cert.SignNodeCert(rand.Reader, &renewedA, "r1", ss.ID(), fix.rPrivs[0])
	rs2, _ := cert.SignNodeCert(rand.Reader, &renewedA, "r2", ss.ID(), fix.rPrivs[1])
	renewedA.QuorumSigs = []cert.QuorumSignature{rs1, rs2}

	var rkA, rkB *SessionState
	var errA, errB error
	done := make(chan struct{})
	go func() {
		defer close(done)
		rkB, errB = RespondRekey(rc2, peerB.cfg, peerB.sess, 201, nil)
	}()
	rkA, errA = InitiateRekey(rc1, peerA.cfg, peerA.sess, 101, &renewedA)
	<-done
	_ = rc1.Close()
	_ = rc2.Close()
	if errA != nil || errB != nil {
		t.Fatalf("kem=0x%04x rekey failed: A=%v B=%v", kemID, errA, errB)
	}
	defer rkA.Clear()
	defer rkB.Clear()
	if rkB.PeerCert.Serial != 11 || rkA.RekeyEpoch != 1 || rkB.RekeyEpoch != 1 {
		t.Fatalf("rekey state mismatch")
	}
	verifySessionMessage(t, rkB, rkA, "after-rekey")
}

func TestHandshakePSKAndMismatchFailClosed(t *testing.T) {
	fix := makeFixture(t)
	var secret [psk.PSKSize]byte
	_, _ = rand.Read(secret[:])
	pairID := psk.PairID("ops", fix.certA.NodeID, fix.certB.NodeID)
	slotA := psk.NewRatchetSlot(0, secret)
	slotB := psk.NewRatchetSlot(0, secret)
	// Advance A so B must tentatively step forward 0 -> 1.
	if _, err := slotA.Advance(pairID); err != nil {
		t.Fatal(err)
	}

	lookup := func(s *psk.RatchetSlot) func([]byte) *psk.RatchetSlot {
		return func(pid []byte) *psk.RatchetSlot {
			if bytes.Equal(pid, pairID) {
				return s
			}
			return nil
		}
	}

	cfgA := Config{
		MeshID: "ops", KEMSuiteID: kem.SuiteP521MLKEM1024,
		LocalCert: fix.certA, LocalPrivKey: fix.privA, TrustBundle: fix.tb,
		Rand: rand.Reader, PSKLookup: lookup(slotA),
	}
	cfgB := Config{
		MeshID: "ops", KEMSuiteID: kem.SuiteP521MLKEM1024,
		LocalCert: fix.certB, LocalPrivKey: fix.privB, TrustBundle: fix.tb,
		Rand: rand.Reader, PSKLookup: lookup(slotB),
	}

	c1, c2 := net.Pipe()
	var sessA, sessB *SessionState
	var errA, errB error
	done := make(chan struct{})
	go func() {
		defer close(done)
		sessB, errB = Respond(c2, cfgB, 302)
	}()
	sessA, errA = InitiateWithPSK(c1, cfgA, fix.certB.NodeID, 301)
	<-done
	_ = c1.Close()
	_ = c2.Close()
	if errA != nil || errB != nil {
		t.Fatalf("PSK handshake failed: A=%v B=%v", errA, errB)
	}
	defer sessA.Clear()
	defer sessB.Clear()
	if !sessA.PSKApplied || !sessB.PSKApplied {
		t.Fatal("expected PSKApplied=true")
	}
	if slotB.Epoch != 1 || !slotB.HasPrev {
		t.Fatal("expected B to commit tentative epoch 1 on HandshakeCommit")
	}

	// Mismatch: A has no PSK, B requires PSK -> must fail closed.
	cfgANoPSK := cfgA
	cfgANoPSK.PSKLookup = nil
	c1, c2 = net.Pipe()
	done = make(chan struct{})
	go func() {
		defer close(done)
		defer c2.Close()
		_, errB = Respond(c2, cfgB, 402)
	}()
	_, errA = Initiate(c1, cfgANoPSK, 401)
	<-done
	_ = c1.Close()
	_ = c2.Close()
	if !errors.Is(errB, psk.ErrPSKRequired) {
		t.Fatalf("expected ErrPSKRequired on responder, got %v (A=%v)", errB, errA)
	}

	// Glare resolution check.
	if !ShouldKeepDial(fix.certB.NodeID, fix.certA.NodeID) || ShouldKeepDial(fix.certA.NodeID, fix.certB.NodeID) {
		t.Fatal("ShouldKeepDial violated lexicographically greater NodeID rule")
	}
}

func TestHandshakeRejectsSelfReflection(t *testing.T) {
	fix := makeFixture(t)
	cfgSelf := Config{
		MeshID: "ops", KEMSuiteID: kem.SuiteP521MLKEM1024,
		LocalCert: fix.certA, LocalPrivKey: fix.privA, TrustBundle: fix.tb,
		Rand: rand.Reader,
	}
	c1, c2 := net.Pipe()
	var errI, errR error
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer c2.Close()
		_, errR = Respond(c2, cfgSelf, 502)
	}()
	_, errI = Initiate(c1, cfgSelf, 501)
	<-done
	_ = c1.Close()
	if !errors.Is(errR, ErrReflection) {
		t.Fatalf("expected ErrReflection on responder, got %v (I=%v)", errR, errI)
	}
	// InitiateWithPSK self-reflection check.
	c1, c2 = net.Pipe()
	done = make(chan struct{})
	go func() {
		defer close(done)
		defer c2.Close()
		_, errR = Respond(c2, cfgSelf, 504)
	}()
	_, errI = InitiateWithPSK(c1, cfgSelf, fix.certA.NodeID, 503)
	<-done
	_ = c1.Close()
	if !errors.Is(errR, ErrReflection) {
		t.Fatalf("expected ErrReflection on InitiateWithPSK responder, got %v (I=%v)", errR, errI)
	}
}

func TestRekeyCRLRevocationPreservationProvisionalAndWireSize(t *testing.T) {
	fix := makeFixture(t)
	verifyLargeSLHDSAHandshakeResp(t, fix)
	cfgA, cfgB, rkA, rkB := establishAndVerifyCRLPreservingRekey(t, fix)
	defer rkA.Clear()
	defer rkB.Clear()
	verifyRevokedPeerRekeyRejected(t, fix, cfgB, rkB)
	verifyDroppedRekeyCommitProvisional(t, cfgA, cfgB, rkA, rkB)
	verifyCRLSyncRoundTrip(t, cfgB.CRL)
}

func verifyLargeSLHDSAHandshakeResp(t *testing.T, fix *testFixture) {
	t.Helper()
	largeCert := *fix.certB
	largeCert.QuorumSigs = []cert.QuorumSignature{
		{SignerReplicaID: "r1", SuiteID: sign.SuiteSLHDSASHAKE256f, Signature: bytes.Repeat([]byte{0x11}, 49856)},
		{SignerReplicaID: "r2", SuiteID: sign.SuiteSLHDSASHAKE256f, Signature: bytes.Repeat([]byte{0x22}, 49856)},
		{SignerReplicaID: "r3", SuiteID: sign.SuiteSLHDSASHAKE256f, Signature: bytes.Repeat([]byte{0x33}, 49856)},
	}
	bigResp := HandshakeResp{
		SelectedAEAD: aead.SuiteAES256GCM,
		CTClassical:  make([]byte, 133),
		CTPQ:         make([]byte, 1568),
		SessionIDR:   77,
		NodeCertR:    &largeCert,
		Signature:    bytes.Repeat([]byte{0x44}, 49856),
	}
	var wireBuf bytes.Buffer
	if err := marshalMsg(&wireBuf, MsgHandshakeResp, &bigResp); err != nil {
		t.Fatalf("SLH-DSA-256f 3-of-5 HandshakeResp exceeded MaxFrameSize: %v", err)
	}
	var decodedResp HandshakeResp
	if err := unmarshalMsg(&wireBuf, MsgHandshakeResp, &decodedResp); err != nil {
		t.Fatalf("unmarshalMsg SLH-DSA-256f HandshakeResp: %v", err)
	}
	if len(decodedResp.NodeCertR.QuorumSigs) != 3 || len(decodedResp.Signature) != 49856 {
		t.Fatalf("unexpected decoded SLH-DSA-256f frame sizes")
	}
}

func establishAndVerifyCRLPreservingRekey(t *testing.T, fix *testFixture) (Config, Config, *SessionState, *SessionState) {
	t.Helper()
	crlA := &cert.CRL{MeshID: "ops", CRLEpoch: 4, IssuedAt: fix.now, ExpiresAt: fix.now + 3600}
	crlB := &cert.CRL{MeshID: "ops", CRLEpoch: 6, IssuedAt: fix.now, ExpiresAt: fix.now + 3600}
	cfgA := Config{
		MeshID: "ops", KEMSuiteID: kem.SuiteP521MLKEM1024, OfferedAEADs: aead.SupportedIDs(),
		LocalCert: fix.certA, LocalPrivKey: fix.privA, TrustBundle: fix.tb, CRL: crlA, Rand: rand.Reader,
	}
	cfgB := Config{
		MeshID: "ops", KEMSuiteID: kem.SuiteP521MLKEM1024, PreferredAEADs: aead.SupportedIDs(),
		LocalCert: fix.certB, LocalPrivKey: fix.privB, TrustBundle: fix.tb, CRL: crlB, Rand: rand.Reader,
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	var sessA, sessB *SessionState
	var errA, errB error
	done := make(chan struct{})
	go func() {
		defer close(done)
		sessB, errB = Respond(c2, cfgB, 200)
	}()
	sessA, errA = Initiate(c1, cfgA, 100)
	<-done
	if errA != nil || errB != nil {
		t.Fatalf("initial handshake: A=%v B=%v", errA, errB)
	}
	defer sessA.Clear()
	defer sessB.Clear()

	cfgA.CRL = &cert.CRL{MeshID: "ops", CRLEpoch: 5, IssuedAt: fix.now, ExpiresAt: fix.now + 3600}
	cfgB.CRL = &cert.CRL{MeshID: "ops", CRLEpoch: 8, IssuedAt: fix.now, ExpiresAt: fix.now + 3600}
	var rkA, rkB *SessionState
	done = make(chan struct{})
	go func() {
		defer close(done)
		rkB, errB = RespondRekey(c2, cfgB, sessB, 201, nil)
	}()
	rkA, errA = InitiateRekey(c1, cfgA, sessA, 101, nil)
	<-done
	if errA != nil || errB != nil {
		t.Fatalf("rekey: A=%v B=%v", errA, errB)
	}
	if rkA.RemoteCRLEpoch != 8 || rkA.RemoteCRLDigest != cfgB.CRL.SummaryDigest() {
		t.Fatalf("initiator RemoteCRL lost on rekey: epoch=%d", rkA.RemoteCRLEpoch)
	}
	if rkB.RemoteCRLEpoch != 5 || rkB.RemoteCRLDigest != cfgA.CRL.SummaryDigest() {
		t.Fatalf("responder RemoteCRL lost on rekey: epoch=%d", rkB.RemoteCRLEpoch)
	}
	return cfgA, cfgB, rkA, rkB
}

func verifyRevokedPeerRekeyRejected(t *testing.T, fix *testFixture, cfgB Config, rkB *SessionState) {
	t.Helper()
	cfgBRevoked := cfgB
	cfgBRevoked.CRL = &cert.CRL{
		MeshID: "ops", CRLEpoch: 9, IssuedAt: fix.now, ExpiresAt: fix.now + 3600,
		RevokedSerials: []uint64{fix.certA.Serial},
	}
	p1, p2 := net.Pipe()
	_, errRev := RespondRekey(p2, cfgBRevoked, rkB, 202, nil)
	_ = p1.Close()
	_ = p2.Close()
	if !errors.Is(errRev, cert.ErrRevoked) {
		t.Fatalf("expected cert.ErrRevoked on revoked peer rekey, got %v", errRev)
	}
}

func verifyDroppedRekeyCommitProvisional(t *testing.T, cfgA, cfgB Config, rkA, rkB *SessionState) {
	t.Helper()
	iConn, iProxy := net.Pipe()
	rProxy, rConn := net.Pipe()
	go func() {
		defer rProxy.Close()
		defer iProxy.Close()
		mt, pl, err := ReadFrame(iProxy)
		if err != nil {
			return
		}
		_ = WriteFrame(rProxy, mt, pl)
		mt, pl, err = ReadFrame(rProxy)
		if err != nil {
			return
		}
		_ = WriteFrame(iProxy, mt, pl)
		_, _, _ = ReadFrame(iProxy)
	}()

	var provisional *SessionState
	cfgBProv := cfgB
	cfgBProv.OnProvisionalRekey = func(s *SessionState) {
		provisional = s
	}
	done := make(chan struct{})
	var rkA2 *SessionState
	var errA2, errB2 error
	go func() {
		defer close(done)
		_, errB2 = RespondRekey(rConn, cfgBProv, rkB, 203, nil)
	}()
	rkA2, errA2 = InitiateRekey(iConn, cfgA, rkA, 103, nil)
	<-done
	_ = iConn.Close()
	_ = rConn.Close()
	if errA2 != nil {
		t.Fatalf("initiator rekey failed: %v", errA2)
	}
	defer rkA2.Clear()
	if !errors.Is(errB2, ErrRekeyCommitDropped) {
		t.Fatalf("expected ErrRekeyCommitDropped on responder, got %v", errB2)
	}
	if provisional == nil {
		t.Fatal("expected OnProvisionalRekey to receive provisional session")
	}
	defer provisional.Clear()
	pkt, _, err := rkA2.Cipher.SealFrame(nil, envelope.FrameData, []byte("hello-after-dropped-commit"))
	if err != nil {
		t.Fatalf("SealFrame on initiator new session: %v", err)
	}
	ft, pt, _, err := provisional.Cipher.OpenFrame(nil, pkt)
	if err != nil || ft != envelope.FrameData || string(pt) != "hello-after-dropped-commit" {
		t.Fatalf("provisional RX failed to decrypt first packet: ft=%d pt=%q err=%v", ft, string(pt), err)
	}
	provisional.ConfirmProvisional()
}

func verifyCRLSyncRoundTrip(t *testing.T, crl *cert.CRL) {
	t.Helper()
	var crlBuf bytes.Buffer
	if err := WriteCRLSyncReq(&crlBuf, CRLSyncReq{MeshID: "ops", HaveEpoch: 3}); err != nil {
		t.Fatalf("WriteCRLSyncReq: %v", err)
	}
	gotReq, err := ReadCRLSyncReq(&crlBuf)
	if err != nil || gotReq.MeshID != "ops" || gotReq.HaveEpoch != 3 {
		t.Fatalf("ReadCRLSyncReq: %+v err=%v", gotReq, err)
	}
	if err := WriteCRLSyncResp(&crlBuf, CRLSyncResp{CRL: crl}); err != nil {
		t.Fatalf("WriteCRLSyncResp: %v", err)
	}
	gotResp, err := ReadCRLSyncResp(&crlBuf)
	if err != nil || gotResp.CRL == nil || gotResp.CRL.CRLEpoch != 8 {
		t.Fatalf("ReadCRLSyncResp: %+v err=%v", gotResp, err)
	}
}

func TestPeerStreamFramePaddingAndBounds(t *testing.T) {
	if envelope.SoftRekeyMax+StreamTimeout+envelope.RekeyOverlapTime >= envelope.HardRekeyTime {
		t.Fatalf("rekey safety bound violated: %v + %v + %v >= %v",
			envelope.SoftRekeyMax, StreamTimeout, envelope.RekeyOverlapTime, envelope.HardRekeyTime)
	}
	var digest [32]byte
	digest[0] = 0x55
	verifyRekeyInitPaddingDistribution(t, digest)
	verifyBoundaryFramePadding(t, digest)
	verifyOversizedPaddingRejected(t, digest)
}

func verifyRekeyInitPaddingDistribution(t *testing.T, digest [32]byte) {
	t.Helper()
	var snd, rcv [cert.NodeIDSize]byte
	snd[0] = 0x10
	rcv[0] = 0x20
	var pskMeta [25]byte
	pskMeta[0] = 1
	var mac [64]byte
	mac[0] = 0xaa

	rk := RekeyInit{
		SenderNodeID:          snd,
		ReceiverNodeID:        rcv,
		PrevLocalRxSessionID:  11,
		PrevRemoteRxSessionID: 22,
		RekeyEpoch:            3,
		NewSessionIDI:         33,
		EphemPubC:             bytes.Repeat([]byte{0x07}, 133),
		EphemPubPQ:            bytes.Repeat([]byte{0x08}, 1568),
		PSKMeta:               pskMeta,
		CRLEpoch:              9,
		CRLDigest:             digest,
		MAC:                   mac,
	}

	lengths := make(map[int]struct{}, 64)
	for i := range 64 {
		rawWire := verifySinglePaddedRekeyInit(t, i, &rk)
		lengths[len(rawWire)] = struct{}{}
	}
	if len(lengths) < 16 {
		t.Fatalf("expected >= 16 distinct RekeyInit wire lengths across 64 samples, got %d", len(lengths))
	}
}

func verifySinglePaddedRekeyInit(t *testing.T, i int, rk *RekeyInit) []byte {
	t.Helper()
	var wire bytes.Buffer
	if err := marshalMsg(&wire, MsgRekeyInit, rk); err != nil {
		t.Fatalf("marshalMsg RekeyInit[%d]: %v", i, err)
	}
	rawWire := wire.Bytes()
	if len(rawWire) < 5 || len(rawWire)-4 > MaxFrameSize {
		t.Fatalf("RekeyInit[%d] frame size out of bounds: total=%d", i, len(rawWire))
	}
	verifyRawFramePadding(t, i, rawWire)
	var decoded RekeyInit
	if err := unmarshalMsg(bytes.NewReader(rawWire), MsgRekeyInit, &decoded); err != nil {
		t.Fatalf("unmarshalMsg[%d]: %v", i, err)
	}
	if !rekeyInitMatches(&decoded, rk) {
		t.Fatalf("RekeyInit[%d] round-trip mismatch", i)
	}
	return rawWire
}

func verifyRawFramePadding(t *testing.T, i int, rawWire []byte) {
	t.Helper()
	gotType, payload, err := ReadFrame(bytes.NewReader(rawWire))
	if err != nil || gotType != MsgRekeyInit {
		t.Fatalf("ReadFrame[%d]: type=0x%02x err=%v", i, gotType, err)
	}
	var pf v1alpha1.PeerStreamFrame
	if err := pf.UnmarshalVT(payload); err != nil {
		t.Fatalf("UnmarshalVT[%d]: %v", i, err)
	}
	if len(pf.Padding) > maxFramePadding {
		t.Fatalf("RekeyInit[%d] padding len=%d > %d", i, len(pf.Padding), maxFramePadding)
	}
	for idx, b := range pf.Padding {
		if b != 0 {
			t.Fatalf("RekeyInit[%d] non-zero padding byte at %d: 0x%02x", i, idx, b)
		}
	}
}

func rekeyInitMatches(got, want *RekeyInit) bool {
	return got.SenderNodeID == want.SenderNodeID &&
		got.ReceiverNodeID == want.ReceiverNodeID &&
		got.RekeyEpoch == want.RekeyEpoch &&
		got.NewSessionIDI == want.NewSessionIDI &&
		got.MAC == want.MAC &&
		bytes.Equal(got.EphemPubPQ, want.EphemPubPQ)
}

func buildExactSizedCommit(t *testing.T, digest [32]byte, avail int) HandshakeCommit {
	t.Helper()
	probe := HandshakeCommit{ConfirmI: digest}
	basePF, err := toProtoFrame(MsgHandshakeCommit, &probe)
	if err != nil {
		t.Fatal(err)
	}
	targetSize := MaxFrameSize - 1 - avail
	sigLen := max(targetSize-basePF.SizeVT()-4, 0)
	for delta := -16; delta <= 16; delta++ {
		candLen := sigLen + delta
		if candLen < 0 {
			continue
		}
		cand := HandshakeCommit{
			Signature: make([]byte, candLen),
			ConfirmI:  digest,
		}
		pf, err := toProtoFrame(MsgHandshakeCommit, &cand)
		if err != nil {
			t.Fatal(err)
		}
		if pf.SizeVT() == targetSize {
			return cand
		}
	}
	t.Fatalf("failed to construct exact boundary frame for avail=%d (target=%d)", avail, targetSize)
	return HandshakeCommit{}
}

func verifyBoundaryFramePadding(t *testing.T, digest [32]byte) {
	t.Helper()
	boundaryCases := []struct {
		avail      int
		wantMaxPad int
	}{
		{0, 0},
		{2, 0},
		{3, 1},
		{129, 127},
		{130, 127},
		{131, 128},
		{258, 255},
	}
	for _, bc := range boundaryCases {
		if got := maxPaddingForAvailable(bc.avail); got != bc.wantMaxPad {
			t.Fatalf("maxPaddingForAvailable(%d)=%d, want %d", bc.avail, got, bc.wantMaxPad)
		}
		exactMsg := buildExactSizedCommit(t, digest, bc.avail)
		for trial := range 32 {
			var buf bytes.Buffer
			if err := marshalMsg(&buf, MsgHandshakeCommit, &exactMsg); err != nil {
				t.Fatalf("avail=%d trial=%d marshalMsg failed: %v", bc.avail, trial, err)
			}
			if frameLen := buf.Len() - 4; frameLen > MaxFrameSize {
				t.Fatalf("avail=%d trial=%d frameLen=%d exceeded MaxFrameSize=%d", bc.avail, trial, frameLen, MaxFrameSize)
			}
			var decoded HandshakeCommit
			if err := unmarshalMsg(&buf, MsgHandshakeCommit, &decoded); err != nil {
				t.Fatalf("avail=%d trial=%d unmarshalMsg failed: %v", bc.avail, trial, err)
			}
			if len(decoded.Signature) != len(exactMsg.Signature) || decoded.ConfirmI != exactMsg.ConfirmI {
				t.Fatalf("avail=%d trial=%d round-trip mismatch", bc.avail, trial)
			}
		}
	}
}

func verifyOversizedPaddingRejected(t *testing.T, digest [32]byte) {
	t.Helper()
	for _, badPadLen := range []int{256, 1024} {
		pf := &v1alpha1.PeerStreamFrame{
			Payload: &v1alpha1.PeerStreamFrame_RekeyCommit{
				RekeyCommit: &v1alpha1.RekeyCommit{
					ConfirmI: append([]byte(nil), digest[:]...),
				},
			},
			Padding: make([]byte, badPadLen),
		}
		rawPayload, err := pf.MarshalVT()
		if err != nil {
			t.Fatalf("MarshalVT(pad=%d): %v", badPadLen, err)
		}
		var rc RekeyCommit
		if err := unmarshalPayload(MsgRekeyCommit, rawPayload, &rc); !errors.Is(err, ErrMalformedWireFrame) {
			t.Fatalf("expected ErrMalformedWireFrame for padding=%d via unmarshalPayload, got %v", badPadLen, err)
		}
		var wire bytes.Buffer
		if err := WriteFrame(&wire, MsgRekeyCommit, rawPayload); err != nil {
			t.Fatalf("WriteFrame(pad=%d): %v", badPadLen, err)
		}
		if err := unmarshalMsg(&wire, MsgRekeyCommit, &rc); !errors.Is(err, ErrMalformedWireFrame) {
			t.Fatalf("expected ErrMalformedWireFrame for padding=%d via unmarshalMsg, got %v", badPadLen, err)
		}
	}
}
