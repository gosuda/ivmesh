package handshake

import (
	"bytes"
	"crypto/rand"
	"errors"
	"net"
	"testing"
	"time"

	"gosuda.org/ivmesh/internal/crypto/aead"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/envelope"
	"gosuda.org/ivmesh/internal/crypto/kem"
	"gosuda.org/ivmesh/internal/crypto/psk"
	"gosuda.org/ivmesh/internal/crypto/sign"
)

type testFixture struct {
	tb       *cert.ReplicaTrustBundle
	rPrivs   [][]byte
	certA    *cert.NodeCert
	privA    []byte
	certB    *cert.NodeCert
	privB    []byte
	now      int64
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

		// Verify bidirectional encrypted data transfer.
		pkt, _, err := sessA.Cipher.SealFrame(nil, envelope.FrameData, []byte("ping-cat5"))
		if err != nil {
			t.Fatal(err)
		}
		_, pt, _, err := sessB.Cipher.OpenFrame(nil, pkt)
		if err != nil || !bytes.Equal(pt, []byte("ping-cat5")) {
			t.Fatalf("post-handshake decrypt failed: %v", err)
		}

		// Hitless soft rekey with cert renewal on Initiator.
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
		done = make(chan struct{})
		go func() {
			defer close(done)
			rkB, errB = RespondRekey(rc2, cfgB, sessB, 201, nil)
		}()
		rkA, errA = InitiateRekey(rc1, cfgA, sessA, 101, &renewedA)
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
		pkt2, _, err := rkB.Cipher.SealFrame(nil, envelope.FrameData, []byte("after-rekey"))
		if err != nil {
			t.Fatal(err)
		}
		_, pt2, _, err := rkA.Cipher.OpenFrame(nil, pkt2)
		if err != nil || !bytes.Equal(pt2, []byte("after-rekey")) {
			t.Fatalf("post-rekey decrypt failed: %v", err)
		}
	}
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
