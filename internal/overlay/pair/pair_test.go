package pair

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"gosuda.org/ivmesh/internal/crypto/kem"
	"gosuda.org/ivmesh/internal/crypto/psk"
	"gosuda.org/ivmesh/internal/crypto/sign"
)

func makeTestIdentity(t *testing.T, meshID string, nodeByte byte) Identity {
	t.Helper()
	ss := sign.Default()
	pub, priv, err := ss.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("sign keygen: %v", err)
	}
	var nid [psk.NodeIDSize]byte
	nid[0] = nodeByte
	return Identity{
		MeshID:      meshID,
		NodeID:      nid,
		KEMSuiteID:  kem.SuiteP521MLKEM1024,
		SignSuiteID: ss.ID(),
		SignPubKey:  pub,
		SignPrivKey: priv,
	}
}

func TestLANCommitThenReveal512BytePSKAndSAS(t *testing.T) {
	idA := makeTestIdentity(t, "ops", 0x01)
	idB := makeTestIdentity(t, "ops", 0x02)

	cA, cB := net.Pipe()
	defer cA.Close()
	defer cB.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var resA, resB *Result
	var errA, errB error
	done := make(chan struct{})
	go func() {
		defer close(done)
		resB, errB = RunResponder(ctx, cB, idB, func(_ context.Context, _ [16]byte, _ SASInfo) (bool, error) {
			return true, nil
		}, nil)
	}()

	resA, errA = RunInitiator(ctx, cA, idA, func(_ context.Context, _ [16]byte, _ SASInfo) (bool, error) {
		return true, nil
	}, nil)
	<-done

	if errA != nil || errB != nil {
		t.Fatalf("pairing failed: errA=%v errB=%v", errA, errB)
	}
	if resA.SAS.Hex8 != resB.SAS.Hex8 || resA.SAS.Words4 != resB.SAS.Words4 || resA.SAS.Digest != resB.SAS.Digest {
		t.Fatalf("SAS mismatch: A=%+v B=%+v", resA.SAS, resB.SAS)
	}
	if resA.PSK != resB.PSK {
		t.Fatalf("derived 512-byte PSK mismatch between initiator and responder")
	}
	var zero [psk.PSKSize]byte
	if resA.PSK == zero {
		t.Fatalf("derived PSK is all zeros")
	}

	resA.Wipe()
	if resA.PSK != zero {
		t.Fatalf("Wipe failed to zero PSK")
	}
}

func TestPairingRejectsOnSASMismatchOrOperatorDecline(t *testing.T) {
	idA := makeTestIdentity(t, "ops", 0x01)
	idB := makeTestIdentity(t, "ops", 0x02)

	cA, cB := net.Pipe()
	defer cA.Close()
	defer cB.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var errB error
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, errB = RunResponder(ctx, cB, idB, func(_ context.Context, _ [16]byte, _ SASInfo) (bool, error) {
			return false, nil // operator rejects SAS!
		}, nil)
	}()

	_, errA := RunInitiator(ctx, cA, idA, func(_ context.Context, _ [16]byte, _ SASInfo) (bool, error) {
		return true, nil
	}, nil)
	<-done

	if !errors.Is(errB, ErrLocalRejectedSAS) {
		t.Fatalf("expected responder ErrLocalRejectedSAS, got %v", errB)
	}
	if !errors.Is(errA, ErrPeerRejectedSAS) {
		t.Fatalf("expected initiator ErrPeerRejectedSAS, got %v", errA)
	}
}

func TestMDNSAdvertiseAndBrowseDiscovery(t *testing.T) {
	rxConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen rx udp: %v", err)
	}
	defer rxConn.Close()

	txConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tx udp: %v", err)
	}
	defer txConn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	want := DiscoveryRecord{
		Instance: "node-alpha",
		MeshID:   "ops",
		NodeID:   "01020304",
		Addr:     netip.MustParseAddr("192.168.1.50"),
		Port:     41234,
	}

	go func() {
		_ = AdvertiseMDNS(ctx, txConn, rxConn.LocalAddr(), want, 50*time.Millisecond)
	}()

	got, err := BrowseMDNS(ctx, rxConn, "ops")
	if err != nil {
		t.Fatalf("BrowseMDNS failed: %v", err)
	}
	if got.MeshID != want.MeshID || got.Port != want.Port || got.Addr != want.Addr || got.NodeID != want.NodeID {
		t.Fatalf("discovered record mismatch: got %+v want %+v", got, want)
	}
	if got.Endpoint() != "192.168.1.50:41234" {
		t.Fatalf("unexpected endpoint: %s", got.Endpoint())
	}
}
