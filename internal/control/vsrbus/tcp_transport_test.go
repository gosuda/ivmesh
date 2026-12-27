package vsrbus

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/supervsr/replication/protocol"

	"gosuda.org/ivmesh/internal/crypto/aead"
	"gosuda.org/ivmesh/internal/crypto/kem"
	"gosuda.org/ivmesh/internal/crypto/sign"
)

func reserveLocalTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserveLocalTCP: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func makeValidVSRFrame(t *testing.T, group protocol.GroupID, cmd protocol.Command, replica protocol.ReplicaIndex, body []byte) []byte {
	t.Helper()
	pool, err := protocol.NewFramePool(4, 65536)
	if err != nil {
		t.Fatalf("NewFramePool: %v", err)
	}
	f, err := pool.Acquire(uint32(len(body)))
	if err != nil {
		t.Fatalf("FramePool.Acquire: %v", err)
	}
	defer f.Release()
	b, err := f.Body()
	if err != nil {
		t.Fatalf("Frame.Body: %v", err)
	}
	copy(b, body)
	hdr := protocol.Header{
		Group:    group,
		Command:  cmd,
		Author:   replica,
		Release:  1,
		Protocol: protocol.ProtocolVersion,
	}
	if err := f.Seal(&hdr, protocol.ChecksumAEGIS128L); err != nil {
		t.Fatalf("Frame.Seal: %v", err)
	}
	raw, err := f.Bytes()
	if err != nil {
		t.Fatalf("Frame.Bytes: %v", err)
	}
	return bytes.Clone(raw)
}

func TestTCPTransportRejectsPublicBindByDefault(t *testing.T) {
	s := sign.Default()
	_, priv, _ := s.GenerateKey(rand.Reader)
	var group protocol.GroupID
	group[15] = 1
	bus, err := NewBus(Config{
		LocalIndex:        0,
		MemberCount:       2,
		Group:             group,
		MessageSizeMax:    65536,
		ChecksumAlgorithm: protocol.ChecksumAEGIS128L,
	})
	if err != nil {
		t.Fatalf("NewBus: %v", err)
	}
	defer bus.Close()
	_, err = NewTCPTransport(TCPTransportConfig{
		ClusterID:      1,
		LocalIndex:     0,
		ListenAddr:     "0.0.0.0:0",
		SignSuiteID:    s.ID(),
		SignPrivKey:    priv,
		MessageSizeMax: 65536,
		Bus:            bus,
	})
	if !errors.Is(err, ErrPublicBindDisallowed) {
		t.Fatalf("expected ErrPublicBindDisallowed for 0.0.0.0:0, got %v", err)
	}
}

func startWireTapProxy(t *testing.T, targetAddr string) (string, func() []byte) {
	t.Helper()
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	t.Cleanup(func() { _ = proxyLn.Close() })

	var capturedMu sync.Mutex
	var capturedWire bytes.Buffer
	go func() {
		for {
			cIn, err := proxyLn.Accept()
			if err != nil {
				return
			}
			go pipeTapConn(cIn, targetAddr, &capturedMu, &capturedWire)
		}
	}()
	return proxyLn.Addr().String(), func() []byte {
		capturedMu.Lock()
		defer capturedMu.Unlock()
		return bytes.Clone(capturedWire.Bytes())
	}
}

func pipeTapConn(in net.Conn, targetAddr string, mu *sync.Mutex, bufOut *bytes.Buffer) {
	defer in.Close()
	out, err := net.DialTimeout("tcp", targetAddr, 2*time.Second)
	if err != nil {
		return
	}
	defer out.Close()
	var wg sync.WaitGroup
	wg.Add(2)
	copyTap := func(dst io.Writer, src io.Reader) {
		defer wg.Done()
		buf := make([]byte, 4096)
		for {
			n, rerr := src.Read(buf)
			if n > 0 {
				mu.Lock()
				bufOut.Write(buf[:n])
				mu.Unlock()
				_, _ = dst.Write(buf[:n])
			}
			if rerr != nil {
				return
			}
		}
	}
	go copyTap(out, in)
	go copyTap(in, out)
	wg.Wait()
}

func assertClientRouting(t *testing.T, group protocol.GroupID, bus1 *Bus, tr0, tr1 *TCPTransport, gotOn0 <-chan []byte) {
	t.Helper()
	var cid protocol.ClientID
	cid[0] = 0xAA
	cid[15] = 0x55
	clientReplyCh := make(chan []byte, 4)
	// Retain raw directly without cloning to verify DeliverClientReply honors
	// AttachLocalClient's async slice-ownership contract across rxPTBuf reuse.
	bus1.AttachLocalClient(cid, func(_ protocol.ReplicaIndex, raw []byte) {
		clientReplyCh <- raw
	})

	reqFrame := makeValidVSRFrame(t, group, protocol.CommandRequest, 1, []byte("client-req-body"))
	if err := tr1.WriteClientRequest(0, cid, reqFrame); err != nil {
		t.Fatalf("tr1.WriteClientRequest: %v", err)
	}
	waitFrameContaining(t, gotOn0, []byte("client-req-body"), "forwarded client request on replica 0")

	replyFrame1 := makeValidVSRFrame(t, group, protocol.CommandReply, 0, []byte("client-reply-body-1"))
	replyFrame2 := makeValidVSRFrame(t, group, protocol.CommandReply, 0, []byte("client-reply-body-2-overwrite"))
	if err := tr0.WriteClient(cid, replyFrame1); err != nil {
		t.Fatalf("tr0.WriteClient(1): %v", err)
	}
	var got1 []byte
	select {
	case got1 = <-clientReplyCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for first client reply on replica 1")
	}
	if err := tr0.WriteClient(cid, replyFrame2); err != nil {
		t.Fatalf("tr0.WriteClient(2): %v", err)
	}
	waitFrameContaining(t, clientReplyCh, []byte("client-reply-body-2-overwrite"), "second routed client reply on replica 1")
	if !bytes.Equal(got1, replyFrame1) {
		t.Fatalf("retained first client reply slice was corrupted after rxPTBuf reuse")
	}
}

func waitFrameContaining(t *testing.T, ch <-chan []byte, needle []byte, desc string) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case got := <-ch:
			if bytes.Contains(got, needle) {
				return
			}
		case <-deadline:
			t.Fatalf("timed out waiting for %s", desc)
		}
	}
}

func assertActiveProbeSilentClose(t *testing.T, addr0 string) {
	t.Helper()
	probeConn, err := net.DialTimeout("tcp", addr0, 2*time.Second)
	if err != nil {
		t.Fatalf("dial active probe: %v", err)
	}
	defer probeConn.Close()
	var junkLen [4]byte
	binary.BigEndian.PutUint32(junkLen[:], 16)
	_, _ = probeConn.Write(append(junkLen[:], []byte("GET / HTTP/1.1\r\n")...))
	_ = probeConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var resp [64]byte
	n, rerr := probeConn.Read(resp[:])
	if n != 0 || rerr == nil {
		t.Fatalf("expected silent close on unauthenticated probe, got n=%d err=%v", n, rerr)
	}
}

func TestTCPTransportMutualAuthZeroPlaintextGlareAndClientRouting(t *testing.T) {
	s := sign.Default()
	pub0, priv0, _ := s.GenerateKey(rand.Reader)
	pub1, priv1, _ := s.GenerateKey(rand.Reader)

	var group protocol.GroupID
	group[15] = 7
	var m0, m1 protocol.MemberID
	m0[15] = 1
	m1[15] = 2

	addr0 := reserveLocalTCP(t)
	addr1 := reserveLocalTCP(t)
	proxyAddr, readWireDump := startWireTapProxy(t, addr0)

	bus0, err := NewBus(Config{
		LocalIndex: 0, MemberCount: 2, Group: group, MessageSizeMax: 65536, ChecksumAlgorithm: protocol.ChecksumAEGIS128L,
	})
	if err != nil {
		t.Fatalf("NewBus 0: %v", err)
	}
	defer bus0.Close()

	bus1, err := NewBus(Config{
		LocalIndex: 1, MemberCount: 2, Group: group, MessageSizeMax: 65536, ChecksumAlgorithm: protocol.ChecksumAEGIS128L,
	})
	if err != nil {
		t.Fatalf("NewBus 1: %v", err)
	}
	defer bus1.Close()

	gotOn0 := make(chan []byte, 4)
	gotOn1 := make(chan []byte, 4)
	bus0.AttachReplica(func(f *protocol.Frame) error {
		if raw, ferr := f.Bytes(); ferr == nil {
			gotOn0 <- bytes.Clone(raw)
		}
		f.Release()
		return nil
	})
	bus1.AttachReplica(func(f *protocol.Frame) error {
		if raw, ferr := f.Bytes(); ferr == nil {
			gotOn1 <- bytes.Clone(raw)
		}
		f.Release()
		return nil
	})

	tr0, err := NewTCPTransport(TCPTransportConfig{
		ClusterID: 99, LocalIndex: 0, ListenAddr: addr0, SignSuiteID: s.ID(), SignPrivKey: priv0,
		MessageSizeMax: 65536, ClientsMax: 16,
		Peers: []PeerEndpoint{{Index: 1, MemberID: m1, Addr: addr1, SignSuiteID: s.ID(), PublicKey: pub1}},
		Bus:   bus0,
	})
	if err != nil {
		t.Fatalf("NewTCPTransport 0: %v", err)
	}
	defer tr0.Close()

	tr1, err := NewTCPTransport(TCPTransportConfig{
		ClusterID: 99, LocalIndex: 1, ListenAddr: addr1, SignSuiteID: s.ID(), SignPrivKey: priv1,
		MessageSizeMax: 65536, ClientsMax: 16,
		Peers: []PeerEndpoint{{Index: 0, MemberID: m0, Addr: proxyAddr, SignSuiteID: s.ID(), PublicKey: pub0}},
		Bus:   bus1,
	})
	if err != nil {
		t.Fatalf("NewTCPTransport 1: %v", err)
	}
	defer tr1.Close()

	secretMarker := []byte("UNIQUE-PLAINTEXT-MARKER-MUST-NOT-APPEAR-ON-WIRE-9876543210")
	frame1to0 := makeValidVSRFrame(t, group, protocol.CommandPing, 1, secretMarker)
	frame0to1 := makeValidVSRFrame(t, group, protocol.CommandPong, 0, []byte("pong-from-0"))

	var sendWG sync.WaitGroup
	sendWG.Add(2)
	go func() { defer sendWG.Done(); _ = tr1.WriteReplica(0, frame1to0) }()
	go func() { defer sendWG.Done(); _ = tr0.WriteReplica(1, frame0to1) }()
	sendWG.Wait()

	if err := tr1.WriteReplica(0, frame1to0); err != nil {
		t.Fatalf("tr1.WriteReplica(0): %v", err)
	}
	if err := tr0.WriteReplica(1, frame0to1); err != nil {
		t.Fatalf("tr0.WriteReplica(1): %v", err)
	}

	select {
	case got := <-gotOn0:
		if !bytes.Contains(got, secretMarker) {
			t.Fatal("replica 0 received wrong payload")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for replica frame on replica 0")
	}
	select {
	case got := <-gotOn1:
		if !bytes.Contains(got, []byte("pong-from-0")) {
			t.Fatal("replica 1 received wrong payload")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for replica frame on replica 1")
	}
	if bytes.Contains(readWireDump(), secretMarker) {
		t.Fatal("plaintext VSR payload marker leaked on wire!")
	}

	assertClientRouting(t, group, bus1, tr0, tr1, gotOn0)
	assertActiveProbeSilentClose(t, addr0)
	assertForgedFlight1DoesNotPoisonReplayCache(t, addr0, tr0, 99, 1)
}

func assertForgedFlight1DoesNotPoisonReplayCache(t *testing.T, addr0 string, tr0 *TCPTransport, clusterID uint64, fromIdx protocol.ReplicaIndex) {
	t.Helper()
	tr0.replayMu.Lock()
	before := len(tr0.replayCache)
	tr0.replayMu.Unlock()

	conn, err := net.DialTimeout("tcp", addr0, 2*time.Second)
	if err != nil {
		t.Fatalf("dial forged flight1: %v", err)
	}
	defer conn.Close()

	var fakeNonce [32]byte
	fakeNonce[0] = 0xDE
	fakeNonce[31] = 0xAD
	body := encodeFlight1Body(flight1BodyInput{
		clusterID: clusterID,
		fromIdx:   fromIdx,
		toIdx:     0,
		kemID:     kem.Default().ID(),
		aeadID:    aead.SuiteAES256GCM,
		nonceI:    fakeNonce,
		epkC:      make([]byte, 56),
		epkPQ:     make([]byte, 1568),
	})
	var f1 bytes.Buffer
	f1.Write(body)
	writeLP(&f1, make([]byte, 64))
	_ = writeHSFrame(conn, f1.Bytes())

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var resp [16]byte
	_, _ = conn.Read(resp[:])

	tr0.replayMu.Lock()
	after := len(tr0.replayCache)
	tr0.replayMu.Unlock()
	if after != before {
		t.Fatalf("forged Flight-1 poisoned replayCache: before=%d after=%d", before, after)
	}
}
