package controlcrypto

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"

	"gosuda.org/ivmesh/internal/crypto/aead"
)

func TestControlCryptoDirectionsAndAADBinding(t *testing.T) {
	var sid [SessionIDSize]byte
	_, _ = rand.Read(sid[:])
	ms := make([]byte, 64)
	_, _ = rand.Read(ms)

	for _, suiteID := range aead.SupportedIDs() {
		verifyControlCryptoSuite(t, sid, ms, suiteID)
	}
}

func verifyControlCryptoSuite(t *testing.T, sid [SessionIDSize]byte, ms []byte, suiteID uint16) {
	t.Helper()
	cli, err := NewSession(sid, suiteID, ms, AuthModeNode, false)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewSession(sid, suiteID, ms, AuthModeNode, true)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	defer srv.Close()

	const proc = "/ivmesh.v1alpha1.ControlService/Sync"
	verifyControlUnaryRoundTrip(t, cli, srv, proc)
	verifyControlStreamRoundTrip(t, cli, srv, proc)
}

func verifyControlUnaryRoundTrip(t *testing.T, cli, srv *Session, proc string) {
	t.Helper()
	reqFrame, err := cli.SealC2S(proc, []byte("hello-ctrl"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.OpenC2S("/other/proc", reqFrame); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed on wrong proc, got %v", err)
	}
	pt, err := srv.OpenC2S(proc, reqFrame)
	if err != nil || !bytes.Equal(pt, []byte("hello-ctrl")) {
		t.Fatalf("OpenC2S: %v", err)
	}
	if _, err := srv.OpenC2S(proc, reqFrame); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected, got %v", err)
	}

	respFrame, err := srv.SealS2CUnary(proc, reqFrame.Seq, []byte("world-ctrl"))
	if err != nil {
		t.Fatal(err)
	}
	rpt, err := cli.OpenS2CUnary(proc, reqFrame.Seq, respFrame)
	if err != nil || !bytes.Equal(rpt, []byte("world-ctrl")) {
		t.Fatalf("OpenS2CUnary: %v", err)
	}
	if _, err := cli.OpenS2CUnary(proc, reqFrame.Seq, respFrame); !errors.Is(err, ErrInvalidReqSeq) {
		t.Fatalf("expected ErrInvalidReqSeq on reuse, got %v", err)
	}
}

func verifyControlStreamRoundTrip(t *testing.T, cli, srv *Session, proc string) {
	t.Helper()
	req2, err := cli.SealC2S(proc, []byte("open-stream"))
	if err != nil {
		t.Fatal(err)
	}
	sStream, err := srv.OpenStreamCipher(proc, req2.Seq)
	if err != nil {
		t.Fatal(err)
	}
	cStream, err := cli.OpenStreamCipher(proc, req2.Seq)
	if err != nil {
		t.Fatal(err)
	}
	f0, _ := sStream.Seal([]byte("m0"))
	f1, _ := sStream.Seal([]byte("m1"))
	if _, err := cStream.Open(f1); !errors.Is(err, ErrStreamSequence) {
		t.Fatalf("expected ErrStreamSequence, got %v", err)
	}
	m0, err := cStream.Open(f0)
	if err != nil || !bytes.Equal(m0, []byte("m0")) {
		t.Fatalf("stream Open m0: %v", err)
	}
	m1, err := cStream.Open(f1)
	if err != nil || !bytes.Equal(m1, []byte("m1")) {
		t.Fatalf("stream Open m1: %v", err)
	}
	if _, err := cStream.Open(f1); !errors.Is(err, ErrStreamSequence) {
		t.Fatalf("expected ErrStreamSequence on replay, got %v", err)
	}
}

func TestControlCryptoSecurityRegressions(t *testing.T) {
	var sid [SessionIDSize]byte
	_, _ = rand.Read(sid[:])

	if _, err := NewSession(sid, aead.SuiteAES256GCM, nil, AuthModeNode, false); !errors.Is(err, ErrInvalidMasterSecret) {
		t.Fatalf("expected ErrInvalidMasterSecret on nil secret, got %v", err)
	}
	if _, err := NewSession(sid, aead.SuiteAES256GCM, make([]byte, 31), AuthModeNode, false); !errors.Is(err, ErrInvalidMasterSecret) {
		t.Fatalf("expected ErrInvalidMasterSecret on 31B secret, got %v", err)
	}

	ms := make([]byte, 64)
	_, _ = rand.Read(ms)
	cli, err := NewSession(sid, aead.SuiteAES256GCM, ms, AuthModeNode, false)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewSession(sid, aead.SuiteAES256GCM, ms, AuthModeNode, true)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	defer srv.Close()

	cStream := verifyStreamOpenGuards(t, cli, srv)
	verifyStreamExpiryGuards(t, sid, cStream, srv)
}

func verifyStreamOpenGuards(t *testing.T, cli, srv *Session) *StreamCipher {
	t.Helper()
	const proc = "/ivmesh.v1alpha1.ControlService/Sync"
	if _, err := cli.OpenStreamCipher(proc, 99); !errors.Is(err, ErrInvalidReqSeq) {
		t.Fatalf("expected ErrInvalidReqSeq for unknown reqSeq, got %v", err)
	}
	req, err := cli.SealC2S(proc, []byte("sub"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cli.OpenStreamCipher("/other/proc", req.Seq); !errors.Is(err, ErrInvalidReqSeq) {
		t.Fatalf("expected ErrInvalidReqSeq for wrong procedure, got %v", err)
	}
	cStream, err := cli.OpenStreamCipher(proc, req.Seq)
	if err != nil {
		t.Fatalf("OpenStreamCipher valid: %v", err)
	}
	if _, err := cli.OpenStreamCipher("/other/proc", req.Seq); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed on cache-hit procedure mismatch, got %v", err)
	}

	sStream, err := srv.OpenStreamCipher(proc, req.Seq)
	if err != nil {
		t.Fatal(err)
	}
	sStream.Close()
	srv.mu.Lock()
	_, stillPresent := srv.streams[req.Seq]
	srv.mu.Unlock()
	if stillPresent {
		t.Fatal("closed StreamCipher remained in parent streams map")
	}
	return cStream
}

func verifyStreamExpiryGuards(t *testing.T, sid [SessionIDSize]byte, cStream *StreamCipher, srv *Session) {
	t.Helper()
	cStream.expiresAt = cStream.expiresAt.Add(-2 * MaxSessionDuration)
	if _, err := cStream.Seal([]byte("expired")); !errors.Is(err, ErrControlSessionExpired) {
		t.Fatalf("expected ErrControlSessionExpired on expired stream Seal, got %v", err)
	}
	if _, err := cStream.Open(EncryptedFrame{SessionID: sid, Seq: 0}); !errors.Is(err, ErrControlSessionExpired) {
		t.Fatalf("expected ErrControlSessionExpired on expired stream Open, got %v", err)
	}
	cStream.expiresAt = cStream.expiresAt.Add(4 * MaxSessionDuration)
	cStream.nextSeq = MaxSessionFrames
	if _, err := cStream.Open(EncryptedFrame{SessionID: sid, Seq: MaxSessionFrames}); !errors.Is(err, ErrControlSessionExpired) {
		t.Fatalf("expected ErrControlSessionExpired on MaxSessionFrames Open, got %v", err)
	}
	cStream.Close()

	srv.mu.Lock()
	srv.c2sRxCount = MaxSessionFrames
	srv.mu.Unlock()
	if !srv.IsExpired(srv.createdAt) {
		t.Fatal("expected server session expired when c2sRxCount reaches MaxSessionFrames")
	}
}
