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

		proc := "/ivmesh.v1alpha1.ControlService/Sync"
		reqFrame, err := cli.SealC2S(proc, []byte("hello-ctrl"))
		if err != nil {
			t.Fatal(err)
		}
		// Wrong procedure must fail AAD check.
		if _, err := srv.OpenC2S("/other/proc", reqFrame); !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("expected ErrAuthFailed on wrong proc, got %v", err)
		}
		pt, err := srv.OpenC2S(proc, reqFrame)
		if err != nil || !bytes.Equal(pt, []byte("hello-ctrl")) {
			t.Fatalf("OpenC2S: %v", err)
		}
		// Replay rejected.
		if _, err := srv.OpenC2S(proc, reqFrame); !errors.Is(err, ErrReplayDetected) {
			t.Fatalf("expected ErrReplayDetected, got %v", err)
		}

		// S2CUnary single-use reqSeq binding.
		respFrame, err := srv.SealS2CUnary(proc, reqFrame.Seq, []byte("world-ctrl"))
		if err != nil {
			t.Fatal(err)
		}
		rpt, err := cli.OpenS2CUnary(proc, reqFrame.Seq, respFrame)
		if err != nil || !bytes.Equal(rpt, []byte("world-ctrl")) {
			t.Fatalf("OpenS2CUnary: %v", err)
		}
		// Reusing reqSeq must fail.
		if _, err := cli.OpenS2CUnary(proc, reqFrame.Seq, respFrame); !errors.Is(err, ErrInvalidReqSeq) {
			t.Fatalf("expected ErrInvalidReqSeq on reuse, got %v", err)
		}

		// S2CStream strictly monotonic 0, 1, 2...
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
		// Out-of-order rejected.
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
		// Replay of m1 rejected.
		if _, err := cStream.Open(f1); !errors.Is(err, ErrStreamSequence) {
			t.Fatalf("expected ErrStreamSequence on replay, got %v", err)
		}
	}
}

func TestControlCryptoSecurityRegressions(t *testing.T) {
	var sid [SessionIDSize]byte
	_, _ = rand.Read(sid[:])

	// 1. Short/empty masterSecret rejected.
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

	// 2. Client OpenStreamCipher rejects unknown/mismatched streamReqSeq.
	if _, err := cli.OpenStreamCipher("/ivmesh.v1alpha1.ControlService/Sync", 99); !errors.Is(err, ErrInvalidReqSeq) {
		t.Fatalf("expected ErrInvalidReqSeq for unknown reqSeq, got %v", err)
	}
	req, err := cli.SealC2S("/ivmesh.v1alpha1.ControlService/Sync", []byte("sub"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cli.OpenStreamCipher("/other/proc", req.Seq); !errors.Is(err, ErrInvalidReqSeq) {
		t.Fatalf("expected ErrInvalidReqSeq for wrong procedure, got %v", err)
	}
	cStream, err := cli.OpenStreamCipher("/ivmesh.v1alpha1.ControlService/Sync", req.Seq)
	if err != nil {
		t.Fatalf("OpenStreamCipher valid: %v", err)
	}
	// Cache hit with mismatched procedure rejected.
	if _, err := cli.OpenStreamCipher("/other/proc", req.Seq); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed on cache-hit procedure mismatch, got %v", err)
	}

	// 3. StreamCipher.Close removes entry from parent map.
	sStream, err := srv.OpenStreamCipher("/ivmesh.v1alpha1.ControlService/Sync", req.Seq)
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

	// 4. StreamCipher enforces MaxSessionDuration and MaxSessionFrames on Seal and Open.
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

	// 5. Server C2S receive count trips MaxSessionFrames expiry.
	srv.mu.Lock()
	srv.c2sRxCount = MaxSessionFrames
	srv.mu.Unlock()
	if !srv.IsExpired(srv.createdAt) {
		t.Fatal("expected server session expired when c2sRxCount reaches MaxSessionFrames")
	}
}
