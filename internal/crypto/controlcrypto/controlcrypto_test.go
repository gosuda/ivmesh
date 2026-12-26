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
