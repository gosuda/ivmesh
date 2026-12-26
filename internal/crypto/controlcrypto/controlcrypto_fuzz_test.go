package controlcrypto

import (
	"bytes"
	"testing"

	"gosuda.org/ivmesh/internal/crypto/aead"
)

func fuzzNewControlSessions(t testing.TB, suiteID uint16, mode AuthMode) ([SessionIDSize]byte, *Session, *Session) {
	t.Helper()
	var sessID [SessionIDSize]byte
	for i := range sessID {
		sessID[i] = byte(i + 1)
	}
	masterSecret := bytes.Repeat([]byte{0x5a}, 48)
	client, err := NewSession(sessID, suiteID, masterSecret, mode, false)
	if err != nil {
		t.Fatalf("NewSession(client): %v", err)
	}
	server, err := NewSession(sessID, suiteID, masterSecret, mode, true)
	if err != nil {
		client.Close()
		t.Fatalf("NewSession(server): %v", err)
	}
	return sessID, client, server
}

func FuzzControlCryptoOpen(f *testing.F) {
	const procUnary = "/ivmesh.v1alpha1.ControlService/Heartbeat"
	const procStream = "/ivmesh.v1alpha1.ControlService/SyncStream"

	for sel, suiteID := range []uint16{aead.SuiteAES256GCM, aead.SuiteXChaCha20Poly1305} {
		sessID, client, server := fuzzNewControlSessions(f, suiteID, AuthModeNode)

		c2sFrame, err := client.SealC2S(procUnary, []byte("c2s-request-payload"))
		if err != nil {
			f.Fatalf("SealC2S: %v", err)
		}
		s2cFrame, err := server.SealS2CUnary(procUnary, c2sFrame.Seq, []byte("s2c-unary-response"))
		if err != nil {
			f.Fatalf("SealS2CUnary: %v", err)
		}
		streamReq, err := client.SealC2S(procStream, []byte("open-stream"))
		if err != nil {
			f.Fatalf("SealC2S(stream): %v", err)
		}
		srvSC, err := server.OpenStreamCipher(procStream, streamReq.Seq)
		if err != nil {
			f.Fatalf("OpenStreamCipher(server): %v", err)
		}
		streamFrame, err := srvSC.Seal([]byte("s2c-stream-push"))
		if err != nil {
			f.Fatalf("StreamCipher.Seal: %v", err)
		}

		f.Add(uint8(sel), uint8(0), c2sFrame.Seq, sessID[:], procUnary, c2sFrame.Ciphertext, uint16(0))
		f.Add(uint8(sel), uint8(1), s2cFrame.Seq, sessID[:], procUnary, s2cFrame.Ciphertext, uint16(1))
		f.Add(uint8(sel), uint8(0), streamFrame.Seq, sessID[:], procStream, streamFrame.Ciphertext, uint16(2))

		// Malformed / truncated seeds.
		f.Add(uint8(sel), uint8(0), uint64(99), []byte{0, 1, 2}, procUnary, []byte{0xde, 0xad}, uint16(0))
		f.Add(uint8(sel), uint8(1), uint64(0), sessID[:], "", []byte{}, uint16(0))

		srvSC.Close()
		client.Close()
		server.Close()
	}

	f.Fuzz(func(t *testing.T, suiteSel uint8, modeSel uint8, seq uint64, sessIDRaw []byte, proc string, payload []byte, flipIdx uint16) {
		suiteID := aead.SuiteAES256GCM
		if suiteSel&1 == 1 {
			suiteID = aead.SuiteXChaCha20Poly1305
		}
		mode := AuthModeNode
		if modeSel&1 == 1 {
			mode = AuthModeEnroll
		}
		if len(proc) > 256 {
			proc = proc[:256]
		}
		if len(payload) > 512 {
			payload = payload[:512]
		}

		sessID, client, server := fuzzNewControlSessions(t, suiteID, mode)
		defer client.Close()
		defer server.Close()

		var fuzzSessID [SessionIDSize]byte
		copy(fuzzSessID[:], sessIDRaw)
		fuzzFrame := EncryptedFrame{
			SessionID:  fuzzSessID,
			Seq:        seq,
			Ciphertext: payload,
		}

		// 1. Arbitrary fuzz frame against OpenC2S, OpenS2CUnary, and StreamCipher.Open must never panic.
		_, fuzzClient, fuzzServer := fuzzNewControlSessions(t, suiteID, mode)
		_, _ = fuzzServer.OpenC2S(proc, fuzzFrame)
		if fuzzReq, err := fuzzClient.SealC2S(proc, nil); err == nil {
			_, _ = fuzzClient.OpenS2CUnary(proc, fuzzReq.Seq, fuzzFrame)
		}
		if fuzzStreamReq, err := fuzzClient.SealC2S(proc, nil); err == nil {
			if fuzzSC, err := fuzzClient.OpenStreamCipher(proc, fuzzStreamReq.Seq); err == nil {
				_, _ = fuzzSC.Open(fuzzFrame)
				fuzzSC.Close()
			}
		}
		fuzzClient.Close()
		fuzzServer.Close()

		reqFrame, err := client.SealC2S(proc, payload)
		if err != nil {
			t.Fatalf("SealC2S: %v", err)
		}
		streamOpenReq, err := client.SealC2S(proc, nil)
		if err != nil {
			t.Fatalf("SealC2S(stream): %v", err)
		}
		srvSC, err := server.OpenStreamCipher(proc, streamOpenReq.Seq)
		if err != nil {
			t.Fatalf("server.OpenStreamCipher: %v", err)
		}
		defer srvSC.Close()
		cliSC, err := client.OpenStreamCipher(proc, streamOpenReq.Seq)
		if err != nil {
			t.Fatalf("client.OpenStreamCipher: %v", err)
		}
		defer cliSC.Close()

		// 2. Verify C2S tamper rejection and valid open + replay rejection.
		badC2S := reqFrame
		badC2S.Ciphertext = append([]byte(nil), reqFrame.Ciphertext...)
		if len(badC2S.Ciphertext) > 0 {
			badC2S.Ciphertext[int(flipIdx)%len(badC2S.Ciphertext)] ^= 0x01
		}
		if _, err := server.OpenC2S(proc, badC2S); err == nil {
			t.Fatalf("OpenC2S accepted tampered ciphertext")
		}
		wrongProcC2S := reqFrame
		if _, err := server.OpenC2S(proc+"/tampered", wrongProcC2S); err == nil {
			t.Fatalf("OpenC2S accepted mismatched procedure AAD")
		}
		wrongSessC2S := reqFrame
		wrongSessC2S.SessionID[0] ^= 0xff
		if _, err := server.OpenC2S(proc, wrongSessC2S); err != ErrInvalidSessionID {
			t.Fatalf("OpenC2S wrong sessionID err = %v, want ErrInvalidSessionID", err)
		}
		gotC2S, err := server.OpenC2S(proc, reqFrame)
		if err != nil {
			t.Fatalf("OpenC2S(valid): %v", err)
		}
		if !bytes.Equal(gotC2S, payload) {
			t.Fatalf("OpenC2S plaintext mismatch")
		}
		if _, err := server.OpenC2S(proc, reqFrame); err != ErrReplayDetected {
			t.Fatalf("OpenC2S replay err = %v, want ErrReplayDetected", err)
		}

		// 3. Verify S2CUnary tamper rejection and single-use reqSeq enforcement.
		unaryFrame, err := server.SealS2CUnary(proc, reqFrame.Seq, payload)
		if err != nil {
			t.Fatalf("SealS2CUnary: %v", err)
		}
		badUnary := unaryFrame
		badUnary.Ciphertext = append([]byte(nil), unaryFrame.Ciphertext...)
		if len(badUnary.Ciphertext) > 0 {
			badUnary.Ciphertext[int(flipIdx)%len(badUnary.Ciphertext)] ^= 0x01
		}
		if _, err := client.OpenS2CUnary(proc, reqFrame.Seq, badUnary); err == nil {
			t.Fatalf("OpenS2CUnary accepted tampered ciphertext")
		}
		if _, err := client.OpenS2CUnary(proc, reqFrame.Seq+999, unaryFrame); err != ErrInvalidReqSeq {
			t.Fatalf("OpenS2CUnary wrong reqSeq err = %v, want ErrInvalidReqSeq", err)
		}
		gotUnary, err := client.OpenS2CUnary(proc, reqFrame.Seq, unaryFrame)
		if err != nil {
			t.Fatalf("OpenS2CUnary(valid): %v", err)
		}
		if !bytes.Equal(gotUnary, payload) {
			t.Fatalf("OpenS2CUnary plaintext mismatch")
		}
		if _, err := client.OpenS2CUnary(proc, reqFrame.Seq, unaryFrame); err != ErrInvalidReqSeq {
			t.Fatalf("OpenS2CUnary reuse err = %v, want ErrInvalidReqSeq", err)
		}

		// 4. Verify StreamCipher.Open tamper rejection and strict monotonicity.
		sFrame, err := srvSC.Seal(payload)
		if err != nil {
			t.Fatalf("StreamCipher.Seal: %v", err)
		}
		badStream := sFrame
		badStream.Ciphertext = append([]byte(nil), sFrame.Ciphertext...)
		if len(badStream.Ciphertext) > 0 {
			badStream.Ciphertext[int(flipIdx)%len(badStream.Ciphertext)] ^= 0x01
		}
		if _, err := cliSC.Open(badStream); err == nil {
			t.Fatalf("StreamCipher.Open accepted tampered ciphertext")
		}
		badSeqStream := sFrame
		badSeqStream.Seq++
		if _, err := cliSC.Open(badSeqStream); err != ErrStreamSequence {
			t.Fatalf("StreamCipher.Open out-of-order err = %v, want ErrStreamSequence", err)
		}
		wrongSessStream := sFrame
		wrongSessStream.SessionID = sessID
		wrongSessStream.SessionID[SessionIDSize-1] ^= 0x01
		if _, err := cliSC.Open(wrongSessStream); err != ErrInvalidSessionID {
			t.Fatalf("StreamCipher.Open wrong sessionID err = %v, want ErrInvalidSessionID", err)
		}
		gotStream, err := cliSC.Open(sFrame)
		if err != nil {
			t.Fatalf("StreamCipher.Open(valid): %v", err)
		}
		if !bytes.Equal(gotStream, payload) {
			t.Fatalf("StreamCipher.Open plaintext mismatch")
		}
		if _, err := cliSC.Open(sFrame); err != ErrStreamSequence {
			t.Fatalf("StreamCipher.Open replay err = %v, want ErrStreamSequence", err)
		}
	})
}
