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

		packFlags := func(suiteSel, modeSel uint8, flipIdx uint16) uint32 {
			return uint32(suiteSel&1) | (uint32(modeSel&1) << 1) | (uint32(flipIdx) << 16)
		}

		f.Add(packFlags(uint8(sel), 0, 0), c2sFrame.Seq, sessID[:], procUnary, c2sFrame.Ciphertext)
		f.Add(packFlags(uint8(sel), 1, 1), s2cFrame.Seq, sessID[:], procUnary, s2cFrame.Ciphertext)
		f.Add(packFlags(uint8(sel), 0, 2), streamFrame.Seq, sessID[:], procStream, streamFrame.Ciphertext)

		// Malformed / truncated seeds.
		f.Add(packFlags(uint8(sel), 0, 0), uint64(99), []byte{0, 1, 2}, procUnary, []byte{0xde, 0xad})
		f.Add(packFlags(uint8(sel), 1, 0), uint64(0), sessID[:], "", []byte{})

		srvSC.Close()
		client.Close()
		server.Close()
	}

	f.Fuzz(func(t *testing.T, flags uint32, seq uint64, sessIDRaw []byte, proc string, payload []byte) {
		suiteID := aead.SuiteAES256GCM
		if flags&1 == 1 {
			suiteID = aead.SuiteXChaCha20Poly1305
		}
		mode := AuthModeNode
		if (flags>>1)&1 == 1 {
			mode = AuthModeEnroll
		}
		flipIdx := uint16(flags >> 16)
		if len(proc) > 256 {
			proc = proc[:256]
		}
		if len(payload) > 512 {
			payload = payload[:512]
		}

		fuzzArbitraryOpenNoPanic(t, suiteID, mode, EncryptedFrame{
			SessionID:  copyFuzzSessionID(sessIDRaw),
			Seq:        seq,
			Ciphertext: payload,
		}, proc)

		sessID, client, server := fuzzNewControlSessions(t, suiteID, mode)
		defer client.Close()
		defer server.Close()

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

		fuzzVerifyC2S(t, server, proc, payload, reqFrame, flipIdx)
		fuzzVerifyS2CUnary(t, client, server, fuzzUnaryCase{
			proc:    proc,
			reqSeq:  reqFrame.Seq,
			payload: payload,
			flipIdx: flipIdx,
		})
		fuzzVerifyS2CStream(t, cliSC, srvSC, sessID, payload, flipIdx)
	})
}

func copyFuzzSessionID(raw []byte) [SessionIDSize]byte {
	var id [SessionIDSize]byte
	copy(id[:], raw)
	return id
}

func fuzzArbitraryOpenNoPanic(t *testing.T, suiteID uint16, mode AuthMode, fuzzFrame EncryptedFrame, proc string) {
	t.Helper()
	_, fuzzClient, fuzzServer := fuzzNewControlSessions(t, suiteID, mode)
	defer fuzzClient.Close()
	defer fuzzServer.Close()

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
}

func fuzzFlipFrameByte(frame EncryptedFrame, flipIdx uint16) EncryptedFrame {
	bad := frame
	bad.Ciphertext = append([]byte(nil), frame.Ciphertext...)
	if len(bad.Ciphertext) > 0 {
		bad.Ciphertext[int(flipIdx)%len(bad.Ciphertext)] ^= 0x01
	}
	return bad
}

func fuzzVerifyC2S(t *testing.T, server *Session, proc string, payload []byte, reqFrame EncryptedFrame, flipIdx uint16) {
	t.Helper()
	if _, err := server.OpenC2S(proc, fuzzFlipFrameByte(reqFrame, flipIdx)); err == nil {
		t.Fatalf("OpenC2S accepted tampered ciphertext")
	}
	if _, err := server.OpenC2S(proc+"/tampered", reqFrame); err == nil {
		t.Fatalf("OpenC2S accepted mismatched procedure AAD")
	}
	wrongSess := reqFrame
	wrongSess.SessionID[0] ^= 0xff
	if _, err := server.OpenC2S(proc, wrongSess); err != ErrInvalidSessionID {
		t.Fatalf("OpenC2S wrong sessionID err = %v, want ErrInvalidSessionID", err)
	}
	got, err := server.OpenC2S(proc, reqFrame)
	if err != nil {
		t.Fatalf("OpenC2S(valid): %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("OpenC2S plaintext mismatch")
	}
	if _, err := server.OpenC2S(proc, reqFrame); err != ErrReplayDetected {
		t.Fatalf("OpenC2S replay err = %v, want ErrReplayDetected", err)
	}
}

type fuzzUnaryCase struct {
	proc    string
	reqSeq  uint64
	payload []byte
	flipIdx uint16
}

func fuzzVerifyS2CUnary(t *testing.T, client, server *Session, tc fuzzUnaryCase) {
	t.Helper()
	unaryFrame, err := server.SealS2CUnary(tc.proc, tc.reqSeq, tc.payload)
	if err != nil {
		t.Fatalf("SealS2CUnary: %v", err)
	}
	if _, err := client.OpenS2CUnary(tc.proc, tc.reqSeq, fuzzFlipFrameByte(unaryFrame, tc.flipIdx)); err == nil {
		t.Fatalf("OpenS2CUnary accepted tampered ciphertext")
	}
	if _, err := client.OpenS2CUnary(tc.proc, tc.reqSeq+999, unaryFrame); err != ErrInvalidReqSeq {
		t.Fatalf("OpenS2CUnary wrong reqSeq err = %v, want ErrInvalidReqSeq", err)
	}
	got, err := client.OpenS2CUnary(tc.proc, tc.reqSeq, unaryFrame)
	if err != nil {
		t.Fatalf("OpenS2CUnary(valid): %v", err)
	}
	if !bytes.Equal(got, tc.payload) {
		t.Fatalf("OpenS2CUnary plaintext mismatch")
	}
	if _, err := client.OpenS2CUnary(tc.proc, tc.reqSeq, unaryFrame); err != ErrInvalidReqSeq {
		t.Fatalf("OpenS2CUnary reuse err = %v, want ErrInvalidReqSeq", err)
	}
}

func fuzzVerifyS2CStream(t *testing.T, cliSC, srvSC *StreamCipher, sessID [SessionIDSize]byte, payload []byte, flipIdx uint16) {
	t.Helper()
	sFrame, err := srvSC.Seal(payload)
	if err != nil {
		t.Fatalf("StreamCipher.Seal: %v", err)
	}
	if _, err := cliSC.Open(fuzzFlipFrameByte(sFrame, flipIdx)); err == nil {
		t.Fatalf("StreamCipher.Open accepted tampered ciphertext")
	}
	badSeq := sFrame
	badSeq.Seq++
	if _, err := cliSC.Open(badSeq); err != ErrStreamSequence {
		t.Fatalf("StreamCipher.Open out-of-order err = %v, want ErrStreamSequence", err)
	}
	wrongSess := sFrame
	wrongSess.SessionID = sessID
	wrongSess.SessionID[SessionIDSize-1] ^= 0x01
	if _, err := cliSC.Open(wrongSess); err != ErrInvalidSessionID {
		t.Fatalf("StreamCipher.Open wrong sessionID err = %v, want ErrInvalidSessionID", err)
	}
	got, err := cliSC.Open(sFrame)
	if err != nil {
		t.Fatalf("StreamCipher.Open(valid): %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("StreamCipher.Open plaintext mismatch")
	}
	if _, err := cliSC.Open(sFrame); err != ErrStreamSequence {
		t.Fatalf("StreamCipher.Open replay err = %v, want ErrStreamSequence", err)
	}
}
