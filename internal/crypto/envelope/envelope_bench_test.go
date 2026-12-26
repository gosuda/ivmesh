package envelope

import (
	"bytes"
	"testing"
	"time"

	"gosuda.org/ivmesh/internal/crypto/aead"
)

func newBenchPair(b *testing.B, suiteID uint16) (*SessionCipher, *SessionCipher, time.Time) {
	b.Helper()
	suite, err := aead.Lookup(suiteID)
	if err != nil {
		b.Fatalf("aead.Lookup(0x%04x): %v", suiteID, err)
	}
	txKey := bytes.Repeat([]byte{0x11}, suite.KeySize())
	rxKey := bytes.Repeat([]byte{0x22}, suite.KeySize())
	txIV := bytes.Repeat([]byte{0x33}, suite.NonceSize())
	rxIV := bytes.Repeat([]byte{0x44}, suite.NonceSize())
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	sender, err := NewSessionCipher(SessionKeys{
		SuiteID:       suiteID,
		LocalRxIndex:  1,
		RemoteRxIndex: 2,
		TxKey:         txKey,
		TxIV:          txIV,
		RxKey:         rxKey,
		RxIV:          rxIV,
		CreatedAt:     t0,
	})
	if err != nil {
		b.Fatalf("NewSessionCipher(sender): %v", err)
	}
	receiver, err := NewSessionCipher(SessionKeys{
		SuiteID:       suiteID,
		LocalRxIndex:  2,
		RemoteRxIndex: 1,
		TxKey:         rxKey,
		TxIV:          rxIV,
		RxKey:         txKey,
		RxIV:          txIV,
		CreatedAt:     t0,
	})
	if err != nil {
		b.Fatalf("NewSessionCipher(receiver): %v", err)
	}
	b.Cleanup(func() {
		sender.Close()
		receiver.Close()
	})
	return sender, receiver, t0
}

func benchmarkSealOpenSuite(b *testing.B, suiteID uint16) {
	const payloadSize = 1200
	sender, receiver, t0 := newBenchPair(b, suiteID)
	plaintext := bytes.Repeat([]byte{0x5a}, payloadSize)
	sealedBuf := make([]byte, 0, payloadSize+Overhead)
	openedBuf := make([]byte, 0, payloadSize)
	now := t0.Add(time.Second)

	b.ReportAllocs()
	b.SetBytes(payloadSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pkt, _, err := sender.SealFrameAt(sealedBuf[:0], FrameData, plaintext, now)
		if err != nil {
			b.Fatalf("SealFrameAt: %v", err)
		}
		ft, pt, _, err := receiver.OpenFrameAt(openedBuf[:0], pkt, now)
		if err != nil || ft != FrameData || len(pt) != payloadSize {
			b.Fatalf("OpenFrameAt: ft=%v len=%d err=%v", ft, len(pt), err)
		}
	}
}

func BenchmarkSealOpenAES256GCM(b *testing.B) {
	benchmarkSealOpenSuite(b, aead.SuiteAES256GCM)
}

func BenchmarkSealOpenChaCha20Poly1305(b *testing.B) {
	benchmarkSealOpenSuite(b, aead.SuiteXChaCha20Poly1305)
}

func BenchmarkReplayWindowAccept(b *testing.B) {
	var rw ReplayWindow
	b.ReportAllocs()
	b.SetBytes(8)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// Alternate slightly out-of-order pairs to exercise both advance and bitmap paths.
		seq := uint64(i) ^ 1
		if !rw.Accept(seq) {
			b.Fatalf("ReplayWindow.Accept(%d) unexpectedly rejected", seq)
		}
	}
}
