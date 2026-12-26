package envelope

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"
	"time"

	"gosuda.org/ivmesh/internal/crypto/aead"
)

func fuzzMakeCipherPair(t testing.TB, suiteID uint16, baseTime time.Time) (*SessionCipher, *SessionCipher) {
	t.Helper()
	suite, err := aead.Lookup(suiteID)
	if err != nil {
		t.Fatalf("aead.Lookup(0x%04x): %v", suiteID, err)
	}
	txKey := bytes.Repeat([]byte{0x11}, suite.KeySize())
	rxKey := bytes.Repeat([]byte{0x22}, suite.KeySize())
	txIV := bytes.Repeat([]byte{0x33}, suite.NonceSize())
	rxIV := bytes.Repeat([]byte{0x44}, suite.NonceSize())

	sender, err := NewSessionCipher(SessionKeys{
		SuiteID:       suiteID,
		LocalRxIndex:  0x100001,
		RemoteRxIndex: 0x200002,
		TxKey:         txKey,
		TxIV:          txIV,
		RxKey:         rxKey,
		RxIV:          rxIV,
		CreatedAt:     baseTime,
	})
	if err != nil {
		t.Fatalf("NewSessionCipher(sender): %v", err)
	}
	receiver, err := NewSessionCipher(SessionKeys{
		SuiteID:       suiteID,
		LocalRxIndex:  0x200002,
		RemoteRxIndex: 0x100001,
		TxKey:         rxKey,
		TxIV:          rxIV,
		RxKey:         txKey,
		RxIV:          txIV,
		CreatedAt:     baseTime,
	})
	if err != nil {
		sender.Close()
		t.Fatalf("NewSessionCipher(receiver): %v", err)
	}
	return sender, receiver
}

func FuzzOpenFrameAndReplayWindow(f *testing.F) {
	baseTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	seedForSuite := func(sel uint8, suiteID uint16) {
		sender, receiver := fuzzMakeCipherPair(f, suiteID, baseTime)
		defer sender.Close()
		defer receiver.Close()

		dataFrame, _, err := sender.SealFrameAt(nil, FrameData, []byte("hello-ivmesh-data-plane"), baseTime)
		if err != nil {
			f.Fatalf("SealFrameAt(data): %v", err)
		}
		kaFrame, _, err := sender.SealFrameAt(nil, FrameKeepalive, nil, baseTime)
		if err != nil {
			f.Fatalf("SealFrameAt(keepalive): %v", err)
		}
		pingBytes, err := (PingProbe{Kind: PingKindRequest, ProbeID: 42, TxMonoNano: 123456}).Marshal()
		if err != nil {
			f.Fatalf("PingProbe.Marshal: %v", err)
		}
		pingFrame, _, err := sender.SealFrameAt(nil, FramePingProbe, pingBytes[:], baseTime)
		if err != nil {
			f.Fatalf("SealFrameAt(ping): %v", err)
		}

		// Valid frames.
		f.Add(sel, dataFrame, []byte{0, 0, 0, 1, 0, 2, 0, 1, 8, 0})
		f.Add(sel, kaFrame, []byte{0, 0, 7, 255, 8, 0, 8, 1})
		f.Add(sel, pingFrame, []byte{0, 10, 0, 5, 0, 5, 0, 0})

		// Truncated and bitflipped frames.
		f.Add(sel, dataFrame[:len(dataFrame)-1], []byte{0, 1})
		f.Add(sel, dataFrame[:HeaderSize], []byte{0, 2})
		f.Add(sel, dataFrame[:HeaderSize-1], []byte{})

		flipAAD := append([]byte(nil), dataFrame...)
		flipAAD[0] ^= 0x01
		f.Add(sel, flipAAD, []byte{0, 1, 0, 2})

		flipCT := append([]byte(nil), dataFrame...)
		flipCT[len(flipCT)-1] ^= 0x80
		f.Add(sel, flipCT, []byte{0, 1, 0, 2})

		badIdx := append([]byte(nil), dataFrame...)
		binary.BigEndian.PutUint32(badIdx[0:4], 0)
		f.Add(sel, badIdx, []byte{1, 0})
	}

	seedForSuite(0, aead.SuiteAES256GCM)
	seedForSuite(1, aead.SuiteXChaCha20Poly1305)
	f.Add(uint8(0), []byte{}, []byte{})
	f.Add(uint8(1), bytes.Repeat([]byte{0xff}, Overhead), []byte{0xff, 0xff, 0x00, 0x00})
	// Regression seed covering 33-word ring-buffer boundary (seq=1248, highest=3295).
	f.Add(uint8(0), []byte("0"), []byte("00$0000000001\xe20\xed0\x0220"))

	f.Fuzz(func(t *testing.T, suiteSel uint8, packet []byte, replayOps []byte) {
		suiteID := aead.SuiteAES256GCM
		if suiteSel&1 == 1 {
			suiteID = aead.SuiteXChaCha20Poly1305
		}

		sender, receiver := fuzzMakeCipherPair(t, suiteID, baseTime)
		defer sender.Close()
		defer receiver.Close()

		// 1. Arbitrary packet decoding and OpenFrameAt must never panic.
		_, _ = DecodeHeader(packet)
		_, _ = PeekReceiverIndex(packet)
		_, _ = UnmarshalPingProbe(packet)
		_, fuzzReceiver := fuzzMakeCipherPair(t, suiteID, baseTime)
		var openBuf [256]byte
		_, _, _, _ = fuzzReceiver.OpenFrameAt(openBuf[:0], packet, baseTime.Add(time.Second))
		fuzzReceiver.Close()

		// 2. Seal a fresh valid frame and verify tampered ciphertext, AAD, and sessionID are rejected.
		pt := packet
		if len(pt) > 128 {
			pt = pt[:128]
		}
		sealed, ctr, err := sender.SealFrameAt(nil, FrameData, pt, baseTime.Add(time.Second))
		if err != nil {
			t.Fatalf("SealFrameAt: %v", err)
		}

		// Tamper header/AAD byte (receiver index / frame type / counter).
		tamperedIdx := append([]byte(nil), sealed...)
		tamperedIdx[3] ^= 0x01
		if _, _, _, err := receiver.OpenFrameAt(nil, tamperedIdx, baseTime.Add(time.Second)); err == nil {
			t.Fatalf("OpenFrameAt accepted tampered sessionID/AAD")
		}

		// Tamper counter in AAD.
		tamperedCtr := append([]byte(nil), sealed...)
		tamperedCtr[4] ^= 0x01
		if _, _, _, err := receiver.OpenFrameAt(nil, tamperedCtr, baseTime.Add(time.Second)); err == nil {
			t.Fatalf("OpenFrameAt accepted tampered counter/AAD")
		}

		// Tamper ciphertext/tag byte.
		tamperedCT := append([]byte(nil), sealed...)
		flipPos := HeaderSize
		if len(tamperedCT) > HeaderSize {
			flipPos = HeaderSize + int(suiteSel)%(len(tamperedCT)-HeaderSize)
		}
		tamperedCT[flipPos] ^= 0x01
		if _, _, _, err := receiver.OpenFrameAt(nil, tamperedCT, baseTime.Add(time.Second)); err == nil {
			t.Fatalf("OpenFrameAt accepted tampered ciphertext/tag at byte %d", flipPos)
		}

		// Valid unmodified frame must open cleanly once and reject replay.
		ft, gotPT, gotCtr, err := receiver.OpenFrameAt(nil, sealed, baseTime.Add(time.Second))
		if err != nil {
			t.Fatalf("OpenFrameAt(valid) failed: %v", err)
		}
		if ft != FrameData || gotCtr != ctr || !bytes.Equal(gotPT, pt) {
			t.Fatalf("OpenFrameAt mismatch: ft=%v ctr=%d ptLen=%d", ft, gotCtr, len(gotPT))
		}
		if _, _, _, err := receiver.OpenFrameAt(nil, sealed, baseTime.Add(time.Second)); err != ErrReplayDetected {
			t.Fatalf("replayed frame err = %v, want ErrReplayDetected", err)
		}

		// 3. Differential oracle for ReplayWindow uniqueness and 2048-window invariants.
		var win ReplayWindow
		seen := make(map[uint64]bool)
		initialized := false
		var highest uint64

		checkAndAccept := func(seq uint64) {
			var want bool
			switch {
			case !initialized:
				want = true
			case seq > highest:
				want = true
			case highest-seq >= ReplayWindowSize:
				want = false
			default:
				want = !seen[seq]
			}
			if got := win.Check(seq); got != want {
				t.Fatalf("ReplayWindow.Check(%d) = %v, want %v (init=%v highest=%d)", seq, got, want, initialized, highest)
			}
			// Check must be side-effect free.
			if got2 := win.Check(seq); got2 != want {
				t.Fatalf("ReplayWindow.Check(%d) mutated state", seq)
			}
			if got := win.Accept(seq); got != want {
				t.Fatalf("ReplayWindow.Accept(%d) = %v, want %v (init=%v highest=%d)", seq, got, want, initialized, highest)
			}
			if want {
				if !initialized || seq > highest {
					highest = seq
				}
				initialized = true
				seen[seq] = true
				// Uniqueness: immediate duplicate must be rejected.
				if win.Check(seq) || win.Accept(seq) {
					t.Fatalf("ReplayWindow accepted duplicate seq %d", seq)
				}
			}
		}

		const maxOps = 128
		for i, ops := 0, 0; i+1 < len(replayOps) && ops < maxOps; i, ops = i+2, ops+1 {
			mode := replayOps[i] & 0x07
			arg := uint64(replayOps[i+1])
			var seq uint64
			switch mode {
			case 0:
				// Small forward step.
				if highest <= math.MaxUint64-arg {
					seq = highest + arg
				} else {
					seq = math.MaxUint64
				}
			case 1:
				// Step back inside window.
				back := arg * 8
				if highest >= back {
					seq = highest - back
				}
			case 2:
				// Exact window boundary (2047 = inside, 2048 = outside).
				if highest >= ReplayWindowSize-1 {
					seq = highest - (ReplayWindowSize - 1)
				}
			case 3:
				// Just outside window boundary (2048 + arg).
				back := uint64(ReplayWindowSize) + arg
				if highest >= back {
					seq = highest - back
				}
			case 4:
				// Large forward jump >= 2048.
				jump := uint64(ReplayWindowSize) + arg*16
				if highest <= math.MaxUint64-jump {
					seq = highest + jump
				} else {
					seq = math.MaxUint64
				}
			case 5:
				// Direct small sequence number.
				seq = arg
			case 6:
				// Exact highest replay.
				seq = highest
			default:
				// Near-boundary step around 2048.
				if arg&1 == 0 {
					seq = 0
				} else if highest >= 2048 {
					seq = highest - 2048
				} else {
					seq = highest + 2048
				}
			}
			checkAndAccept(seq)
		}
	})
}
