package psk

import (
	"bytes"
	"crypto/rand"
	"errors"
	"math"
	"sync"
	"testing"
)

func TestPairIDCommitSASAndMeta(t *testing.T) {
	var idA, idB [NodeIDSize]byte
	idA[0] = 0x01
	idB[0] = 0x02
	// PairID must be symmetric regardless of argument order.
	p1 := PairID("ops", idA, idB)
	p2 := PairID("ops", idB, idA)
	if !bytes.Equal(p1, p2) {
		t.Fatal("PairID not symmetric")
	}

	rA, err := GenerateRandom(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rB, err := GenerateRandom(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cA, err := Commit(p1, idA, []byte("eph-a"), rA[:])
	if err != nil {
		t.Fatal(err)
	}
	cB, err := Commit(p1, idB, []byte("eph-b"), rB[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyCommit(cA, p1, idA, []byte("eph-a"), rA[:]); err != nil {
		t.Fatalf("VerifyCommit A: %v", err)
	}
	// Sender-binding: wrong senderNodeID must fail.
	if err := VerifyCommit(cA, p1, idB, []byte("eph-a"), rA[:]); !errors.Is(err, ErrCommitmentMismatch) {
		t.Fatalf("expected ErrCommitmentMismatch for wrong sender, got %v", err)
	}

	th := TranscriptHash(PairingTranscriptInput{
		PairID: p1, IdentityPubA: []byte("idA"), IdentityPubB: []byte("idB"),
		EphemPubC: []byte("ec"), EphemPubPQ: []byte("epq"),
		CTClassical: []byte("ctc"), CTPQ: []byte("ctpq"),
		CommA: cA, CommB: cB,
	})
	sas1, psk1, err := DeriveSASAndPSK(p1, th, rA[:], rB[:])
	if err != nil {
		t.Fatal(err)
	}
	sas2, psk2, err := DeriveSASAndPSK(p1, th, rA[:], rB[:])
	if err != nil {
		t.Fatal(err)
	}
	if sas1 != sas2 || psk1 != psk2 {
		t.Fatal("SAS/PSK derivation non-deterministic")
	}

	// Unknown PSKMeta mode byte must fail closed.
	var raw [PSKMetaSize]byte
	raw[0] = 0x02
	if _, err := UnmarshalMeta(raw[:]); !errors.Is(err, ErrInvalidMode) {
		t.Fatalf("expected ErrInvalidMode, got %v", err)
	}
	// Non-zero epoch with ModeNone must fail closed.
	raw[0] = ModeNone
	raw[8] = 1
	if _, err := UnmarshalMeta(raw[:]); !errors.Is(err, ErrPSKMismatch) {
		t.Fatalf("expected ErrPSKMismatch, got %v", err)
	}
}

func TestRatchetSlot2SlotAndTentative(t *testing.T) {
	var idA, idB [NodeIDSize]byte
	idA[0] = 1
	idB[0] = 2
	pairID := PairID("ops", idA, idB)

	var secret [PSKSize]byte
	_, _ = rand.Read(secret[:])
	a := NewRatchetSlot(0, secret)
	b := NewRatchetSlot(0, secret)
	defer a.Clear()
	defer b.Clear()

	// Peer A advances 0 -> 1.
	ep, err := a.Advance(pairID)
	if err != nil || ep != 1 {
		t.Fatalf("Advance: %d %v", ep, err)
	}
	// Advancing again before ConfirmCurr must be blocked.
	if _, err := a.Advance(pairID); !errors.Is(err, ErrRatchetBlocked) {
		t.Fatalf("expected ErrRatchetBlocked, got %v", err)
	}

	// Peer B (at epoch 0) resolves A's epoch 1 tentatively.
	metaA, err := a.Meta(pairID)
	if err != nil {
		t.Fatal(err)
	}
	matched, tent, err := b.ResolveForPeer(pairID, metaA)
	if err != nil || !tent || matched != a.CurrPSK {
		t.Fatalf("ResolveForPeer tentative failed: tent=%v err=%v", tent, err)
	}
	// Before commit, B is still at epoch 0.
	if b.Epoch != 0 {
		t.Fatal("B promoted before CommitTentative")
	}
	b.CommitTentative()
	if b.Epoch != 1 || !b.HasPrev || b.CurrPSK != a.CurrPSK {
		t.Fatal("B failed to commit tentative epoch 1")
	}
	// After confirming currPSK, prevPSK is wiped and further ratchet is permitted.
	a.ConfirmCurr()
	b.ConfirmCurr()
	if a.HasPrev || b.HasPrev {
		t.Fatal("prevPSK not wiped on ConfirmCurr")
	}
	if _, err := a.Advance(pairID); err != nil {
		t.Fatalf("Advance after ConfirmCurr failed: %v", err)
	}
}

func TestRatchetSlotConcurrencyAndOverflow(t *testing.T) {
	var idA, idB [NodeIDSize]byte
	idA[0], idB[0] = 0x11, 0x22
	pairID := PairID("ops", idA, idB)

	var secret [PSKSize]byte
	_, _ = rand.Read(secret[:])

	// MaxUint64 overflow protection.
	maxSlot := NewRatchetSlot(math.MaxUint64, secret)
	if _, err := maxSlot.Advance(pairID); !errors.Is(err, ErrEpochOverflow) {
		t.Fatalf("expected ErrEpochOverflow at MaxUint64, got %v", err)
	}
	zeroMeta, err := RequiredMeta(secret[:], pairID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := maxSlot.ResolveForPeerToken(pairID, zeroMeta); !errors.Is(err, ErrPSKMismatch) {
		t.Fatalf("expected ErrPSKMismatch at MaxUint64 wraparound check, got %v", err)
	}

	// Concurrent tentative resolves with independent abort/commit tokens.
	a := NewRatchetSlot(0, secret)
	b := NewRatchetSlot(0, secret)
	if _, err := a.Advance(pairID); err != nil {
		t.Fatal(err)
	}
	metaA, err := a.Meta(pairID)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	tokens := make([]uint64, 8)
	for i := range tokens {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, tok, err := b.ResolveForPeerToken(pairID, metaA)
			if err != nil || tok == 0 {
				t.Errorf("concurrent ResolveForPeerToken[%d]: tok=%d err=%v", i, tok, err)
				return
			}
			tokens[i] = tok
		}()
	}
	wg.Wait()

	// Aborting one token must not wipe another token's commit ability.
	b.AbortTentativeToken(tokens[0])
	if b.Epoch != 0 {
		t.Fatal("expected epoch 0 after aborting first token")
	}
	b.CommitTentativeToken(tokens[1])
	if b.Epoch != 1 || !b.HasPrev || b.CurrPSK != a.CurrPSK {
		t.Fatal("expected epoch 1 after committing second token")
	}
}
