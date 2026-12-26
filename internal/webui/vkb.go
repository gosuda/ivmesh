package webui

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

const (
	// PrintableASCIIMin is Space (0x20).
	PrintableASCIIMin byte = 0x20
	// PrintableASCIIMax is Tilde '~' (0x7E).
	PrintableASCIIMax byte = 0x7E
	// SlotCount is the exact number of printable ASCII characters (0x20..0x7E = 95).
	SlotCount = 95
	// DualLayerKeyCount is the 47 ANSI printable physical keys (each has unshifted + shifted slots).
	DualLayerKeyCount = 47
	// SpaceSlotIndex is slot 94 (unshifted Space); Shift+Space is an unmapped no-op.
	SpaceSlotIndex = 94
)

var (
	// ANSIKeyCodes lists the exact 47 printable physical ANSI KeyboardEvent.code keys
	// mapped across unshifted (slots 0..46) and shifted (slots 47..93) layers.
	// Together with unshifted Space (slot 94), they form a 95-slot 1-to-1 bijection
	// with all 95 printable ASCII characters (0x20..0x7E).
	ANSIKeyCodes = [DualLayerKeyCount]string{
		"Backquote",
		"Digit1", "Digit2", "Digit3", "Digit4", "Digit5",
		"Digit6", "Digit7", "Digit8", "Digit9", "Digit0",
		"Minus", "Equal",
		"KeyQ", "KeyW", "KeyE", "KeyR", "KeyT",
		"KeyY", "KeyU", "KeyI", "KeyO", "KeyP",
		"BracketLeft", "BracketRight", "Backslash",
		"KeyA", "KeyS", "KeyD", "KeyF", "KeyG",
		"KeyH", "KeyJ", "KeyK", "KeyL",
		"Semicolon", "Quote",
		"KeyZ", "KeyX", "KeyC", "KeyV", "KeyB",
		"KeyN", "KeyM", "Comma", "Period", "Slash",
	}

	ansiCodeToBaseIndex map[string]int

	ErrInvalidSlot = errors.New("webui: invalid virtual keyboard slot")
)

func init() {
	ansiCodeToBaseIndex = make(map[string]int, len(ANSIKeyCodes))
	for i, code := range ANSIKeyCodes {
		ansiCodeToBaseIndex[code] = i
	}
}

// PhysicalSlot identifies a physical ANSI keyboard event coordinate (code + shift state).
type PhysicalSlot struct {
	Code  string
	Shift bool
}

// SlotIndex maps a physical (KeyboardEvent.code, shift) pair to its slot index in [0, 94].
// Returns (-1, false) for unmapped combinations such as Shift+Space or non-printable keys.
func SlotIndex(code string, shift bool) (int, bool) {
	if code == "Space" {
		if shift {
			return -1, false // Shift+Space is strictly an unmapped no-op.
		}
		return SpaceSlotIndex, true
	}
	base, ok := ansiCodeToBaseIndex[code]
	if !ok {
		return -1, false
	}
	if shift {
		return DualLayerKeyCount + base, true
	}
	return base, true
}

// PhysicalForSlot returns the physical (code, shift) coordinate for slot idx in [0, 94].
func PhysicalForSlot(idx int) (PhysicalSlot, error) {
	if idx < 0 || idx >= SlotCount {
		return PhysicalSlot{}, ErrInvalidSlot
	}
	if idx == SpaceSlotIndex {
		return PhysicalSlot{Code: "Space", Shift: false}, nil
	}
	if idx < DualLayerKeyCount {
		return PhysicalSlot{Code: ANSIKeyCodes[idx], Shift: false}, nil
	}
	return PhysicalSlot{Code: ANSIKeyCodes[idx-DualLayerKeyCount], Shift: true}, nil
}

// KeyTranslator holds a single joint CSPRNG Fisher-Yates permutation over all 95
// printable ASCII characters (0x20..0x7E) stored in a mutable byte buffer.
type KeyTranslator struct {
	table [SlotCount]byte
}

// NewKeyTranslator generates a freshly shuffled 95-slot KeyTranslator using r
// (defaults to crypto/rand.Reader when r is nil).
func NewKeyTranslator(r io.Reader) (*KeyTranslator, error) {
	kt := &KeyTranslator{}
	if err := kt.Shuffle(r); err != nil {
		return nil, err
	}
	return kt, nil
}

// Shuffle performs a single unbiased joint CSPRNG Fisher-Yates permutation over
// all 95 printable ASCII characters (0x20..0x7E) using rejection sampling.
func (kt *KeyTranslator) Shuffle(r io.Reader) error {
	if r == nil {
		r = rand.Reader
	}
	for i := 0; i < SlotCount; i++ {
		kt.table[i] = PrintableASCIIMin + byte(i)
	}
	for i := SlotCount - 1; i > 0; i-- {
		j, err := uniformByte(r, i+1)
		if err != nil {
			kt.Wipe()
			return fmt.Errorf("webui: CSPRNG shuffle failed: %w", err)
		}
		kt.table[i], kt.table[j] = kt.table[j], kt.table[i]
	}
	return nil
}

// Translate resolves a physical (KeyboardEvent.code, shift) input to its mapped ASCII byte.
// Returns (0, false) for unmapped keys (including Shift+Space).
func (kt *KeyTranslator) Translate(code string, shift bool) (byte, bool) {
	idx, ok := SlotIndex(code, shift)
	if !ok {
		return 0, false
	}
	b := kt.table[idx]
	if b < PrintableASCIIMin || b > PrintableASCIIMax {
		return 0, false
	}
	return b, true
}

// Table returns a copy of the 95-byte permutation table.
func (kt *KeyTranslator) Table() [SlotCount]byte {
	return kt.table
}

// Wipe zeroes the internal permutation table.
func (kt *KeyTranslator) Wipe() {
	clear(kt.table[:])
}

// uniformByte returns a uniformly distributed integer in [0, bound) using rejection sampling
// to eliminate modulo bias (bound must be in [1, 256]).
func uniformByte(r io.Reader, bound int) (int, error) {
	if bound <= 1 {
		return 0, nil
	}
	limit := 256 - (256 % bound)
	var b [1]byte
	for {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, err
		}
		if int(b[0]) < limit {
			return int(b[0]) % bound, nil
		}
	}
}
