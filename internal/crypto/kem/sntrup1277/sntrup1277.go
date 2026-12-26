// Package sntrup1277 implements the Streamlined NTRU Prime sntrup1277
// post-quantum key encapsulation mechanism (p=1277, q=7879, w=492) in
// constant-time pure Go using crypto/subtle and integer masks.
//
// Parameters match the NTRU Prime Round 3 / SUPERCOP specification:
//   - Public key size:  2067 bytes
//   - Secret key size:  3059 bytes
//   - Ciphertext size:  1847 bytes
//   - Shared key size:    32 bytes
package sntrup1277

import (
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
)

const (
	// P is the ring polynomial degree (x^P - x - 1).
	P = 1277
	// Q is the prime ciphertext modulus.
	Q = 7879
	// W is the fixed Hamming weight of short polynomials.
	W = 492

	q12 = (Q - 1) / 2 // 3939

	// SmallBytes is the encoded byte length of a polynomial in R/3.
	SmallBytes = (P + 3) / 4 // 320
	// RoundedBytes is the encoded byte length of a rounded ciphertext polynomial.
	RoundedBytes = 1815
	// ConfirmBytes is the length of the confirmation hash inside the ciphertext.
	ConfirmBytes = 32
	// HashBytes is the length of truncated SHA-512 outputs.
	HashBytes = 32

	// PublicKeySize is the serialized public key length in bytes.
	PublicKeySize = 2067
	// PrivateKeySize is the serialized secret key length in bytes.
	PrivateKeySize = 2*SmallBytes + PublicKeySize + SmallBytes + HashBytes // 3059
	// CiphertextSize is the serialized ciphertext length in bytes.
	CiphertextSize = RoundedBytes + ConfirmBytes // 1847
	// SharedKeySize is the encapsulated shared secret length in bytes.
	SharedKeySize = 32

	roundedMod = (Q + 2) / 3 // 2627
)

var (
	// ErrInvalidPublicKey indicates a malformed or wrong-length public key.
	ErrInvalidPublicKey = errors.New("sntrup1277: invalid public key")
	// ErrInvalidPrivateKey indicates a malformed or wrong-length private key.
	ErrInvalidPrivateKey = errors.New("sntrup1277: invalid private key")
	// ErrInvalidCiphertext indicates a malformed or wrong-length ciphertext.
	ErrInvalidCiphertext = errors.New("sntrup1277: invalid ciphertext")
)

// PublicKey represents a serialized sntrup1277 encapsulation key.
type PublicKey [PublicKeySize]byte

// PrivateKey represents a serialized sntrup1277 decapsulation key.
type PrivateKey [PrivateKeySize]byte

// --- Constant-time small integer helpers ---

// int32NonZeroMask returns -1 (all 1s) if x != 0, else 0.
func int32NonZeroMask(x int32) int32 {
	u := uint32(x)
	return -int32((u | -u) >> 31)
}

// int32NegativeMask returns -1 (all 1s) if x < 0, else 0.
func int32NegativeMask(x int32) int32 {
	return x >> 31
}

// int16Min computes min(a, b) without branches.
func int16Select(mask, a, b int16) int16 {
	return b ^ (mask & (a ^ b))
}

// int8Select returns a if mask == -1, else b (mask must be 0 or -1).
func int8Select(mask, a, b int8) int8 {
	return b ^ (mask & (a ^ b))
}

// uint32MinMax swaps *a and *b in constant time so *a <= *b.
func uint32MinMax(a, b *uint32) {
	va, vb := *a, *b
	// mask is 0xFFFFFFFF iff vb < va, else 0.
	mask := uint32(-int32((uint64(vb) - uint64(va)) >> 63))
	diff := (va ^ vb) & mask
	*a = va ^ diff
	*b = vb ^ diff
}

// uint32Sort sorts x in ascending order using a data-oblivious sorting network.
// Derived from DJB's crypto_sort_uint32.
func uint32Sort(x []uint32) {
	n := len(x)
	if n < 2 {
		return
	}
	top := 1
	for top < n-top {
		top += top
	}
	for p := top; p > 0; p >>= 1 {
		i := 0
		for i+2*p <= n {
			for j := i; j < i+p; j++ {
				uint32MinMax(&x[j], &x[j+p])
			}
			i += 2 * p
		}
		for j := i; j < n-p; j++ {
			uint32MinMax(&x[j], &x[j+p])
		}
		i = 0
		j := 0
		for q := top; q > p; q >>= 1 {
			if j != i {
				for {
					if j == n-q {
						goto nextP
					}
					a := x[j+p]
					for r := q; r > p; r >>= 1 {
						uint32MinMax(&a, &x[j+r])
					}
					x[j+p] = a
					j++
					if j == i+p {
						i += 2 * p
						break
					}
				}
			}
			for i+p+q <= n {
				for j = i; j < i+p; j++ {
					a := x[j+p]
					for r := q; r > p; r >>= 1 {
						uint32MinMax(&a, &x[j+r])
					}
					x[j+p] = a
				}
				i += 2 * p
			}
			j = i
			for j < n-q {
				a := x[j+p]
				for r := q; r > p; r >>= 1 {
					uint32MinMax(&a, &x[j+r])
				}
				x[j+p] = a
				j++
			}
		nextP:
		}
	}
}

// --- Constant-time modular arithmetic mod Q and mod 3 ---

// Precomputed Barrett constant for Q = 7879: floor(2^32 / 7879) = 545115.
// Wait: we use floor(2^40 / 7879) = 139549707 for high precision on int32 inputs.
// 139549707 * 7879 = 1099512141453 >= 2^40 (1099511627776), error <= 1 for |x| < 2^30.
const (
	qBarrettMul   = 139549707
	qBarrettShift = 40

	// For mod 3: floor(2^32 / 3) = 1431655765.
	// Using (2^32 + 2) / 3 = 1431655766 gives exact quotient for |x| < 2^28.
	f3BarrettMul   = 1431655766
	f3BarrettShift = 32
)

// fqFreeze reduces x modulo Q into [-q12, q12] in constant time.
// Safe for |x| <= 1 << 29 (covers all polynomial products in this package).
func fqFreeze(x int32) int16 {
	// Symmetric quotient approximation via Barrett multiply.
	quot := (int64(x) * qBarrettMul) >> qBarrettShift
	r := x - int32(quot)*Q
	// r is in [-2*Q, 2*Q]. Normalize into [-q12, q12] without branches.
	// If r > q12 -> r -= Q
	m := int32NegativeMask(q12 - r)
	r -= m & Q
	// Check again in case r was > q12 + Q.
	m = int32NegativeMask(q12 - r)
	r -= m & Q
	// If r < -q12 -> r += Q
	m = int32NegativeMask(r + q12)
	r += m & Q
	// Check again in case r was < -q12 - Q.
	m = int32NegativeMask(r + q12)
	r += m & Q
	return int16(r)
}

// fqFreeze64 reduces an int64 modulo Q into [-q12, q12] in constant time.
// Uses two-stage constant-time reduction so even full products fit safely.
func fqFreeze64(x int64) int16 {
	// First reduce mod Q via Barrett for |x| < 2^45.
	// floor(2^40 / 7879) = 139549707; err per step is small.
	// Use Q*Q = 62078641 as coarse step if large, or hi/lo split with 2^30 mod Q.
	const two30ModQ = (1 << 30) % Q // 1073741824 % 7879
	// Split x = hi * 2^30 + lo, with lo in [0, 2^30 - 1].
	lo := int32(x & ((1 << 30) - 1))
	hi := x >> 30
	// |hi| for our inputs is tiny (< 1000).
	hiLo := int32(fqFreeze(int32(hi))) * two30ModQ
	// hiLo has magnitude <= 3939 * 7878 < 3.2e7.
	return fqFreeze(fqFreezeInt32(lo) + fqFreezeInt32(hiLo))
}

func fqFreezeInt32(x int32) int32 {
	return int32(fqFreeze(x))
}

// fqRecip computes a^(Q-2) mod Q in constant time (returns 0 for a == 0).
// Q - 2 = 7877 = 0b1111011000101.
func fqRecip(a int16) int16 {
	res := int16(1)
	base := fqFreeze(int32(a))
	exp := uint32(Q - 2)
	for i := 0; i < 13; i++ {
		bit := int16(-int32(exp & 1))
		prod := fqFreeze(int32(res) * int32(base))
		res = int16Select(bit, prod, res)
		base = fqFreeze(int32(base) * int32(base))
		exp >>= 1
	}
	return res
}

// f3Freeze reduces x modulo 3 into {-1, 0, 1} in constant time.
// Safe for |x| <= 1 << 24.
func f3Freeze(x int32) int8 {
	// Shift positive safely so Barrett divide is unsigned-like.
	const bias = 3 * (1 << 20)
	u := uint64(x + bias)
	q := (u * f3BarrettMul) >> f3BarrettShift
	r := int32(u - q*3)
	// r is now in {-1, 0, 1, 2, 3, 4} (usually {0, 1, 2}).
	r -= int32NegativeMask(r) & -3 // if r < 0 -> r += 3
	r -= int32NegativeMask(2-r) & 3
	r -= int32NegativeMask(2-r) & 3
	// r is in {0, 1, 2}; map 2 -> -1.
	r -= int32NegativeMask(1-r) & 3
	return int8(r)
}

// f3FromFq reduces an element of Fq (already in [-q12, q12]) mod 3 into {-1, 0, 1}.
func f3FromFq(a int16) int8 {
	return f3Freeze(int32(a))
}

// fqRound rounds a in [-q12, q12] to the nearest multiple of 3.
func fqRound(a int16) int16 {
	// In NTRU Prime: Round(a) = a - F3_freeze(a).
	return a - int16(f3FromFq(a))
}

// --- Constant-time sampling ---

// smallFromList maps p uint32 values to small elements in {-1, 0, 1}.
func smallFromList(out *[P]int8, in []uint32) {
	for i := 0; i < P; i++ {
		out[i] = int8(((uint64(in[i]&0x3fffffff) * 3) >> 30) - 1)
	}
}

// shortFromList maps p uint32 values to a short polynomial of exact weight W.
func shortFromList(out *[P]int8, in []uint32) {
	var L [P]uint32
	for i := 0; i < W; i++ {
		L[i] = in[i] &^ uint32(1) // LSBs 00 or 10 -> -1 or +1
	}
	for i := W; i < P; i++ {
		L[i] = (in[i] &^ uint32(3)) | 1 // LSBs 01 -> 0
	}
	uint32Sort(L[:])
	for i := 0; i < P; i++ {
		out[i] = int8((L[i] & 3) - 1)
	}
	clear(L[:])
}

// weightWMask returns 0 if r has exact Hamming weight W, else -1.
func weightWMask(r *[P]int8) int32 {
	var weight int32
	for i := 0; i < P; i++ {
		weight += int32(r[i] & 1)
	}
	return int32NonZeroMask(weight - W)
}

func randomUint32s(rand io.Reader, out []uint32) error {
	var buf [4 * P]byte
	defer clear(buf[:])
	if _, err := io.ReadFull(rand, buf[:len(out)*4]); err != nil {
		return err
	}
	for i := range out {
		out[i] = binary.LittleEndian.Uint32(buf[i*4:])
	}
	return nil
}

// --- Polynomial multiplication in R = Z[x]/(x^P - x - 1) ---

// rqMultSmall multiplies f in R/Q by small polynomial g in {-1, 0, 1}.
func rqMultSmall(out *[P]int16, f *[P]int16, g *[P]int8) {
	var fg [2*P - 1]int32
	for i := 0; i < P; i++ {
		fi := int32(f[i])
		for j := 0; j < P; j++ {
			fg[i+j] += fi * int32(g[j])
		}
	}
	for i := 2*P - 2; i >= P; i-- {
		v := fg[i]
		fg[i-P] += v
		fg[i-P+1] += v
	}
	for i := 0; i < P; i++ {
		out[i] = fqFreeze(fg[i])
	}
	clear(fg[:])
}

// r3Mult multiplies two small polynomials in R/3.
func r3Mult(out *[P]int8, f, g *[P]int8) {
	var fg [2*P - 1]int32
	for i := 0; i < P; i++ {
		fi := int32(f[i])
		for j := 0; j < P; j++ {
			fg[i+j] += fi * int32(g[j])
		}
	}
	for i := 2*P - 2; i >= P; i-- {
		v := fg[i]
		fg[i-P] += v
		fg[i-P+1] += v
	}
	for i := 0; i < P; i++ {
		out[i] = f3Freeze(fg[i])
	}
	clear(fg[:])
}

// rqMult3 multiplies a polynomial in R/Q by 3.
func rqMult3(out *[P]int16, f *[P]int16) {
	for i := 0; i < P; i++ {
		out[i] = fqFreeze(int32(f[i]) * 3)
	}
}

// --- Constant-time Bernstein-Yang polynomial inversion ---

// r3Recip computes out = in^(-1) in R/3 using constant-time divsteps.
// Returns 0 if invertible, -1 otherwise.
func r3Recip(out *[P]int8, in *[P]int8) int32 {
	var f, g, v, r [P + 1]int8
	f[0] = 1
	f[P-1] = -1
	f[P] = -1
	for i := 0; i < P; i++ {
		g[i] = in[P-1-i]
	}
	r[0] = 1
	delta := int32(1)

	for loop := 0; loop < 2*P-1; loop++ {
		for i := P; i > 0; i-- {
			v[i] = v[i-1]
		}
		v[0] = 0

		swap := int32NegativeMask(-delta) & int32NonZeroMask(int32(g[0]))
		delta ^= swap & (delta ^ -delta)
		delta++

		swap8 := int8(swap)
		for i := 0; i <= P; i++ {
			t := swap8 & (f[i] ^ g[i])
			f[i] ^= t
			g[i] ^= t
			t = swap8 & (v[i] ^ r[i])
			v[i] ^= t
			r[i] ^= t
		}

		f0 := int32(f[0])
		g0 := int32(g[0])
		for i := 0; i <= P; i++ {
			g[i] = f3Freeze(f0*int32(g[i]) - g0*int32(f[i]))
			r[i] = f3Freeze(f0*int32(r[i]) - g0*int32(v[i]))
		}
		for i := 0; i < P; i++ {
			g[i] = g[i+1]
		}
		g[P] = 0
	}

	scale := int32(f[0])
	for i := 0; i < P; i++ {
		out[i] = f3Freeze(scale * int32(v[P-1-i]))
	}
	invMask := int32NonZeroMask(delta)
	clear(f[:])
	clear(g[:])
	clear(v[:])
	clear(r[:])
	return invMask
}

// rqRecip3 computes out = (3 * in)^(-1) in R/Q using constant-time divsteps.
// Returns 0 if invertible, -1 otherwise.
func rqRecip3(out *[P]int16, in *[P]int8) int32 {
	var f, g, v, r [P + 1]int16
	f[0] = 1
	f[P-1] = -1
	f[P] = -1
	for i := 0; i < P; i++ {
		g[i] = int16(in[P-1-i])
	}
	r[0] = 1
	delta := int32(1)

	for loop := 0; loop < 2*P-1; loop++ {
		for i := P; i > 0; i-- {
			v[i] = v[i-1]
		}
		v[0] = 0

		swap := int32NegativeMask(-delta) & int32NonZeroMask(int32(g[0]))
		delta ^= swap & (delta ^ -delta)
		delta++

		swap16 := int16(swap)
		for i := 0; i <= P; i++ {
			t := swap16 & (f[i] ^ g[i])
			f[i] ^= t
			g[i] ^= t
			t = swap16 & (v[i] ^ r[i])
			v[i] ^= t
			r[i] ^= t
		}

		f0 := int32(f[0])
		g0 := int32(g[0])
		for i := 0; i <= P; i++ {
			g[i] = fqFreeze(f0*int32(g[i]) - g0*int32(f[i]))
			r[i] = fqFreeze(f0*int32(r[i]) - g0*int32(v[i]))
		}
		for i := 0; i < P; i++ {
			g[i] = g[i+1]
		}
		g[P] = 0
	}

	scale := fqRecip(fqFreeze(3 * int32(f[0])))
	for i := 0; i < P; i++ {
		out[i] = fqFreeze(int32(scale) * int32(v[P-1-i]))
	}
	invMask := int32NonZeroMask(delta)
	clear(f[:])
	clear(g[:])
	clear(v[:])
	clear(r[:])
	return invMask
}

// --- Constant-time Encode / Decode matching NTRU Prime specification ---

// divModConst computes (n / d, n % d) for uint32 n and public constant d > 0
// without emitting a hardware division instruction.
func divModConst(n, d uint32, inv uint64) (q, r uint32) {
	hi, _ := bits.Mul64(uint64(n), inv)
	q = uint32(hi)
	// Adjust for rare off-by-one from floor(2^64/d) reciprocal.
	r = n - q*d
	// mask is 0xFFFFFFFF iff r >= d (i.e. d - 1 - r < 0), else 0.
	mask := uint32((int64(d) - 1 - int64(r)) >> 63)
	q += mask & 1
	r -= mask & d
	return q, r
}

func makeInv(d uint32) uint64 {
	// floor(2^64 / d) for d >= 2 so Multiply-High never overestimates the quotient.
	if d <= 1 {
		return 0
	}
	q, _ := bits.Div64(1, 0, uint64(d))
	return q
}

var (
	inv3          = makeInv(3)
	invRoundedMod = makeInv(roundedMod)
)

type codecLevel struct {
	inMods     []uint32
	inInvs     []uint64
	outMods    []uint32
	bottomLen  int
	pairCounts []int
}

type codecPlan struct {
	levels []codecLevel
	lastM  uint32
	lastI  uint64
}

func buildCodecPlan(length int, mod uint32) codecPlan {
	var plan codecPlan
	m := make([]uint32, length)
	for i := range m {
		m[i] = mod
	}
	for len(m) > 1 {
		inInvs := make([]uint64, len(m))
		for i, mi := range m {
			inInvs[i] = makeInv(mi)
		}
		var m2 []uint32
		var pairCounts []int
		bottomLen := 0
		for i := 0; i+1 < len(m); i += 2 {
			prod := m[i] * m[i+1]
			cnt := 0
			for prod >= 16384 {
				bottomLen++
				cnt++
				prod = (prod + 255) >> 8
			}
			pairCounts = append(pairCounts, cnt)
			m2 = append(m2, prod)
		}
		if len(m)&1 == 1 {
			m2 = append(m2, m[len(m)-1])
		}
		plan.levels = append(plan.levels, codecLevel{
			inMods:     m,
			inInvs:     inInvs,
			outMods:    m2,
			bottomLen:  bottomLen,
			pairCounts: pairCounts,
		})
		m = m2
	}
	plan.lastM = m[0]
	plan.lastI = makeInv(m[0])
	return plan
}

var (
	rqPlan      = buildCodecPlan(P, Q)
	roundedPlan = buildCodecPlan(P, roundedMod)
)

func encodeWithPlan(plan *codecPlan, vals []uint32) []byte {
	var out []byte
	r := make([]uint32, len(vals))
	copy(r, vals)
	for _, lv := range plan.levels {
		r2 := make([]uint32, len(lv.outMods))
		pairIdx := 0
		for i := 0; i+1 < len(r); i += 2 {
			v := r[i] + lv.inMods[i]*r[i+1]
			for c := 0; c < lv.pairCounts[pairIdx]; c++ {
				out = append(out, byte(v))
				v >>= 8
			}
			r2[pairIdx] = v
			pairIdx++
		}
		if len(r)&1 == 1 {
			r2[pairIdx] = r[len(r)-1]
		}
		clear(r)
		r = r2
	}
	v := r[0]
	clear(r)
	m := plan.lastM
	for m > 1 {
		out = append(out, byte(v))
		v >>= 8
		m = (m + 255) >> 8
	}
	return out
}

func decodeWithPlan(plan *codecPlan, src []byte, out []uint32) {
	// Record slice offsets for each level's bottom bytes.
	offsets := make([]int, len(plan.levels))
	pos := 0
	for i, lv := range plan.levels {
		offsets[i] = pos
		pos += lv.bottomLen
	}
	// Decode the single root element.
	var rootVal uint32
	m := plan.lastM
	shift := uint(0)
	for m > 1 {
		rootVal |= uint32(src[pos]) << shift
		pos++
		shift += 8
		m = (m + 255) >> 8
	}
	cur := []uint32{rootVal}

	// Unwind levels from top to bottom.
	for li := len(plan.levels) - 1; li >= 0; li-- {
		lv := plan.levels[li]
		bottom := src[offsets[li] : offsets[li]+lv.bottomLen]
		bpos := 0
		prev := make([]uint32, len(lv.inMods))
		pairIdx := 0
		for i := 0; i+1 < len(prev); i += 2 {
			cnt := lv.pairCounts[pairIdx]
			var v uint32
			for c := 0; c < cnt; c++ {
				v |= uint32(bottom[bpos]) << uint(8*c)
				bpos++
			}
			v |= cur[pairIdx] << uint(8*cnt)
			qVal, rVal := divModConst(v, lv.inMods[i], lv.inInvs[i])
			prev[i] = rVal
			prev[i+1] = qVal
			pairIdx++
		}
		if len(prev)&1 == 1 {
			prev[len(prev)-1] = cur[pairIdx]
		}
		cur = prev
	}
	copy(out, cur)
}

func smallEncode(out *[SmallBytes]byte, f *[P]int8) {
	for i := 0; i < P/4; i++ {
		x := uint8(f[4*i] + 1)
		x += uint8(f[4*i+1]+1) << 2
		x += uint8(f[4*i+2]+1) << 4
		x += uint8(f[4*i+3]+1) << 6
		out[i] = x
	}
	out[P/4] = uint8(f[P-1] + 1)
}

func smallDecode(out *[P]int8, in *[SmallBytes]byte) {
	for i := 0; i < P/4; i++ {
		x := in[i]
		out[4*i] = int8(x&3) - 1
		x >>= 2
		out[4*i+1] = int8(x&3) - 1
		x >>= 2
		out[4*i+2] = int8(x&3) - 1
		x >>= 2
		out[4*i+3] = int8(x&3) - 1
	}
	out[P-1] = int8(in[P/4]&3) - 1
}

func rqEncode(out *[PublicKeySize]byte, h *[P]int16) {
	var vals [P]uint32
	for i := 0; i < P; i++ {
		vals[i] = uint32(int32(h[i]) + q12)
	}
	enc := encodeWithPlan(&rqPlan, vals[:])
	copy(out[:], enc)
}

func rqDecode(out *[P]int16, in *[PublicKeySize]byte) {
	var vals [P]uint32
	decodeWithPlan(&rqPlan, in[:], vals[:])
	for i := 0; i < P; i++ {
		// Clamp/reduce mod Q into [-q12, q12] in case of non-canonical input.
		out[i] = fqFreeze(int32(vals[i]) - q12)
	}
}

func roundedEncode(out *[RoundedBytes]byte, c *[P]int16) {
	var vals [P]uint32
	defer clear(vals[:])
	for i := 0; i < P; i++ {
		// c[i] is a multiple of 3 in [-q12, q12]. (c[i] + q12) / 3 is in [0, 2626].
		u := uint32(int32(c[i]) + q12)
		qVal, _ := divModConst(u, 3, inv3)
		vals[i] = qVal
	}
	enc := encodeWithPlan(&roundedPlan, vals[:])
	copy(out[:], enc)
	clear(enc)
}

func roundedDecode(out *[P]int16, in *[RoundedBytes]byte) {
	var vals [P]uint32
	decodeWithPlan(&roundedPlan, in[:], vals[:])
	for i := 0; i < P; i++ {
		// Non-canonical values reduced safely into [0, roundedMod-1].
		v := vals[i]
		_, rVal := divModConst(v, roundedMod, invRoundedMod)
		out[i] = int16(int32(rVal)*3 - q12)
	}
}

// --- Domain-separated SHA-512 hash helpers (NTRU Prime Round 3) ---

func hashPrefix(prefix byte, chunks ...[]byte) [HashBytes]byte {
	h := sha512.New()
	h.Write([]byte{prefix})
	for _, c := range chunks {
		h.Write(c)
	}
	var sum [64]byte
	h.Sum(sum[:0])
	var out [HashBytes]byte
	copy(out[:], sum[:HashBytes])
	clear(sum[:])
	return out
}

func hashConfirm(rEnc *[SmallBytes]byte, pkHash *[HashBytes]byte) [ConfirmBytes]byte {
	return hashPrefix(2, rEnc[:], pkHash[:])
}

func hashSession(b byte, y *[HashBytes]byte, ct *[CiphertextSize]byte) [SharedKeySize]byte {
	return hashPrefix(b, y[:], ct[:])
}

// --- Public KEM API ---

// GenerateKey generates a fresh sntrup1277 key pair using rand.
func GenerateKey(rand io.Reader) (*PublicKey, *PrivateKey, error) {
	var (
		f, g, ginv, rho [P]int8
		finv, h         [P]int16
		randBuf         [P]uint32
		pk              PublicKey
		sk              PrivateKey
		fEnc, ginvEnc   [SmallBytes]byte
		rhoEnc          [SmallBytes]byte
	)
	defer func() {
		clear(f[:])
		clear(g[:])
		clear(ginv[:])
		clear(rho[:])
		clear(finv[:])
		clear(h[:])
		clear(randBuf[:])
		clear(fEnc[:])
		clear(ginvEnc[:])
		clear(rhoEnc[:])
	}()

	// Sample g invertible in R/3.
	for {
		if err := randomUint32s(rand, randBuf[:]); err != nil {
			return nil, nil, err
		}
		smallFromList(&g, randBuf[:])
		if r3Recip(&ginv, &g) == 0 {
			break
		}
	}

	// Sample short f of weight W (3*f is invertible in R/Q with overwhelming probability).
	for {
		if err := randomUint32s(rand, randBuf[:]); err != nil {
			return nil, nil, err
		}
		shortFromList(&f, randBuf[:])
		if rqRecip3(&finv, &f) == 0 {
			break
		}
	}

	// h = g / (3*f) in R/Q.
	rqMultSmall(&h, &finv, &g)
	rqEncode((*[PublicKeySize]byte)(&pk), &h)

	// Uniform random implicit rejection secret rho in R/3.
	if err := randomUint32s(rand, randBuf[:]); err != nil {
		return nil, nil, err
	}
	smallFromList(&rho, randBuf[:])
	smallEncode(&rhoEnc, &rho)

	smallEncode(&fEnc, &f)
	smallEncode(&ginvEnc, &ginv)
	pkHash := hashPrefix(4, pk[:])

	off := 0
	copy(sk[off:], fEnc[:])
	off += SmallBytes
	copy(sk[off:], ginvEnc[:])
	off += SmallBytes
	copy(sk[off:], pk[:])
	off += PublicKeySize
	copy(sk[off:], rhoEnc[:])
	off += SmallBytes
	copy(sk[off:], pkHash[:])

	return &pk, &sk, nil
}

// Encapsulate generates a ciphertext and 32-byte shared secret for pk.
func Encapsulate(rand io.Reader, pk *PublicKey) (ct [CiphertextSize]byte, ss [SharedKeySize]byte, err error) {
	var (
		randBuf [P]uint32
		r       [P]int8
		rEnc    [SmallBytes]byte
	)
	defer func() {
		clear(randBuf[:])
		clear(r[:])
		clear(rEnc[:])
	}()

	if err = randomUint32s(rand, randBuf[:]); err != nil {
		return ct, ss, err
	}
	shortFromList(&r, randBuf[:])
	smallEncode(&rEnc, &r)
	encapsulateWithShort(pk, &r, &rEnc, &ct, &ss)
	return ct, ss, nil
}

// EncapsulateBytes wraps Encapsulate with byte slices.
func EncapsulateBytes(rand io.Reader, pub []byte) (ct []byte, ss []byte, err error) {
	if len(pub) != PublicKeySize {
		return nil, nil, ErrInvalidPublicKey
	}
	var pk PublicKey
	copy(pk[:], pub)
	ctArr, ssArr, err := Encapsulate(rand, &pk)
	if err != nil {
		return nil, nil, err
	}
	ctOut := make([]byte, CiphertextSize)
	ssOut := make([]byte, SharedKeySize)
	copy(ctOut, ctArr[:])
	copy(ssOut, ssArr[:])
	clear(ssArr[:])
	return ctOut, ssOut, nil
}

func encapsulateWithShort(pk *PublicKey, r *[P]int8, rEnc *[SmallBytes]byte, ct *[CiphertextSize]byte, ss *[SharedKeySize]byte) {
	var (
		h, hr, c [P]int16
		cEnc     [RoundedBytes]byte
	)
	defer func() {
		clear(h[:])
		clear(hr[:])
		clear(c[:])
		clear(cEnc[:])
	}()

	rqDecode(&h, (*[PublicKeySize]byte)(pk))
	rqMultSmall(&hr, &h, r)
	for i := 0; i < P; i++ {
		c[i] = fqRound(hr[i])
	}
	roundedEncode(&cEnc, &c)

	pkHash := hashPrefix(4, pk[:])
	conf := hashConfirm(rEnc, &pkHash)
	copy(ct[:RoundedBytes], cEnc[:])
	copy(ct[RoundedBytes:], conf[:])

	y := hashPrefix(3, rEnc[:])
	*ss = hashSession(1, &y, ct)
	clear(y[:])
}

// Decapsulate recovers the 32-byte shared secret from ct using sk.
// Uses constant-time implicit rejection on invalid ciphertexts or weight mismatch.
func Decapsulate(sk *PrivateKey, ct *[CiphertextSize]byte) (ss [SharedKeySize]byte) {
	var (
		f, ginv, rho, r [P]int8
		cf, h, hr, cNew [P]int16
		c               [P]int16
		e               [P]int8
		fEnc, ginvEnc   [SmallBytes]byte
		rhoEnc, rEnc    [SmallBytes]byte
		pk              PublicKey
		pkHash          [HashBytes]byte
		ctCheck         [CiphertextSize]byte
		cEnc            [RoundedBytes]byte
		y               [HashBytes]byte
	)
	defer func() {
		clear(f[:])
		clear(ginv[:])
		clear(rho[:])
		clear(r[:])
		clear(cf[:])
		clear(h[:])
		clear(hr[:])
		clear(cNew[:])
		clear(c[:])
		clear(e[:])
		clear(fEnc[:])
		clear(ginvEnc[:])
		clear(rhoEnc[:])
		clear(rEnc[:])
		clear(ctCheck[:])
		clear(cEnc[:])
		clear(y[:])
	}()

	off := 0
	copy(fEnc[:], sk[off:])
	off += SmallBytes
	copy(ginvEnc[:], sk[off:])
	off += SmallBytes
	copy(pk[:], sk[off:])
	off += PublicKeySize
	copy(rhoEnc[:], sk[off:])
	off += SmallBytes
	copy(pkHash[:], sk[off:])

	smallDecode(&f, &fEnc)
	smallDecode(&ginv, &ginvEnc)
	smallDecode(&rho, &rhoEnc)
	roundedDecode(&c, (*[RoundedBytes]byte)(ct[:RoundedBytes]))

	// Compute 3 * f * c in R/Q, reduce mod 3, multiply by ginv in R/3.
	rqMultSmall(&cf, &c, &f)
	rqMult3(&cf, &cf)
	for i := 0; i < P; i++ {
		e[i] = f3FromFq(cf[i])
	}
	r3Mult(&r, &e, &ginv)

	// Constant-time weight check: if weight != W, force invalid mask (-1).
	invalid := weightWMask(&r)
	inv8 := int8(invalid)
	for i := 0; i < P; i++ {
		// Default invalid r to (1 for i<W, 0 for i>=W) as in ref, then re-encrypt check fails.
		var def int8
		if i < W {
			def = 1
		}
		r[i] = int8Select(inv8, def, r[i])
	}
	smallEncode(&rEnc, &r)

	// Re-encrypt r and verify full ciphertext match in constant time.
	rqDecode(&h, (*[PublicKeySize]byte)(&pk))
	rqMultSmall(&hr, &h, &r)
	for i := 0; i < P; i++ {
		cNew[i] = fqRound(hr[i])
	}
	roundedEncode(&cEnc, &cNew)
	conf := hashConfirm(&rEnc, &pkHash)
	copy(ctCheck[:RoundedBytes], cEnc[:])
	copy(ctCheck[RoundedBytes:], conf[:])

	// Constant-time equality: eq == 1 iff ctCheck == ct and weight == W.
	ctEq := subtle.ConstantTimeCompare(ct[:], ctCheck[:])
	ok := ctEq & subtle.ConstantTimeEq(invalid, 0)

	// Implicit rejection: choose rEnc if ok == 1, else rhoEnc.
	var rNew [SmallBytes]byte
	defer clear(rNew[:])
	copy(rNew[:], rhoEnc[:])
	subtle.ConstantTimeCopy(ok, rNew[:], rEnc[:])

	y = hashPrefix(3, rNew[:])
	return hashSession(byte(ok), &y, ct)
}

// DecapsulateBytes wraps Decapsulate with byte slices.
func DecapsulateBytes(priv []byte, ct []byte) ([]byte, error) {
	if len(priv) != PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	if len(ct) != CiphertextSize {
		return nil, ErrInvalidCiphertext
	}
	var sk PrivateKey
	var ctArr Ciphertext
	copy(sk[:], priv)
	copy(ctArr[:], ct)
	ssArr := Decapsulate(&sk, (*[CiphertextSize]byte)(&ctArr))
	clear(sk[:])
	out := make([]byte, SharedKeySize)
	copy(out, ssArr[:])
	clear(ssArr[:])
	return out, nil
}

// Ciphertext represents a serialized sntrup1277 ciphertext.
type Ciphertext [CiphertextSize]byte
