package sntrup1277

import (
	"encoding/binary"
	"io"
)

// Constant-time small integer helpers.

// int32NonZeroMask returns -1 (all 1s) if x != 0, else 0.
func int32NonZeroMask(x int32) int32 {
	u := uint32(x)
	return -int32((u | -u) >> 31)
}

// int32NegativeMask returns -1 (all 1s) if x < 0, else 0.
func int32NegativeMask(x int32) int32 {
	return x >> 31
}

// int16Select returns a if mask == -1, else b (mask must be 0 or -1).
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

func uint32SortPairPass(x []uint32, p int) {
	n := len(x)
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
}

func uint32SortMergeStep(x []uint32, j, p, q int) {
	a := x[j+p]
	for r := q; r > p; r >>= 1 {
		uint32MinMax(&a, &x[j+r])
	}
	x[j+p] = a
}

func uint32SortMergePass(x []uint32, p, q, i, j int) (int, int) {
	n := len(x)
	if j != i {
		for {
			if j == n-q {
				return i, j
			}
			uint32SortMergeStep(x, j, p, q)
			j++
			if j == i+p {
				i += 2 * p
				break
			}
		}
	}
	for i+p+q <= n {
		for j = i; j < i+p; j++ {
			uint32SortMergeStep(x, j, p, q)
		}
		i += 2 * p
	}
	j = i
	for j < n-q {
		uint32SortMergeStep(x, j, p, q)
		j++
	}
	return i, j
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
		uint32SortPairPass(x, p)
		i, j := 0, 0
		for q := top; q > p; q >>= 1 {
			i, j = uint32SortMergePass(x, p, q, i, j)
		}
	}
}

// Constant-time modular arithmetic mod Q and mod 3.

// Precomputed Barrett constant for Q = 7879: floor(2^40 / 7879) = 139549707.
// 139549707 * 7879 = 1099512141453 >= 2^40 (1099511627776), error <= 1 for |x| < 2^30.
const (
	qBarrettMul   = 139549707
	qBarrettShift = 40

	// For mod 3: (2^32 + 2) / 3 = 1431655766 gives exact quotient for |x| < 2^28.
	f3BarrettMul   = 1431655766
	f3BarrettShift = 32
)

// fqFreeze reduces x modulo Q into [-q12, q12] in constant time.
// Safe for |x| <= 1 << 29 (covers all polynomial products in this package).
func fqFreeze(x int32) int16 {
	quot := (int64(x) * qBarrettMul) >> qBarrettShift
	r := x - int32(quot)*Q
	// r is in [-2*Q, 2*Q]. Normalize into [-q12, q12] without branches.
	m := int32NegativeMask(q12 - r)
	r -= m & Q
	m = int32NegativeMask(q12 - r)
	r -= m & Q
	m = int32NegativeMask(r + q12)
	r += m & Q
	m = int32NegativeMask(r + q12)
	r += m & Q
	return int16(r)
}

// fqFreeze64 reduces an int64 modulo Q into [-q12, q12] in constant time.
func fqFreeze64(x int64) int16 {
	const two30ModQ = (1 << 30) % Q
	lo := int32(x & ((1 << 30) - 1))
	hi := x >> 30
	hiLo := int32(fqFreeze(int32(hi))) * two30ModQ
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
	for range 13 {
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
	const bias = 3 * (1 << 20)
	u := uint64(x + bias)
	q := (u * f3BarrettMul) >> f3BarrettShift
	r := int32(u - q*3)
	r -= int32NegativeMask(r) & -3
	r -= int32NegativeMask(2-r) & 3
	r -= int32NegativeMask(2-r) & 3
	r -= int32NegativeMask(1-r) & 3
	return int8(r)
}

// f3FromFq reduces an element of Fq (already in [-q12, q12]) mod 3 into {-1, 0, 1}.
func f3FromFq(a int16) int8 {
	return f3Freeze(int32(a))
}

// fqRound rounds a in [-q12, q12] to the nearest multiple of 3.
func fqRound(a int16) int16 {
	return a - int16(f3FromFq(a))
}

// Constant-time sampling.

// smallFromList maps p uint32 values to small elements in {-1, 0, 1}.
func smallFromList(out *[P]int8, in []uint32) {
	for i := range P {
		out[i] = int8(((uint64(in[i]&0x3fffffff) * 3) >> 30) - 1)
	}
}

// shortFromList maps p uint32 values to a short polynomial of exact weight W.
func shortFromList(out *[P]int8, in []uint32) {
	var L [P]uint32
	for i := range W {
		L[i] = in[i] &^ uint32(1) // LSBs 00 or 10 -> -1 or +1
	}
	for i := W; i < P; i++ {
		L[i] = (in[i] &^ uint32(3)) | 1 // LSBs 01 -> 0
	}
	uint32Sort(L[:])
	for i := range P {
		out[i] = int8((L[i] & 3) - 1)
	}
	clear(L[:])
}

// weightWMask returns 0 if r has exact Hamming weight W, else -1.
func weightWMask(r *[P]int8) int32 {
	var weight int32
	for i := range P {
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

// Polynomial multiplication in R = Z[x]/(x^P - x - 1).

// rqMultSmall multiplies f in R/Q by small polynomial g in {-1, 0, 1}.
func rqMultSmall(out *[P]int16, f *[P]int16, g *[P]int8) {
	var fg [2*P - 1]int32
	for i := range P {
		fi := int32(f[i])
		for j := range P {
			fg[i+j] += fi * int32(g[j])
		}
	}
	for i := 2*P - 2; i >= P; i-- {
		v := fg[i]
		fg[i-P] += v
		fg[i-P+1] += v
	}
	for i := range P {
		out[i] = fqFreeze(fg[i])
	}
	clear(fg[:])
}

// r3Mult multiplies two small polynomials in R/3.
func r3Mult(out *[P]int8, f, g *[P]int8) {
	var fg [2*P - 1]int32
	for i := range P {
		fi := int32(f[i])
		for j := range P {
			fg[i+j] += fi * int32(g[j])
		}
	}
	for i := 2*P - 2; i >= P; i-- {
		v := fg[i]
		fg[i-P] += v
		fg[i-P+1] += v
	}
	for i := range P {
		out[i] = f3Freeze(fg[i])
	}
	clear(fg[:])
}

// rqMult3 multiplies a polynomial in R/Q by 3.
func rqMult3(out *[P]int16, f *[P]int16) {
	for i := range P {
		out[i] = fqFreeze(int32(f[i]) * 3)
	}
}

// Constant-time Bernstein-Yang polynomial inversion.

// r3Recip computes out = in^(-1) in R/3 using constant-time divsteps.
// Returns 0 if invertible, -1 otherwise.
func r3Recip(out *[P]int8, in *[P]int8) int32 {
	var f, g, v, r [P + 1]int8
	f[0] = 1
	f[P-1] = -1
	f[P] = -1
	for i := range P {
		g[i] = in[P-1-i]
	}
	r[0] = 1
	delta := int32(1)

	for range 2*P - 1 {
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
		for i := range P {
			g[i] = g[i+1]
		}
		g[P] = 0
	}

	scale := int32(f[0])
	for i := range P {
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
	for i := range P {
		g[i] = int16(in[P-1-i])
	}
	r[0] = 1
	delta := int32(1)

	for range 2*P - 1 {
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
		for i := range P {
			g[i] = g[i+1]
		}
		g[P] = 0
	}

	scale := fqRecip(fqFreeze(3 * int32(f[0])))
	for i := range P {
		out[i] = fqFreeze(int32(scale) * int32(v[P-1-i]))
	}
	invMask := int32NonZeroMask(delta)
	clear(f[:])
	clear(g[:])
	clear(v[:])
	clear(r[:])
	return invMask
}
