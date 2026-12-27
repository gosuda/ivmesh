package sntrup1277

import (
	"math/bits"
	"slices"
)

// Constant-time Encode / Decode matching NTRU Prime specification.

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
			for range lv.pairCounts[pairIdx] {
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
	offsets := make([]int, len(plan.levels))
	pos := 0
	for i, lv := range plan.levels {
		offsets[i] = pos
		pos += lv.bottomLen
	}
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

	for li, lv := range slices.Backward(plan.levels) {
		bottom := src[offsets[li] : offsets[li]+lv.bottomLen]
		bpos := 0
		prev := make([]uint32, len(lv.inMods))
		pairIdx := 0
		for i := 0; i+1 < len(prev); i += 2 {
			cnt := lv.pairCounts[pairIdx]
			var v uint32
			for c := range cnt {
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
	for i := range P / 4 {
		x := uint8(f[4*i] + 1)
		x += uint8(f[4*i+1]+1) << 2
		x += uint8(f[4*i+2]+1) << 4
		x += uint8(f[4*i+3]+1) << 6
		out[i] = x
	}
	out[P/4] = uint8(f[P-1] + 1)
}

func smallDecode(out *[P]int8, in *[SmallBytes]byte) {
	for i := range P / 4 {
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
	for i := range P {
		vals[i] = uint32(int32(h[i]) + q12)
	}
	enc := encodeWithPlan(&rqPlan, vals[:])
	copy(out[:], enc)
}

func rqDecode(out *[P]int16, in *[PublicKeySize]byte) {
	var vals [P]uint32
	decodeWithPlan(&rqPlan, in[:], vals[:])
	for i := range P {
		// Clamp/reduce mod Q into [-q12, q12] in case of non-canonical input.
		out[i] = fqFreeze(int32(vals[i]) - q12)
	}
}

func roundedEncode(out *[RoundedBytes]byte, c *[P]int16) {
	var vals [P]uint32
	defer clear(vals[:])
	for i := range P {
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
	for i := range P {
		// Non-canonical values reduced safely into [0, roundedMod-1].
		v := vals[i]
		_, rVal := divModConst(v, roundedMod, invRoundedMod)
		out[i] = int16(int32(rVal)*3 - q12)
	}
}
