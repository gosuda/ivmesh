package handshake

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"

	"gosuda.org/ivmesh/internal/crypto/aead"
	"gosuda.org/ivmesh/internal/crypto/cert"
)

// Transcript and chained HKDF-Extract combiner.

type bw struct {
	b bytes.Buffer
}

func (w *bw) u8(v uint8) { w.b.WriteByte(v) }

func (w *bw) u16(v uint16) {
	var buf [2]byte
	binary.BigEndian.PutUint16(buf[:], v)
	w.b.Write(buf[:])
}

func (w *bw) u32(v uint32) {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], v)
	w.b.Write(buf[:])
}

func (w *bw) u64(v uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	w.b.Write(buf[:])
}

func (w *bw) len32(p []byte) {
	w.u32(uint32(len(p)))
	w.b.Write(p)
}

func (w *bw) raw(p []byte) { w.b.Write(p) }

func chainKey0(meshID string) [ChainKeySize]byte {
	var w bw
	w.raw([]byte("ivmesh-cat5-chain0-v1"))
	w.len32([]byte(meshID))
	return sha512.Sum512(w.b.Bytes())
}

type transcriptInput struct {
	protoVer     uint16
	kemSuite     uint16
	selectedAEAD uint16
	pskApplied   uint8
	meshID       string
	certI        []byte
	certR        []byte
	ePKC         []byte
	ePKPQ        []byte
	ctC          []byte
	ctPQ         []byte
	sessIDI      uint32
	sessIDR      uint32
	pskMeta      [25]byte
}

func computeTranscriptHash(in transcriptInput) [64]byte {
	var w bw
	w.raw([]byte("ivmesh-cat5-transcript-v1"))
	w.u16(in.protoVer)
	w.u16(in.kemSuite)
	w.u16(in.selectedAEAD)
	w.u8(in.pskApplied)
	w.len32([]byte(in.meshID))
	w.len32(in.certI)
	w.len32(in.certR)
	w.len32(in.ePKC)
	w.len32(in.ePKPQ)
	w.len32(in.ctC)
	w.len32(in.ctPQ)
	w.u32(in.sessIDI)
	w.u32(in.sessIDR)
	w.raw(in.pskMeta[:])
	return sha512.Sum512(w.b.Bytes())
}

type rekeyMACInput struct {
	senderID     [cert.NodeIDSize]byte
	receiverID   [cert.NodeIDSize]byte
	prevLocalRx  uint32
	prevRemoteRx uint32
	rekeyEpoch   uint64
	newSessIDI   uint32
	ePKC         []byte
	ePKPQ        []byte
	pskMeta      [25]byte
	updatedCertI []byte
}

func computeRekeyInitMACInput(in rekeyMACInput) []byte {
	var w bw
	w.raw([]byte("ivmesh-cat5-rekey-init-v1"))
	w.raw(in.senderID[:])
	w.raw(in.receiverID[:])
	w.u32(in.prevLocalRx)
	w.u32(in.prevRemoteRx)
	w.u64(in.rekeyEpoch)
	w.u32(in.newSessIDI)
	w.len32(in.ePKC)
	w.len32(in.ePKPQ)
	w.raw(in.pskMeta[:])
	w.len32(in.updatedCertI)
	return w.b.Bytes()
}

func computeRekeyMAC(authKey [RekeyAuthKeySize]byte, input []byte) [64]byte {
	mac := hmac.New(sha512.New, authKey[:])
	mac.Write(input)
	var out [64]byte
	mac.Sum(out[:0])
	return out
}

type rekeyTranscriptInput struct {
	senderID     [cert.NodeIDSize]byte
	receiverID   [cert.NodeIDSize]byte
	prevChainKey [ChainKeySize]byte
	prevLocalRx  uint32
	prevRemoteRx uint32
	rekeyEpoch   uint64
	newSessIDI   uint32
	newSessIDR   uint32
	ePKC         []byte
	ePKPQ        []byte
	ctC          []byte
	ctPQ         []byte
	pskMeta      [25]byte
	updatedCertI []byte
	updatedCertR []byte
}

func computeRekeyTranscriptHash(in rekeyTranscriptInput) [64]byte {
	var w bw
	w.raw([]byte("ivmesh-cat5-rekey-transcript-v1"))
	w.raw(in.senderID[:])
	w.raw(in.receiverID[:])
	w.raw(in.prevChainKey[:])
	w.u32(in.prevLocalRx)
	w.u32(in.prevRemoteRx)
	w.u64(in.rekeyEpoch)
	w.u32(in.newSessIDI)
	w.u32(in.newSessIDR)
	w.len32(in.ePKC)
	w.len32(in.ePKPQ)
	w.len32(in.ctC)
	w.len32(in.ctPQ)
	w.raw(in.pskMeta[:])
	w.len32(in.updatedCertI)
	w.len32(in.updatedCertR)
	return sha512.Sum512(w.b.Bytes())
}

type derivedMaterial struct {
	txKeyI2R     []byte
	txIVI2R      []byte
	txKeyR2I     []byte
	txIVR2I      []byte
	confirmI     [ConfirmSize]byte
	confirmR     [ConfirmSize]byte
	rekeyAuthKey [RekeyAuthKeySize]byte
	nextChainKey [ChainKeySize]byte
}

func (d *derivedMaterial) Clear() {
	clear(d.txKeyI2R)
	clear(d.txIVI2R)
	clear(d.txKeyR2I)
	clear(d.txIVR2I)
	clear(d.confirmI[:])
	clear(d.confirmR[:])
	clear(d.rekeyAuthKey[:])
	clear(d.nextChainKey[:])
}

func len32Wrap(b []byte) []byte {
	out := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(out[:4], uint32(len(b)))
	copy(out[4:], b)
	return out
}

type deriveKeysInput struct {
	aeadSuite      aead.Suite
	isHybrid       bool
	chainPrev      [ChainKeySize]byte
	ssC            []byte
	ssPQ           []byte
	pskBytes       []byte
	transcriptHash [64]byte
}

func extractChainKey(in deriveKeysInput) ([]byte, error) {
	wC := len32Wrap(in.ssC)
	defer clear(wC)
	ck1, err := hkdf.Extract(sha512.New, wC, in.chainPrev[:])
	if err != nil {
		return nil, err
	}
	ck := ck1
	if in.isHybrid {
		wPQ := len32Wrap(in.ssPQ)
		defer clear(wPQ)
		ck2, err := hkdf.Extract(sha512.New, wPQ, ck1)
		clear(ck1)
		if err != nil {
			return nil, err
		}
		ck = ck2
	}
	wPSK := len32Wrap(in.pskBytes)
	defer clear(wPSK)
	ck3, err := hkdf.Extract(sha512.New, wPSK, ck)
	clear(ck)
	if err != nil {
		return nil, err
	}
	return ck3, nil
}

func expandLabeled(prk []byte, label string, th [64]byte, n int) ([]byte, error) {
	info := make([]byte, len(label)+len(th))
	copy(info, label)
	copy(info[len(label):], th[:])
	return hkdf.Expand(sha512.New, prk, string(info), n)
}

func expandInto(dst, prk []byte, label string, th [64]byte) error {
	val, err := expandLabeled(prk, label, th, len(dst))
	if err != nil {
		return err
	}
	copy(dst, val)
	clear(val)
	return nil
}

func deriveSessionKeys(in deriveKeysInput) (*derivedMaterial, error) {
	prk, err := extractChainKey(in)
	if err != nil {
		return nil, err
	}
	defer clear(prk)

	dm := &derivedMaterial{}
	keySize := in.aeadSuite.KeySize()
	nonceSize := in.aeadSuite.NonceSize()
	th := in.transcriptHash

	sliceTargets := []struct {
		dst   *[]byte
		label string
		size  int
	}{
		{&dm.txKeyI2R, "tx-key-i2r", keySize},
		{&dm.txIVI2R, "tx-iv-i2r", nonceSize},
		{&dm.txKeyR2I, "tx-key-r2i", keySize},
		{&dm.txIVR2I, "tx-iv-r2i", nonceSize},
	}
	for _, t := range sliceTargets {
		val, err := expandLabeled(prk, t.label, th, t.size)
		if err != nil {
			dm.Clear()
			return nil, err
		}
		*t.dst = val
	}

	fixedTargets := []struct {
		dst   []byte
		label string
	}{
		{dm.confirmI[:], "confirm-i"},
		{dm.confirmR[:], "confirm-r"},
		{dm.rekeyAuthKey[:], "rekey-auth"},
		{dm.nextChainKey[:], "next-chain"},
	}
	for _, t := range fixedTargets {
		if err := expandInto(t.dst, prk, t.label, th); err != nil {
			dm.Clear()
			return nil, err
		}
	}
	return dm, nil
}

func sigInput(prefix string, th [64]byte) []byte {
	out := make([]byte, len(prefix)+len(th))
	copy(out, prefix)
	copy(out[len(prefix):], th[:])
	return out
}
