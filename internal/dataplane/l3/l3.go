// Package l3 provides zero-allocation IPv4/IPv6 and L4 header parsing,
// RFC 1624 incremental checksum updates, dynamic TCP MSS clamping and insertion,
// and local ICMPv4 Fragmentation Needed synthesis.
package l3

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

const (
	// DefaultTUNMTU is the fixed default TUN MTU matching RFC 8200 IPv6 minimum.
	DefaultTUNMTU = 1280

	// EnvelopeOverhead is the 28-byte Cat-5 data-plane framing overhead
	// (12-byte header + 16-byte AEAD tag).
	EnvelopeOverhead = 28

	// IVNPProtocol241Overhead is the zero-hop IVNP protocol 241 framing overhead.
	IVNPProtocol241Overhead = 131

	// VQUICMaxDatagram is the VQUIC single unreliable FrameDatagram ceiling.
	VQUICMaxDatagram = 1420

	// ShapedVQUICRecommended is IVNP's RecommendedPayload on shaped VQUIC.
	ShapedVQUICRecommended = 1074

	// UnshapedRecommended is IVNP's RecommendedPayload on unshaped VQUIC, VTLS, and relays.
	UnshapedRecommended = 1280

	// ShapedVQUICBudget is the effective L3 budget E on shaped VQUIC (1074 - 28).
	ShapedVQUICBudget = 1046

	// UnshapedVQUICBudget is the effective L3 budget E on unshaped VQUIC and
	// promoted-safe VTLS/relayed paths when VQUIC is enabled (1280 - 28).
	UnshapedVQUICBudget = 1252

	// UnreliableVQUICL3Ceiling is the maximum L3 packet that rides as a single
	// unreliable VQUIC datagram (1420 - 131 - 28).
	UnreliableVQUICL3Ceiling = 1261

	// Dynamic TCP MSS constants for IPv4 (20B IP + 20B TCP) and IPv6 (40B IP + 20B TCP).
	ShapedMSSIPv4   = 1006
	ShapedMSSIPv6   = 986
	UnshapedMSSIPv4 = 1212
	UnshapedMSSIPv6 = 1192
	VTLSOnlyMSSIPv4 = 1240
	VTLSOnlyMSSIPv6 = 1220
)

// Standard IP protocol numbers.
const (
	ProtoICMP   uint8 = 1
	ProtoTCP    uint8 = 6
	ProtoUDP    uint8 = 17
	ProtoICMPv6 uint8 = 58
)

// TCP header flag bits.
const (
	TCPFlagFIN uint8 = 1 << 0
	TCPFlagSYN uint8 = 1 << 1
	TCPFlagRST uint8 = 1 << 2
	TCPFlagPSH uint8 = 1 << 3
	TCPFlagACK uint8 = 1 << 4
	TCPFlagURG uint8 = 1 << 5
)

// IPv6 extension header next-header identifiers.
const (
	ipv6NextHopByHop   uint8 = 0
	ipv6NextRouting    uint8 = 43
	ipv6NextFragment   uint8 = 44
	ipv6NextNoNextHdr  uint8 = 59
	ipv6NextDestOption uint8 = 60
)

var (
	ErrPacketTooShort    = errors.New("l3: packet too short")
	ErrUnsupportedIPVer  = errors.New("l3: unsupported IP version")
	ErrMalformedIPHeader = errors.New("l3: malformed IP header")
	ErrMalformedL4Header = errors.New("l3: malformed L4 header")
	ErrNotICMPError      = errors.New("l3: packet is not eligible for ICMP error synthesis")
)

// PacketInfo holds parsed L3 and L4 header metadata without heap allocation.
type PacketInfo struct {
	IPVersion   uint8
	Proto       uint8
	SrcIP       netip.Addr
	DstIP       netip.Addr
	SrcPort     uint16
	DstPort     uint16
	IPHeaderLen int
	L4HeaderLen int
	TotalLen    int
	DF          bool
	IsFragment  bool
	FragOffset  uint16
	TCPFlags    uint8
	ICMPType    uint8
	ICMPCode    uint8
	ICMPID      uint16
}

// Parse inspects an IPv4 or IPv6 packet in place with zero heap allocations.
func Parse(pkt []byte) (PacketInfo, error) {
	if len(pkt) < 1 {
		return PacketInfo{}, ErrPacketTooShort
	}
	ver := pkt[0] >> 4
	switch ver {
	case 4:
		return parseIPv4(pkt)
	case 6:
		return parseIPv6(pkt)
	default:
		return PacketInfo{}, ErrUnsupportedIPVer
	}
}

func parseIPv4(pkt []byte) (PacketInfo, error) {
	if len(pkt) < 20 {
		return PacketInfo{}, ErrPacketTooShort
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		return PacketInfo{}, ErrMalformedIPHeader
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen < ihl || totalLen > len(pkt) {
		return PacketInfo{}, ErrMalformedIPHeader
	}
	flagsFrag := binary.BigEndian.Uint16(pkt[6:8])
	df := (flagsFrag & 0x4000) != 0
	fragOffset := flagsFrag & 0x1fff
	moreFrags := (flagsFrag & 0x2000) != 0

	var src4, dst4 [4]byte
	copy(src4[:], pkt[12:16])
	copy(dst4[:], pkt[16:20])

	info := PacketInfo{
		IPVersion:   4,
		Proto:       pkt[9],
		SrcIP:       netip.AddrFrom4(src4),
		DstIP:       netip.AddrFrom4(dst4),
		IPHeaderLen: ihl,
		TotalLen:    totalLen,
		DF:          df,
		IsFragment:  fragOffset != 0 || moreFrags,
		FragOffset:  fragOffset,
	}

	// Non-initial fragments do not carry an L4 header.
	if fragOffset != 0 {
		return info, nil
	}
	if err := parseL4(pkt[ihl:totalLen], &info); err != nil {
		return PacketInfo{}, err
	}
	return info, nil
}

type ipv6ExtWalk struct {
	nextHdr        uint8
	offset         int
	isFrag         bool
	nonInitialFrag bool
	fragOffset     uint16
}

func walkIPv6ExtHeaders(pkt []byte, totalLen int) (ipv6ExtWalk, bool) {
	res := ipv6ExtWalk{
		nextHdr: pkt[6],
		offset:  40,
	}
	// Walk standard IPv6 extension headers with a strict loop bound.
	for range 8 {
		switch res.nextHdr {
		case ipv6NextHopByHop, ipv6NextRouting, ipv6NextDestOption:
			if res.offset+2 > totalLen {
				return ipv6ExtWalk{}, false
			}
			hdrLen := (int(pkt[res.offset+1]) + 1) * 8
			if res.offset+hdrLen > totalLen {
				return ipv6ExtWalk{}, false
			}
			res.nextHdr = pkt[res.offset]
			res.offset += hdrLen
		case ipv6NextFragment:
			if res.offset+8 > totalLen {
				return ipv6ExtWalk{}, false
			}
			fragField := binary.BigEndian.Uint16(pkt[res.offset+2 : res.offset+4])
			fragOff := fragField >> 3
			more := (fragField & 0x0001) != 0
			res.isFrag = fragOff != 0 || more
			if fragOff != 0 {
				res.nonInitialFrag = true
				res.fragOffset = fragOff
			}
			res.nextHdr = pkt[res.offset]
			res.offset += 8
		default:
			return res, true
		}
	}
	return ipv6ExtWalk{}, false
}

func parseIPv6(pkt []byte) (PacketInfo, error) {
	if len(pkt) < 40 {
		return PacketInfo{}, ErrPacketTooShort
	}
	payloadLen := int(binary.BigEndian.Uint16(pkt[4:6]))
	totalLen := 40 + payloadLen
	if totalLen > len(pkt) {
		return PacketInfo{}, ErrMalformedIPHeader
	}

	var src6, dst6 [16]byte
	copy(src6[:], pkt[8:24])
	copy(dst6[:], pkt[24:40])

	ext, ok := walkIPv6ExtHeaders(pkt, totalLen)
	if !ok {
		return PacketInfo{}, ErrMalformedIPHeader
	}
	info := PacketInfo{
		IPVersion:   6,
		Proto:       ext.nextHdr,
		SrcIP:       netip.AddrFrom16(src6),
		DstIP:       netip.AddrFrom16(dst6),
		IPHeaderLen: ext.offset,
		TotalLen:    totalLen,
		DF:          true, // IPv6 never fragments in transit
		IsFragment:  ext.isFrag,
		FragOffset:  ext.fragOffset,
	}
	if ext.nonInitialFrag || ext.nextHdr == ipv6NextNoNextHdr {
		return info, nil
	}
	if err := parseL4(pkt[ext.offset:totalLen], &info); err != nil {
		return PacketInfo{}, err
	}
	return info, nil
}

func parseL4(l4 []byte, info *PacketInfo) error {
	switch info.Proto {
	case ProtoTCP:
		if len(l4) < 20 {
			return ErrMalformedL4Header
		}
		dataOff := int(l4[12]>>4) * 4
		if dataOff < 20 || dataOff > len(l4) {
			return ErrMalformedL4Header
		}
		info.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		info.DstPort = binary.BigEndian.Uint16(l4[2:4])
		info.TCPFlags = l4[13]
		info.L4HeaderLen = dataOff
	case ProtoUDP:
		if len(l4) < 8 {
			return ErrMalformedL4Header
		}
		info.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		info.DstPort = binary.BigEndian.Uint16(l4[2:4])
		info.L4HeaderLen = 8
	case ProtoICMP, ProtoICMPv6:
		if len(l4) < 8 {
			return ErrMalformedL4Header
		}
		info.ICMPType = l4[0]
		info.ICMPCode = l4[1]
		info.L4HeaderLen = 8
		// Echo Request / Echo Reply carry an Identifier in bytes 4..5.
		if (info.Proto == ProtoICMP && (info.ICMPType == 8 || info.ICMPType == 0)) ||
			(info.Proto == ProtoICMPv6 && (info.ICMPType == 128 || info.ICMPType == 129)) {
			info.ICMPID = binary.BigEndian.Uint16(l4[4:6])
		}
	}
	return nil
}

// IsICMPError reports whether info represents an ICMPv4 or ICMPv6 error message
// that embeds the offending original packet (for related ConnTrack matching).
func (info PacketInfo) IsICMPError() bool {
	if info.IPVersion == 4 && info.Proto == ProtoICMP {
		// Destination Unreachable (3), Time Exceeded (11), Parameter Problem (12).
		return info.ICMPType == 3 || info.ICMPType == 11 || info.ICMPType == 12
	}
	if info.IPVersion == 6 && info.Proto == ProtoICMPv6 {
		// Dest Unreachable (1), Packet Too Big (2), Time Exceeded (3), Parameter Problem (4).
		return info.ICMPType >= 1 && info.ICMPType <= 4
	}
	return false
}

// ParseICMPErrorEmbedded extracts the embedded original packet header from an
// ICMPv4 or ICMPv6 error message. The embedded packet is typically truncated to
// IP header + first 8 bytes of L4 header, so this parser only requires 8 bytes
// of L4 header (ports or ICMP type/code/id) rather than a full 20-byte TCP header.
func ParseICMPErrorEmbedded(pkt []byte, outer PacketInfo) (PacketInfo, bool) {
	if !outer.IsICMPError() {
		return PacketInfo{}, false
	}
	embStart := outer.IPHeaderLen + 8
	if embStart >= outer.TotalLen || embStart >= len(pkt) {
		return PacketInfo{}, false
	}
	emb := pkt[embStart:outer.TotalLen]
	if len(emb) < 1 || (emb[0]>>4) != outer.IPVersion {
		return PacketInfo{}, false
	}
	switch outer.IPVersion {
	case 4:
		return parseEmbeddedIPv4(emb)
	case 6:
		return parseEmbeddedIPv6(emb)
	default:
		return PacketInfo{}, false
	}
}

func parseEmbeddedIPv4(emb []byte) (PacketInfo, bool) {
	if len(emb) < 20 {
		return PacketInfo{}, false
	}
	ihl := int(emb[0]&0x0f) * 4
	if ihl < 20 || len(emb) < ihl {
		return PacketInfo{}, false
	}
	var src4, dst4 [4]byte
	copy(src4[:], emb[12:16])
	copy(dst4[:], emb[16:20])
	inner := PacketInfo{
		IPVersion:   4,
		Proto:       emb[9],
		SrcIP:       netip.AddrFrom4(src4),
		DstIP:       netip.AddrFrom4(dst4),
		IPHeaderLen: ihl,
		TotalLen:    len(emb),
	}
	parseEmbeddedL4(emb[ihl:], &inner)
	return inner, true
}

func parseEmbeddedIPv6(emb []byte) (PacketInfo, bool) {
	if len(emb) < 40 {
		return PacketInfo{}, false
	}
	var src6, dst6 [16]byte
	copy(src6[:], emb[8:24])
	copy(dst6[:], emb[24:40])
	ext, ok := walkIPv6ExtHeaders(emb, len(emb))
	if !ok {
		return PacketInfo{}, false
	}
	inner := PacketInfo{
		IPVersion:   6,
		Proto:       ext.nextHdr,
		SrcIP:       netip.AddrFrom16(src6),
		DstIP:       netip.AddrFrom16(dst6),
		IPHeaderLen: ext.offset,
		TotalLen:    len(emb),
	}
	parseEmbeddedL4(emb[ext.offset:], &inner)
	return inner, true
}

func parseEmbeddedL4(l4 []byte, inner *PacketInfo) {
	switch inner.Proto {
	case ProtoTCP, ProtoUDP:
		if len(l4) >= 4 {
			inner.SrcPort = binary.BigEndian.Uint16(l4[0:2])
			inner.DstPort = binary.BigEndian.Uint16(l4[2:4])
		}
	case ProtoICMP, ProtoICMPv6:
		if len(l4) >= 6 {
			inner.ICMPType = l4[0]
			inner.ICMPCode = l4[1]
			inner.ICMPID = binary.BigEndian.Uint16(l4[4:6])
		}
	}
}
