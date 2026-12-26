package l3

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// ChecksumSum accumulates the 16-bit one's complement sum of data onto init.
func ChecksumSum(init uint32, data []byte) uint32 {
	sum := init
	n := len(data)
	i := 0
	for i+1 < n {
		sum += uint32(data[i])<<8 | uint32(data[i+1])
		i += 2
	}
	if i < n {
		sum += uint32(data[i]) << 8
	}
	return sum
}

// ChecksumFold folds a 32-bit accumulator into a 16-bit one's complement checksum.
func ChecksumFold(sum uint32) uint16 {
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// ComputeChecksum computes the RFC 1071 16-bit Internet checksum over data.
func ComputeChecksum(data []byte) uint16 {
	return ChecksumFold(ChecksumSum(0, data))
}

// UpdateChecksum16 applies an RFC 1624 Equation 3 incremental update when a
// single 16-bit aligned word in the covered payload changes from oldVal to newVal.
func UpdateChecksum16(oldCsum, oldVal, newVal uint16) uint16 {
	sum := uint32(^oldCsum) + uint32(^oldVal) + uint32(newVal)
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// UpdateChecksum32 applies an RFC 1624 incremental update when an aligned
// 32-bit value changes from oldVal to newVal.
func UpdateChecksum32(oldCsum uint16, oldVal, newVal uint32) uint16 {
	c := UpdateChecksum16(oldCsum, uint16(oldVal>>16), uint16(newVal>>16))
	return UpdateChecksum16(c, uint16(oldVal), uint16(newVal))
}

// PseudoHeaderSum returns the uncomplemented 32-bit one's complement sum of the
// IPv4 or IPv6 L4 pseudo-header.
func PseudoHeaderSum(src, dst netip.Addr, proto uint8, l4Len int) uint32 {
	var sum uint32
	if src.Is4() && dst.Is4() {
		s4 := src.As4()
		d4 := dst.As4()
		sum = ChecksumSum(sum, s4[:])
		sum = ChecksumSum(sum, d4[:])
		sum += uint32(proto)
		sum += uint32(l4Len)
		return sum
	}
	s6 := src.As16()
	d6 := dst.As16()
	sum = ChecksumSum(sum, s6[:])
	sum = ChecksumSum(sum, d6[:])
	sum += uint32(l4Len >> 16)
	sum += uint32(l4Len & 0xffff)
	sum += uint32(proto)
	return sum
}

// ComputeTCPChecksum computes the complete TCP checksum over pkt for a parsed
// TCP packet, ignoring the existing checksum field bytes.
func ComputeTCPChecksum(pkt []byte, info PacketInfo) uint16 {
	l4 := pkt[info.IPHeaderLen:info.TotalLen]
	sum := PseudoHeaderSum(info.SrcIP, info.DstIP, ProtoTCP, len(l4))
	// Sum header bytes before checksum field (0..15) and after checksum field (18..end).
	sum = ChecksumSum(sum, l4[:16])
	if len(l4) > 18 {
		sum = ChecksumSum(sum, l4[18:])
	}
	return ChecksumFold(sum)
}

// ComputeUDPChecksum computes the complete UDP checksum over pkt for a parsed
// UDP packet. Per RFC 768/8200, a computed checksum of 0x0000 is encoded as 0xFFFF.
func ComputeUDPChecksum(pkt []byte, info PacketInfo) uint16 {
	l4 := pkt[info.IPHeaderLen:info.TotalLen]
	sum := PseudoHeaderSum(info.SrcIP, info.DstIP, ProtoUDP, len(l4))
	sum = ChecksumSum(sum, l4[:6])
	if len(l4) > 8 {
		sum = ChecksumSum(sum, l4[8:])
	}
	csum := ChecksumFold(sum)
	if csum == 0 {
		return 0xffff
	}
	return csum
}

// FinalizePartialChecksum completes a partial checksum signaled by Linux
// VIRTIO_NET_HDR_F_NEEDS_CSUM before performing incremental RFC 1624 edits.
// In Linux virtio_net_hdr, the field at csumStart+csumOffset already contains
// the uncomplemented pseudo-header checksum, so summing pkt[csumStart:] and
// folding yields the final checksum.
func FinalizePartialChecksum(pkt []byte, csumStart, csumOffset uint16, isUDP bool) error {
	start := int(csumStart)
	pos := start + int(csumOffset)
	if start >= len(pkt) || pos+2 > len(pkt) {
		return errors.New("l3: partial checksum offset out of bounds")
	}
	sum := ChecksumSum(0, pkt[start:])
	csum := ChecksumFold(sum)
	if isUDP && csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(pkt[pos:pos+2], csum)
	return nil
}
