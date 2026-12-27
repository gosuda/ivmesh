package l3

import (
	"encoding/binary"
	"net/netip"
)

var ipv4LimitedBroadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

func isEligibleICMPv4Addr(addr netip.Addr) bool {
	if !addr.IsValid() || !addr.Is4() {
		return false
	}
	u := addr.Unmap()
	if u.IsMulticast() || u.IsUnspecified() || u == ipv4LimitedBroadcast {
		return false
	}
	return true
}

func validateICMPv4FragNeededInput(origPkt []byte, origInfo PacketInfo) error {
	if origInfo.IPVersion != 4 || !origInfo.DF {
		return ErrNotICMPError
	}
	// RFC 1122/1812: never send an ICMP error in response to non-initial IPv4 fragments.
	if origInfo.FragOffset != 0 || (len(origPkt) >= 8 && (binary.BigEndian.Uint16(origPkt[6:8])&0x1fff) != 0) {
		return ErrNotICMPError
	}
	// RFC 1122/1812: never send an ICMP error in response to ICMP errors or
	// non-echo ICMP messages (such as Redirect type 5).
	if origInfo.Proto == ProtoICMP && origInfo.ICMPType != 8 && origInfo.ICMPType != 0 {
		return ErrNotICMPError
	}
	// RFC 1122/1812: never send an ICMP error for multicast/broadcast/unspecified addresses.
	if !isEligibleICMPv4Addr(origInfo.DstIP) || !isEligibleICMPv4Addr(origInfo.SrcIP) {
		return ErrNotICMPError
	}
	if origInfo.TotalLen < origInfo.IPHeaderLen || origInfo.TotalLen > len(origPkt) {
		return ErrMalformedIPHeader
	}
	return nil
}

// SynthesizeICMPv4FragNeeded builds a local ICMPv4 Destination Unreachable /
// Fragmentation Needed (Type 3, Code 4) packet advertising nextHopMTU back to
// the sender of an oversized DF IPv4 packet.
//
// If dstBuf has enough capacity (at least 20 + 8 + min(len(origPkt), ihl+8) bytes),
// the packet is written into dstBuf with zero allocations.
// If routerIP is a valid IPv4 address it is used as the ICMP source IP; otherwise
// origInfo.DstIP is used.
func SynthesizeICMPv4FragNeeded(dstBuf, origPkt []byte, origInfo PacketInfo, routerIP netip.Addr, nextHopMTU uint16) ([]byte, error) {
	if err := validateICMPv4FragNeededInput(origPkt, origInfo); err != nil {
		return nil, err
	}

	quoteLen := min(origInfo.IPHeaderLen+8, origInfo.TotalLen)
	totalLen := 20 + 8 + quoteLen

	var out []byte
	if cap(dstBuf) >= totalLen {
		out = dstBuf[:totalLen]
		clear(out[:28])
	} else {
		out = make([]byte, totalLen)
	}

	// IPv4 header (20 bytes).
	out[0] = 0x45 // Version 4, IHL 5
	out[1] = 0x00 // DSCP/ECN
	binary.BigEndian.PutUint16(out[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(out[4:6], 0)      // Identification
	binary.BigEndian.PutUint16(out[6:8], 0x4000) // DF
	out[8] = 64                                  // TTL
	out[9] = ProtoICMP
	// Checksum at out[10:12] computed after addresses.

	srcIP := routerIP
	if !srcIP.IsValid() || !srcIP.Is4() {
		srcIP = origInfo.DstIP
	}
	s4 := srcIP.As4()
	d4 := origInfo.SrcIP.As4()
	copy(out[12:16], s4[:])
	copy(out[16:20], d4[:])
	binary.BigEndian.PutUint16(out[10:12], ComputeChecksum(out[:20]))

	// ICMPv4 header (8 bytes) + quoted original packet.
	icmp := out[20:]
	icmp[0] = 3 // Destination Unreachable
	icmp[1] = 4 // Fragmentation Needed and DF Set
	// Checksum at icmp[2:4].
	icmp[4] = 0
	icmp[5] = 0
	binary.BigEndian.PutUint16(icmp[6:8], nextHopMTU)
	copy(icmp[8:], origPkt[:quoteLen])
	binary.BigEndian.PutUint16(icmp[2:4], ComputeChecksum(icmp))

	return out, nil
}
