package packet

import "encoding/binary"

// RejectTransport builds an inbound-only error for a locally unavailable
// transport. Never reflect fragments, resets or arbitrary UDP payloads.
func RejectTransport(pkt []byte) []byte {
	var h Header
	if Parse(pkt, &h) != nil || h.Frag || h.L4Off == 0 || MulticastOrBroadcast(h.Dst) || MulticastOrBroadcast(h.Src) {
		return nil
	}
	if h.Proto == ProtoTCP {
		if !h.SYN || h.ACK || h.RST || h.FIN {
			return nil
		}
		rst, err := BuildTCP(h.Dst, h.Src, 0x14)
		var out Header
		if err != nil || Parse(rst, &out) != nil {
			return nil
		}
		binary.BigEndian.PutUint32(rst[out.L4Off+4:], 0)
		seq := binary.BigEndian.Uint32(pkt[h.L4Off+4:])
		binary.BigEndian.PutUint32(rst[out.L4Off+8:], seq+1+uint32(h.PayloadLen))
		binary.BigEndian.PutUint16(rst[out.L4Off+14:], 0)
		if setTransportChecksum(rst, &out) != nil {
			return nil
		}
		return rst
	}
	// Quote just the IP and UDP headers to identify the socket. Bound
	// extension headers so the error fits within the IPv6 minimum MTU.
	if h.Proto != ProtoUDP || (h.Dst.Port != 443 && h.Dst.Port != 853) || h.PayloadOff > 1280-48 {
		return nil
	}
	quote := pkt[:h.PayloadOff]
	if h.Ver == 4 {
		b := make([]byte, 28+len(quote))
		b[0], b[8], b[9] = 0x45, 64, 1
		binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
		copy(b[12:16], h.Dst.IP[:4])
		copy(b[16:20], h.Src.IP[:4])
		b[20], b[21] = 3, 3
		if h.IPEnd > 65535 {
			return nil
		}
		copy(b[28:], quote)
		// Offloaded outbound headers may still have zero length or checksum.
		binary.BigEndian.PutUint16(b[30:], uint16(h.IPEnd))
		if setIPv4Checksum(b[28:], h.IHL) != nil {
			return nil
		}
		binary.BigEndian.PutUint16(b[22:], checksum(b[20:]))
		binary.BigEndian.PutUint16(b[10:], checksum(b[:20]))
		return b
	}
	b := make([]byte, 48+len(quote))
	b[0], b[6], b[7] = 0x60, 58, 64
	binary.BigEndian.PutUint16(b[4:], uint16(len(b)-40))
	copy(b[8:24], h.Dst.IP[:])
	copy(b[24:40], h.Src.IP[:])
	b[40], b[41] = 1, 4
	if h.IPEnd-40 > 65535 {
		return nil
	}
	copy(b[48:], quote)
	binary.BigEndian.PutUint16(b[52:], uint16(h.IPEnd-40))
	out := Header{Ver: 6, Proto: 58, L4Off: 40, IPEnd: len(b)}
	binary.BigEndian.PutUint16(b[42:], transportChecksum(b, &out))
	return b
}
