package packet

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

func TestRejectTransportUDP(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		src, dst := V4(10, 0, 0, 2, 45000), V4(203, 0, 113, 1, 443)
		n := 20
		if v6 {
			src = FromIP(net.ParseIP("2001:db8::1"), 45000)
			dst = FromIP(net.ParseIP("2001:db8::2"), 443)
			n = 40
		}
		query, err := BuildUDP(src, dst, []byte("private payload"))
		if err != nil {
			t.Fatal(err)
		}
		reply := RejectTransport(query)
		if len(reply) != 2*(n+8) || !bytes.Equal(reply[n+8:], query[:n+8]) {
			t.Fatal("must quote only IP and UDP headers")
		}
		if !bytes.Equal(reply[n-2*int(src.Len):n-int(src.Len)], dst.NetIP()) || !bytes.Equal(reply[n-int(src.Len):n], src.NetIP()) {
			t.Fatal("wrong return path")
		}
		if v6 {
			pseudo := append([]byte(nil), reply[8:40]...)
			pseudo = append(pseudo, 0, 0, 0, byte(len(reply)-40), 0, 0, 0, 58)
			if checksum(append(pseudo, reply[40:]...)) != 0 {
				t.Fatal("invalid ICMPv6 checksum")
			}
		} else if checksum(reply[:20]) != 0 || checksum(reply[20:]) != 0 {
			t.Fatal("invalid IPv4 or ICMP checksum")
		}
	}
}

func TestRejectTransportIgnoresUnrelatedPackets(t *testing.T) {
	src, dst := V4(10, 0, 0, 2, 45000), V4(203, 0, 113, 1, 443)
	rst, _ := BuildTCP(src, dst, 4)
	ack, _ := BuildTCP(src, dst, 16)
	frag, _ := BuildUDP(src, dst, make([]byte, 16))
	frag[6] = 0x20
	dst.Port = 53
	dns, _ := BuildUDP(src, dst, []byte("query"))
	for _, p := range [][]byte{nil, rst, ack, frag, dns} {
		if RejectTransport(p) != nil {
			t.Fatal("unexpected reply")
		}
	}
}

func TestRejectOffloadAndFastOpen(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		src, dst := V4(10, 0, 0, 2, 45000), V4(203, 0, 113, 1, 443)
		n := 20
		if v6 {
			src = FromIP(net.ParseIP("2001:db8::1"), 45000)
			dst = FromIP(net.ParseIP("2001:db8::2"), 853)
			n = 40
		}
		query, _ := BuildUDP(src, dst, []byte("private payload"))
		want := RejectTransport(query)
		if v6 {
			clear(query[4:6])
		} else {
			clear(query[2:4])
			clear(query[10:12])
		}
		if len(want) == 0 || !bytes.Equal(RejectTransport(query), want) {
			t.Fatal("offload quote invalid")
		}
		for _, flags := range []byte{0x12, 3, 6} {
			syn, _ := BuildTCP(src, dst, flags)
			if RejectTransport(syn) != nil {
				t.Fatalf("answered flags %x", flags)
			}
		}
		syn, _ := BuildTCP(src, dst, 2)
		syn = append(syn, 1, 2, 3)
		if v6 {
			clear(syn[4:6])
		} else {
			clear(syn[2:4])
		}
		rst := RejectTransport(syn)
		var h Header
		if Parse(rst, &h) != nil || ValidChecksums(rst) != nil || !h.RST || !h.ACK || h.Ack != 5 || binary.BigEndian.Uint32(rst[n+4:]) != 0 {
			t.Fatal("invalid Fast Open reset")
		}
	}
}

func TestRejectGroupAndLongExtension(t *testing.T) {
	src, dst := V4(10, 0, 0, 2, 443), V4(224, 0, 0, 1, 443)
	for _, pair := range [][2]Addr{{src, dst}, {dst, src}} {
		u, _ := BuildUDP(pair[0], pair[1], nil)
		if RejectTransport(u) != nil {
			t.Fatal("reflected multicast")
		}
	}
	u, _ := BuildUDP(FromIP(net.ParseIP("2001:db8::1"), 45000), FromIP(net.ParseIP("2001:db8::2"), 443), nil)
	b := append(append([]byte(nil), u[:40]...), make([]byte, 1240)...)
	b = append(b, u[40:]...)
	b[6], b[40], b[41] = 60, 17, 154
	clear(b[4:6])
	var h Header
	if Parse(b, &h) != nil || RejectTransport(b) != nil {
		t.Fatal("oversized extension quote")
	}
}
