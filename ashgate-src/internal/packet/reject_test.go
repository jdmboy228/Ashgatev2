package packet

import (
	"bytes"
	"net"
	"testing"
)

func TestRejectHTTPSUDP(t *testing.T) {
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
		reply := RejectHTTPS(query)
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

func TestRejectHTTPSIgnoresUnrelatedPackets(t *testing.T) {
	src, dst := V4(10, 0, 0, 2, 45000), V4(203, 0, 113, 1, 443)
	rst, _ := BuildTCP(src, dst, 4)
	ack, _ := BuildTCP(src, dst, 16)
	frag, _ := BuildUDP(src, dst, make([]byte, 16))
	frag[6] = 0x20
	dst.Port = 53
	dns, _ := BuildUDP(src, dst, []byte("query"))
	for _, p := range [][]byte{nil, rst, ack, frag, dns} {
		if RejectHTTPS(p) != nil {
			t.Fatal("unexpected reply")
		}
	}
}
