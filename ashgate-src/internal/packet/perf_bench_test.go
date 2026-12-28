package packet

import (
	"net"
	"testing"
)

func makeTCPPacket(t testing.TB, payloadLen int) ([]byte, Header) {
	t.Helper()
	src := V4(10, 0, 0, 9, 41234)
	dst := V4(93, 184, 216, 34, 443)
	pkt, err := BuildTCP(src, dst, 0x18)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, len(pkt)+payloadLen)
	copy(out, pkt)
	for i := len(pkt); i < len(out); i++ {
		out[i] = byte(i)
	}
	out[2] = byte(len(out) >> 8)
	out[3] = byte(len(out))
	var h Header
	if err := Parse(out, &h); err != nil {
		t.Fatal(err)
	}
	if err := Rewrite(out, &h, src, dst); err != nil {
		t.Fatal(err)
	}
	return out, h
}

func makeIPv6TCPPacket(t testing.TB, payloadLen int) ([]byte, Header) {
	t.Helper()
	src := V6(net.ParseIP("2001:db8::10"), 41234)
	dst := V6(net.ParseIP("2001:db8::20"), 443)
	pkt, err := BuildTCP(src, dst, 0x18)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, len(pkt)+payloadLen)
	copy(out, pkt)
	for i := len(pkt); i < len(out); i++ {
		out[i] = byte(i)
	}
	pl := len(out) - 40
	out[4] = byte(pl >> 8)
	out[5] = byte(pl)
	var h Header
	if err := Parse(out, &h); err != nil {
		t.Fatal(err)
	}
	if err := Rewrite(out, &h, src, dst); err != nil {
		t.Fatal(err)
	}
	return out, h
}

func BenchmarkRewriteTCP64(b *testing.B) {
	pkt, h := makeTCPPacket(b, 24)
	src := V4(10, 0, 0, 9, 55001)
	dst := V4(10, 0, 0, 9, 18080)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := Rewrite(pkt, &h, src, dst); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRewriteTCP1460(b *testing.B) {
	pkt, h := makeTCPPacket(b, 1460)
	src := V4(10, 0, 0, 9, 55001)
	dst := V4(10, 0, 0, 9, 18080)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := Rewrite(pkt, &h, src, dst); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRewriteIPv6TCP1460(b *testing.B) {
	pkt, h := makeIPv6TCPPacket(b, 1460)
	src := V6(net.ParseIP("2001:db8::10"), 55001)
	dst := V6(net.ParseIP("2001:db8::10"), 18080)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := Rewrite(pkt, &h, src, dst); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRewriteUDP1460(b *testing.B) {
	payload := make([]byte, 1460)
	for i := range payload {
		payload[i] = byte(i)
	}
	pkt, err := BuildUDP(V4(10, 0, 0, 9, 51234), V4(1, 1, 1, 1, 443), payload)
	if err != nil {
		b.Fatal(err)
	}
	var h Header
	if err := Parse(pkt, &h); err != nil {
		b.Fatal(err)
	}
	src := V4(10, 0, 0, 9, 55001)
	dst := V4(10, 0, 0, 9, 18080)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := Rewrite(pkt, &h, src, dst); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParse(b *testing.B) {
	tcp4, _ := makeTCPPacket(b, 1460)
	tcp6, _ := makeIPv6TCPPacket(b, 1440)
	udp4, err := BuildUDP(V4(10, 0, 0, 9, 51234), V4(192, 0, 2, 1, 443), make([]byte, 1200))
	if err != nil {
		b.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		pkt     []byte
		payload int
	}{
		{"IPv4TCP", tcp4, 1460},
		{"IPv6TCP", tcp6, 1440},
		{"IPv4UDP", udp4, 1200},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var h Header
			b.ReportAllocs()
			for b.Loop() {
				if err := Parse(tc.pkt, &h); err != nil {
					b.Fatal(err)
				}
			}
			if h.PayloadLen != tc.payload || h.Dst.Port != 443 {
				b.Fatalf("unexpected header: %+v", h)
			}
		})
	}
}
