package engine

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"

	"ashgate/internal/packet"
	"ashgate/internal/rules"
)

func TestPlayerTransportFallback(t *testing.T) {
	for _, mode := range []string{"app-tcp-only", "app-http", "global-http", "global-socks"} {
		t.Run(mode, func(t *testing.T) {
			c := testConfig()
			c.Rules[0].Process = "browser.exe"
			switch mode {
			case "app-tcp-only":
				c.Rules[0].TCPOnly = true
			case "app-http":
				c.Rules[0].Proxy = "web"
			case "global-http":
				c.Rules = nil
				c.GlobalProxy = "web"
				c.UDPUnsupported = "direct"
			case "global-socks":
				c.Rules = nil
				c.GlobalProxy = "socks"
			}
			inj := &memInj{}
			e, _ := newEngine(t, c, fixedRes{p: rules.Process{PID: 7, Name: "browser.exe"}, ok: true}, &fakeDial{}, inj)
			e.DisableIPv6Relay()
			for _, v6 := range []bool{false, true} {
				src, dst := packet.V4(10, 0, 0, 2, 41000), packet.V4(203, 0, 113, 22, 443)
				if v6 {
					src = packet.FromIP(net.ParseIP("2001:db8::1"), 41000)
					dst = packet.FromIP(net.ParseIP("2001:db8::2"), 443)
				}
				u, err := packet.BuildUDP(src, dst, make([]byte, 1200))
				if err != nil {
					t.Fatal(err)
				}
				before := inj.count()
				r := e.HandlePacket(u, Meta{}, true)
				if mode == "global-socks" {
					if r.Action != ActionUDP || inj.count() != before {
						t.Fatal("supported UDP must stay proxied")
					}
				} else {
					if r.Action != ActionDrop || inj.count() != before+1 {
						t.Fatalf("IPv6=%v: blocked QUIC needs a local error, got action %v, replies %d", v6, r.Action, inj.count()-before)
					}
					reply := inj.packet(before)
					if v6 {
						if reply[6] != 58 || reply[40] != 1 || reply[41] != 4 {
							t.Fatal("expected ICMPv6 port unreachable")
						}
					} else if reply[9] != 1 || reply[20] != 3 || reply[21] != 3 {
						t.Fatal("expected ICMP port unreachable")
					}
					if e.HandlePacket(u, Meta{}, true).Action != ActionDrop || inj.count() != before+1 {
						t.Fatal("cached drop must stay silent")
					}
				}
				syn, err := packet.BuildTCP(src, dst, 2)
				if err != nil {
					t.Fatal(err)
				}
				before = inj.count()
				if v6 {
					binary.BigEndian.PutUint32(syn[44:], 1234)
				}
				r = e.HandlePacket(syn, Meta{}, true)
				if !v6 {
					if r.Action != ActionModified || inj.count() != before {
						t.Fatal("IPv4 HTTPS must use the relay")
					}
				} else {
					if r.Action != ActionDrop || inj.count() != before+1 {
						t.Fatal("missing local refusal for unavailable IPv6 relay")
					}
					rst := inj.packet(before)
					var h packet.Header
					if packet.Parse(rst, &h) != nil || packet.ValidChecksums(rst) != nil || !h.RST || !h.ACK || h.Ack != 1235 || h.Src != dst || h.Dst != src {
						t.Fatalf("bad reset %+v", h)
					}
				}
			}
		})
	}
}

func TestTwitchRoutes(t *testing.T) {
	names := []string{"twitch.tv", "gql.twitch.tv", "usher.ttvnw.net", "video-edge.ttvnw.net", "video-edge.hls.ttvnw.net", "static.jtvnw.net", "assets.twitchcdn.net"}
	for _, global := range []bool{false, true} {
		c := testConfig()
		c.Rules[0].Process = "browser.exe"
		if global {
			c.GlobalProxy = "socks"
			c.Rules = nil
		}
		dns, _ := newEngine(t, c, svchost, &fakeDial{}, nil)
		browser, _ := newEngine(t, c, fixedRes{p: rules.Process{PID: 7, Name: "browser.exe"}, ok: true}, &fakeDial{}, nil)
		for i, name := range names {
			src := packet.V4(10, 0, 0, 2, uint16(51000+i))
			q := udpDNS(t, src, packet.V4(192, 168, 1, 1, 53), name)
			if r := dns.HandlePacket(q, Meta{}, true); r.Action != ActionUDP || r.UDP.ProxyName != "socks" {
				t.Fatalf("global=%v: DNS for %s escaped tunnel", global, name)
			}
			dst := packet.V4(203, 0, 113, byte(i+1), 443)
			browser.noteDNSAnswer(buildDNSAnswerPacket(42, name, []netip.Addr{dstNetIP(dst)}))
			syn, err := packet.BuildTCP(src, dst, 2)
			if err != nil {
				t.Fatal(err)
			}
			if browser.HandlePacket(syn, Meta{}, true).Action != ActionModified {
				t.Fatalf("global=%v: %s HTTPS not redirected", global, name)
			}
			if f := browser.byClient[tcpKey{Src: src, Dst: dst}]; f == nil || f.proxy.Name != "socks" {
				t.Fatalf("wrong proxy for %s", name)
			}
		}
	}
}
