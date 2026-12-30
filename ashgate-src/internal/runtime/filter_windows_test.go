//go:build windows

package runtime

import (
	"net"
	"path/filepath"
	"runtime"
	"testing"
	"unsafe"

	"ashgate/internal/packet"
	"ashgate/internal/windivert"
	"golang.org/x/sys/windows"
)

func loadWinDivertHelpers(t *testing.T) (compileProc, evalProc *windows.LazyProc) {
	t.Helper()
	dir := t.TempDir()
	if err := windivert.Stage(dir); err != nil {
		t.Fatalf("stage WinDivert.dll: %v", err)
	}
	dll := windows.NewLazyDLL(filepath.Join(dir, "WinDivert.dll"))
	if err := dll.Load(); err != nil {
		t.Fatalf("load WinDivert.dll: %v", err)
	}
	t.Cleanup(func() {
		// Release the DLL handle before t.TempDir removes the staged directory.
		_ = windows.FreeLibrary(windows.Handle(dll.Handle()))
	})
	return dll.NewProc("WinDivertHelperCompileFilter"), dll.NewProc("WinDivertHelperEvalFilter")
}

func compileWinDivertFilter(t *testing.T, compileProc *windows.LazyProc, filter string, layer uint8) {
	t.Helper()
	fPtr, err := windows.BytePtrFromString(filter)
	if err != nil {
		t.Fatal(err)
	}
	var errStr *byte
	var errPos uint32
	r, _, callErr := compileProc.Call(
		uintptr(unsafe.Pointer(fPtr)),
		uintptr(layer),
		0,
		0,
		uintptr(unsafe.Pointer(&errStr)),
		uintptr(unsafe.Pointer(&errPos)),
	)
	runtime.KeepAlive(fPtr)
	if r == 0 {
		msg := ""
		if errStr != nil {
			msg = windows.BytePtrToString(errStr)
		}
		t.Fatalf("WinDivertHelperCompileFilter rejected %q at pos %d: %s (%v)", filter, errPos, msg, callErr)
	}
}

func evalWinDivertFilter(t *testing.T, evalProc *windows.LazyProc, filter string, pkt []byte, addr *windivert.Address) bool {
	t.Helper()
	fPtr, err := windows.BytePtrFromString(filter)
	if err != nil {
		t.Fatal(err)
	}
	r, _, _ := evalProc.Call(
		uintptr(unsafe.Pointer(fPtr)),
		uintptr(unsafe.Pointer(&pkt[0])),
		uintptr(len(pkt)),
		uintptr(unsafe.Pointer(addr)),
	)
	runtime.KeepAlive(fPtr)
	runtime.KeepAlive(pkt)
	runtime.KeepAlive(addr)
	return r != 0
}

func TestWinDivertNetFilterCompileAndEval(t *testing.T) {
	compileProc, evalProc := loadWinDivertHelpers(t)

	fOne := netFilter(34010, 34010)
	fTwo := netFilter(34010, 34011)
	compileWinDivertFilter(t, compileProc, fOne, windivert.LayerNetwork)
	compileWinDivertFilter(t, compileProc, fTwo, windivert.LayerNetwork)
	compileWinDivertFilter(t, compileProc, unsupportedFilter, windivert.LayerNetwork)

	v4 := func(ip string, port uint16) packet.Addr {
		return packet.FromIP(net.ParseIP(ip), port)
	}
	v6 := func(ip string, port uint16) packet.Addr {
		return packet.FromIP(net.ParseIP(ip), port)
	}
	mustUDP := func(src, dst packet.Addr) []byte {
		t.Helper()
		p, err := packet.BuildUDP(src, dst, []byte("payload"))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	mustTCP := func(src, dst packet.Addr) []byte {
		t.Helper()
		p, err := packet.BuildTCP(src, dst, 0x02)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	netAddr := func(ipv6, loopback bool) windivert.Address {
		var a windivert.Address
		a.SetLayer(windivert.LayerNetwork)
		a.SetEvent(windivert.EventNetworkPacket)
		a.SetOutbound(true)
		a.SetIPv6(ipv6)
		a.SetLoopback(loopback)
		return a
	}

	cases := []struct {
		name     string
		pkt      []byte
		ipv6     bool
		loopback bool
		want     bool
	}{
		// Must NOT be captured: DHCPv4, DHCPv6, IPv4 broadcast/multicast, IPv6 multicast, non-relay loopback.
		{"dhcpv4-discover-broadcast", mustUDP(v4("0.0.0.0", 68), v4("255.255.255.255", 67)), false, false, false},
		{"dhcpv4-rebind-broadcast", mustUDP(v4("192.168.31.26", 68), v4("255.255.255.255", 67)), false, false, false},
		{"dhcpv4-renew-unicast-lan", mustUDP(v4("192.168.31.26", 68), v4("192.168.31.1", 67)), false, false, false},
		{"dhcpv4-renew-unicast-isp", mustUDP(v4("192.168.31.26", 68), v4("203.0.113.1", 67)), false, false, false},
		{"dhcpv6-multicast", mustUDP(v6("fe80::1", 546), v6("ff02::1:2", 547)), true, false, false},
		{"dhcpv6-unicast", mustUDP(v6("fe80::1", 546), v6("fe80::2", 547)), true, false, false},
		{"mdns-v4", mustUDP(v4("192.168.31.26", 5353), v4("224.0.0.251", 5353)), false, false, false},
		{"ssdp-v4", mustUDP(v4("192.168.31.26", 50000), v4("239.255.255.250", 1900)), false, false, false},
		{"llmnr-v6", mustUDP(v6("fe80::1", 50000), v6("ff02::1:3", 5355)), true, false, false},
		{"loopback-non-relay", mustTCP(v4("127.0.0.1", 50000), v4("127.0.0.1", 1080)), false, true, false},

		// MUST be captured: DNS (router v4/v6, public), DoT/DoQ/DoH, regular TCP/UDP, relay returns, non-68 UDP to 67.
		{"dns-router-v4", mustUDP(v4("192.168.31.26", 50000), v4("192.168.31.1", 53)), false, false, true},
		{"dns-router-v6-linklocal", mustUDP(v6("fe80::1", 50000), v6("fe80::2", 53)), true, false, true},
		{"dns-public-v4", mustUDP(v4("192.168.31.26", 50000), v4("1.1.1.1", 53)), false, false, true},
		{"dns-public-v6", mustUDP(v6("2001:db8::1", 50000), v6("2606:4700:4700::1111", 53)), true, false, true},
		{"dot-tcp-853", mustTCP(v4("192.168.31.26", 50000), v4("1.1.1.1", 853)), false, false, true},
		{"doq-udp-853", mustUDP(v4("192.168.31.26", 50000), v4("1.1.1.1", 853)), false, false, true},
		{"doh-tcp-443", mustTCP(v4("192.168.31.26", 50000), v4("1.1.1.1", 443)), false, false, true},
		{"public-tcp-v4", mustTCP(v4("192.168.31.26", 50000), v4("203.0.113.10", 443)), false, false, true},
		{"public-udp-v4", mustUDP(v4("192.168.31.26", 50000), v4("203.0.113.10", 443)), false, false, true},
		{"non-dhcp-src-port-to-67", mustUDP(v4("192.168.31.26", 50000), v4("203.0.113.10", 67)), false, false, true},
		{"relay4-return-loopback", mustTCP(v4("127.0.0.1", 34010), v4("127.0.0.1", 50000)), false, true, true},
		{"relay6-return-loopback", mustTCP(v6("::1", 34011), v6("::1", 50000)), true, true, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := netAddr(tc.ipv6, tc.loopback)
			if got := evalWinDivertFilter(t, evalProc, fTwo, tc.pkt, &addr); got != tc.want {
				t.Fatalf("eval(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}
