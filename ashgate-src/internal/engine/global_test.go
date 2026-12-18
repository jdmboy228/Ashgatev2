package engine

import (
	"net"
	"testing"

	"ashgate/internal/packet"
	"ashgate/internal/rules"
)

func TestGlobalRouteSwitch(t *testing.T) {
	c := testConfig()
	c.Rules = nil
	c.UDPUnsupported = "direct"
	c.Proxies[1].Address = "203.0.113.8:8080"
	e, _ := newEngine(t, c, fixedRes{p: rules.Process{PID: 7, Name: "other.exe"}, ok: true}, &fakeDial{}, nil)
	src := packet.V4(10, 0, 0, 2, 31000)
	dst := packet.V4(1, 2, 3, 4, 443)
	tcp := func(to packet.Addr, flags byte) Action {
		p, err := packet.BuildTCP(src, to, flags)
		if err != nil {
			t.Fatal(err)
		}
		return e.HandlePacket(p, Meta{}, true).Action
	}
	if tcp(dst, 2) != ActionPass {
		t.Fatal("default route")
	}
	change := func(name string) {
		c.GlobalProxy = name
		if err := e.Apply(c); err != nil {
			t.Fatal(err)
		}
	}
	change("web")
	if tcp(dst, 16) != ActionDrop {
		t.Fatal("existing direct TCP escaped")
	}
	if tcp(dst, 2) != ActionModified {
		t.Fatal("new TCP not redirected")
	}
	for _, ip := range []string{"127.0.0.5", "10.2.3.4", "172.16.0.1", "192.168.3.1", "169.254.1.1", "224.0.0.1", "255.255.255.255", "203.0.113.8"} {
		if tcp(packet.FromIP(net.ParseIP(ip), 8080), 2) != ActionPass {
			t.Errorf("loop risk for %s", ip)
		}
	}
	u, _ := packet.BuildUDP(src, dst, []byte("quic"))
	if e.HandlePacket(u, Meta{}, true).Action != ActionDrop {
		t.Fatal("unsupported UDP escaped")
	}
	change("socks")
	if e.Active() != 0 {
		t.Fatal("obsolete flow survived switch")
	}
	r := e.HandlePacket(u, Meta{}, true)
	if r.Action != ActionUDP || r.UDP.ProxyName != "socks" {
		t.Fatalf("UDP %+v", r)
	}
	change("")
	if e.Active() != 0 || tcp(dst, 2) != ActionPass {
		t.Fatal("rollback")
	}
}

func TestGlobalDNSOverridesDirectAndBypass(t *testing.T) {
	for _, res := range []fixedRes{svchost, {}, {p: rules.Process{PID: 7, Name: "direct.exe"}, ok: true}} {
		c := testConfig()
		c.GlobalProxy = "web"
		c.DNS.SystemResolver = "direct"
		c.DNS.Mode = "original"
		e, _ := newEngine(t, c, res, &fakeDial{}, nil)
		src := packet.V4(10, 0, 0, 2, 51000)
		for _, name := range []string{"example.org", "vk.com", "example.ru"} {
			r := e.HandlePacket(udpDNS(t, src, packet.V4(192, 168, 0, 1, 53), name), Meta{}, true)
			if r.Action != ActionUDP || r.UDP.ProxyName != "web" || r.UDP.RelayDst.String() != "1.1.1.1:53" {
				t.Fatalf("%s: %+v", name, r)
			}
		}
	}
}

func TestGlobalIPv6AndExceptions(t *testing.T) {
	for name, want := range map[string]Action{"other.exe": ActionDrop, "direct.exe": ActionPass, "curl.exe": ActionDrop} {
		c := testConfig()
		c.GlobalProxy = "web"
		e, _ := newEngine(t, c, fixedRes{p: rules.Process{PID: 7, Name: name}, ok: true}, &fakeDial{}, nil)
		e.DisableIPv6Relay()
		for ip, local := range map[string]bool{"2606:4700::1234": false, "::1": true, "fd01::2": true, "fe80::2": true, "ff02::1": true} {
			p, err := packet.BuildTCP(packet.FromIP(net.ParseIP("fd00::7"), 32000), packet.FromIP(net.ParseIP(ip), 443), 2)
			if err != nil {
				t.Fatal(err)
			}
			expected := want
			if local {
				expected = ActionPass
			}
			if got := e.HandlePacket(p, Meta{}, true).Action; got != expected {
				t.Errorf("%s %s got %v", name, ip, got)
			}
		}
	}
}

func TestGlobalConcurrentProxySwitch(t *testing.T) {
	c := testConfig()
	c.GlobalProxy = "web"
	e, _ := newEngine(t, c, fixedRes{p: rules.Process{PID: 7, Name: "other.exe"}, ok: true}, &fakeDial{}, nil)
	defer e.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100; i++ {
			c.GlobalProxy = []string{"socks", "web"}[i%2]
			if err := e.Apply(c); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	for i := 0; i < 200; i++ {
		u, _ := packet.BuildUDP(packet.V4(10, 0, 0, 2, 55000), packet.V4(1, 2, 3, 4, 443), []byte("quic"))
		r := e.HandlePacket(u, Meta{}, true)
		if r.Action != ActionDrop && (r.Action != ActionUDP || r.UDP.ProxyName != "socks") {
			t.Errorf("unprotected route %+v", r)
			break
		}
	}
	<-done
}

func TestGlobalApplicationOverrides(t *testing.T) {
	for _, tc := range []struct {
		name string
		self uint32
		want Action
	}{
		{"curl.exe", 0, ActionUDP}, // SOCKS rule overrides global HTTP.
		{"direct.exe", 0, ActionPass},
		{"ashgate.exe", 7, ActionPass},
		{"ashgate.exe", 0, ActionDrop}, // A filename alone cannot exempt a process.
		{"", 0, ActionDrop},
	} {
		c := testConfig()
		c.GlobalProxy = "web"
		e, _ := newEngine(t, c, fixedRes{p: rules.Process{PID: 7, Name: tc.name}, ok: tc.name != ""}, &fakeDial{}, nil)
		e.selfPID = tc.self
		u, _ := packet.BuildUDP(packet.V4(10, 0, 0, 2, 55000), packet.V4(1, 2, 3, 4, 443), []byte("quic"))
		r := e.HandlePacket(u, Meta{}, true)
		if r.Action != tc.want || (r.Action == ActionUDP && r.UDP.ProxyName != "socks") {
			t.Errorf("%+v: %+v", tc, r)
		}
		e.Close()
	}
}
