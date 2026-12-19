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
		e.GlobalTraffic(i%2 == 0, nil)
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
		{"curl.exe", 0, ActionDrop}, // Global HTTP cannot carry UDP.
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

func TestGlobalTrafficInstancesAndCleanup(t *testing.T) {
	c := testConfig()
	c.GlobalProxy = "socks"
	e, _ := newEngine(t, c, fixedRes{}, &fakeDial{}, nil)
	defer e.Close()
	send := func(port uint16, proc rules.Process) Action {
		e.resolver = fixedRes{p: proc, ok: true}
		u, _ := packet.BuildUDP(packet.V4(10, 0, 0, 2, port), packet.V4(1, 2, 3, 4, 3478), []byte("data"))
		return e.HandlePacket(u, Meta{}, true).Action
	}
	if send(9001, rules.Process{PID: 4, Name: "direct.exe"}) != ActionPass || send(9002, rules.Process{PID: 5, Name: "curl.exe"}) != ActionUDP {
		t.Fatal("exception routing")
	}
	if g := e.GlobalTraffic(true, nil); g.Count != 1 || g.Flows != 1 || g.Up != 4 || len(g.Procs) != 1 || g.Procs[0].PID != 5 {
		t.Fatal(g)
	}
	e.ForgetUDPPort(9002)
	for i := 0; i < 100; i++ {
		proc := rules.Process{Name: "worker.exe", Path: "worker.exe", PID: uint32(10 + i%80), Started: int64(i + 1)}
		if send(uint16(10000+i), proc) != ActionUDP {
			t.Fatal(i)
		}
	}
	if err := e.Apply(c); err != nil {
		t.Fatal(err)
	}
	s := e.GlobalTraffic(false, nil)
	if s.Count != 100 || s.Flows != 100 || s.Up != 404 || s.Procs != nil {
		t.Fatalf("aggregate %+v", s)
	}
	if n := testing.AllocsPerRun(100, func() { e.GlobalTraffic(false, nil) }); n != 0 {
		t.Fatalf("collapsed allocations %v", n)
	}
	detail := e.GlobalTraffic(true, nil)
	if len(detail.Procs) != 100 {
		t.Fatal(len(detail.Procs))
	}
	for _, p := range detail.Procs {
		if p.Flows != 1 || p.Up != 4 || p.Name != "worker.exe" || p.Path == "" {
			t.Fatal(p)
		}
	}
	for i := 0; i < 100; i++ {
		e.ForgetUDPPort(uint16(10000 + i))
	}
	if s = e.GlobalTraffic(true, nil); s.Count != 0 || s.Flows != 0 || s.Up != 404 {
		t.Fatalf("after socket close %+v", s)
	}
	c.GlobalProxy = ""
	if err := e.Apply(c); err != nil {
		t.Fatal(err)
	}
	if e.GlobalTraffic(true, nil).Generation != 0 {
		t.Fatal("disabled route retained")
	}
	c.GlobalProxy = "socks"
	if err := e.Apply(c); err != nil {
		t.Fatal(err)
	}
	if s = e.GlobalTraffic(false, nil); s.Generation == detail.Generation || s.Up != 0 {
		t.Fatal(s)
	}
}

func TestGlobalMixedFlows(t *testing.T) {
	c := testConfig()
	c.GlobalProxy = "socks"
	e, _ := newEngine(t, c, fixedRes{p: rules.Process{PID: 7, Name: "worker.exe", Started: 13}, ok: true}, &fakeDial{}, nil)
	defer e.Close()
	app, dst := packet.V4(10, 0, 0, 2, 40000), packet.V4(1, 2, 3, 4, 80)
	p, _ := packet.BuildTCP(app, dst, 2)
	if e.HandlePacket(p, Meta{}, true).Action != ActionModified {
		t.Fatal("tcp")
	}
	r := e.HandlePacket(udpDNS(t, app, packet.V4(192, 168, 0, 1, 53), "example.com"), Meta{}, true)
	if r.Action != ActionUDP {
		t.Fatal("dns")
	}
	s := e.GlobalTraffic(true, nil)
	if s.Count != 1 || s.Flows != 2 || s.Procs[0].Flows != 2 || s.Up == 0 || s.Procs[0].Up != s.Up {
		t.Fatal(s)
	}
	e.retireUDP(r.UDP.flow)
	if s = e.GlobalTraffic(false, nil); s.Count != 1 || s.Flows != 1 {
		t.Fatal(s)
	}
	e.closeAll()
	if s = e.GlobalTraffic(false, nil); s.Count != 0 || s.Flows != 0 {
		t.Fatal(s)
	}
}

func TestGlobalTakesOverAppFlows(t *testing.T) {
	c := testConfig()
	c.Proxies[1].Type = "socks5"
	e, _ := newEngine(t, c, fixedRes{p: rules.Process{PID: 7, Name: "curl.exe"}, ok: true}, &fakeDial{}, nil)
	defer e.Close()
	src, dst := packet.V4(10, 0, 0, 2, 31000), packet.V4(1, 2, 3, 4, 443)
	send := func(want string) {
		u, _ := packet.BuildUDP(src, dst, []byte("data"))
		if r := e.HandlePacket(u, Meta{}, true); r.Action != ActionUDP || r.UDP.ProxyName != want {
			t.Fatalf("want UDP via %s: %+v", want, r)
		}
		p, _ := packet.BuildTCP(src, dst, 2)
		if e.HandlePacket(p, Meta{}, true).Action != ActionModified {
			t.Fatal("TCP not redirected")
		}
	}
	send("socks")
	for _, name := range []string{"web", ""} {
		c.GlobalProxy = name
		if err := e.Apply(c); err != nil {
			t.Fatal(err)
		}
		if e.Active() != 0 {
			t.Fatal("obsolete app flows survived")
		}
		if name == "" {
			send("socks")
			continue
		}
		send(name)
		if g := e.GlobalTraffic(true, nil); g.Count != 1 || g.Flows != 2 || len(g.Procs) != 1 || g.Procs[0].PID != 7 || g.Procs[0].Flows != 2 {
			t.Fatalf("global traffic %+v", g)
		}
	}
}
func TestGlobalApplicationCounts(t *testing.T) {
	c := testConfig()
	c.GlobalProxy = "socks"
	e, _ := newEngine(t, c, fixedRes{}, &fakeDial{}, nil)
	defer e.Close()
	paths := []string{"C:/Tools/App.exe", "c:\\tools\\APP.EXE", "D:/Tools/app.exe", "C:/Windows/System32/A.exe", "C:/Windows/SysWOW64/B.exe", "svchost.exe", "System", "lsass.exe", "services.exe", "MsMpEng.exe", "RuntimeBroker.exe", "SearchHost.exe"}
	for i, path := range paths {
		proc := rules.Process{PID: uint32(50 + i), Name: rules.Base(path)}
		if rules.IsPath(path) {
			proc.Path = path
		}
		e.resolver = fixedRes{p: proc, ok: true}
		u, _ := packet.BuildUDP(packet.V4(10, 0, 0, 2, uint16(10000+i)), packet.V4(1, 2, 3, 4, 3478), []byte("data"))
		if e.HandlePacket(u, Meta{}, true).Action != ActionUDP {
			t.Fatal(path)
		}
	}
	check := func(apps, system int) {
		t.Helper()
		g := e.GlobalTraffic(false, nil)
		if g.Apps != apps || g.SystemApps != system || g.Procs != nil {
			t.Fatalf("collapsed %+v", g)
		}
	}
	check(11, 9)
	for _, p := range e.GlobalTraffic(true, nil).Procs {
		if p.System != (p.PID >= 53) || p.App != rules.NormalizePath(paths[p.PID-50]) {
			t.Fatalf("process %+v", p)
		}
	}
	e.ForgetUDPPort(10000)
	check(11, 9)
	e.ForgetUDPPort(10001)
	check(10, 9)
	e.ForgetUDPPort(10003)
	check(9, 8)
}
