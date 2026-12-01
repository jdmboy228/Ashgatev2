package engine

import (
	"net"
	"sync"
	"testing"
	"time"

	"ashgate/internal/config"
	"ashgate/internal/logging"
	"ashgate/internal/packet"
	"ashgate/internal/rules"
)

type mapResolver struct {
	mu    sync.Mutex
	procs map[packet.Addr]rules.Process
}

func newMapResolver() *mapResolver {
	return &mapResolver{procs: make(map[packet.Addr]rules.Process)}
}

func (r *mapResolver) set(src packet.Addr, p rules.Process) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.procs[src] = p
}

func (r *mapResolver) Lookup(_ uint8, src packet.Addr) (rules.Process, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.procs[src]
	return p, ok
}

func TestOnKillSwitchTargetPacketPathsAndDedup(t *testing.T) {
	_ = logging.Close()
	if logging.Default() != nil {
		t.Fatal("expected logging.Default() == nil")
	}

	ksTrue := true
	ksFalse := false
	cfg := &config.Config{
		KillSwitch: false,
		Proxies:    []config.Proxy{{Name: "socks", Type: "socks5", Address: "127.0.0.1:1080"}},
		Rules: []config.Rule{
			{
				Process:    `C:\Apps\Launcher\launcher.exe`,
				Companions: []string{`C:\Apps\Helper\helper.exe`},
				Action:     "proxy",
				Proxy:      "socks",
				KillSwitch: &ksTrue,
			},
			{
				Process:    `*\Discord\app-*\Discord.exe`,
				Action:     "proxy",
				Proxy:      "socks",
				KillSwitch: &ksTrue,
			},
			{
				Process:    `C:\Apps\NoKS\noks.exe`,
				Action:     "proxy",
				Proxy:      "socks",
				KillSwitch: &ksFalse,
			},
			{
				Process:    `C:\Apps\Direct\direct.exe`,
				Action:     "direct",
				KillSwitch: &ksTrue,
			},
		},
		DNS: config.DNS{Mode: "proxy", Servers: []string{"1.1.1.1:53"}},
	}

	res := newMapResolver()
	var mu sync.Mutex
	var got []string
	var e *Engine
	var err error
	e, err = New(cfg, Options{
		Resolver: res,
		Alloc:    &seqAlloc{},
		Dialer:   &fakeDial{fail: net.ErrClosed},
		SkipSelf: true,
		OnKillSwitchTarget: func(path string) {
			// Verify e.mu is NOT held during the callback by calling Engine methods
			// that acquire e.mu.
			_, _ = e.FlowCounts()
			mu.Lock()
			got = append(got, path)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)

	sendSYN := func(port uint16, p rules.Process) {
		t.Helper()
		src := packet.V4(10, 0, 0, 8, port)
		dst := packet.V4(9, 9, 9, 9, 443)
		res.set(src, p)
		pkt, err := packet.BuildTCP(src, dst, 0x02)
		if err != nil {
			t.Fatal(err)
		}
		e.HandlePacket(pkt, Meta{}, true)
	}

	// 1. child_inherit with Action=="proxy" && KillSwitch==true -> notified.
	childPath := `C:\Apps\Sub\child.exe`
	sendSYN(41001, rules.Process{
		PID:  101,
		Name: "child.exe",
		Path: childPath,
		Parents: []rules.Process{
			{PID: 100, Name: "launcher.exe", Path: `C:\Apps\Launcher\launcher.exe`},
		},
	})

	// 2. companion with Action=="proxy" && KillSwitch==true -> notified.
	compPath := `C:\Apps\Helper\helper.exe`
	sendSYN(41002, rules.Process{
		PID:  102,
		Name: "helper.exe",
		Path: compPath,
	})

	// 3. path-glob with Action=="proxy" && KillSwitch==true -> notified.
	discordPath := `C:\Users\u\AppData\Local\Discord\app-1.0.9187\Discord.exe`
	sendSYN(41003, rules.Process{
		PID:  103,
		Name: "Discord.exe",
		Path: discordPath,
	})

	// 4. Duplicate path (case-insensitive, new source port) -> NOT notified again.
	sendSYN(41004, rules.Process{
		PID:  104,
		Name: "discord.exe",
		Path: `c:\users\u\appdata\local\discord\app-1.0.9187\discord.exe`,
	})

	// 5. Proxy rule with KillSwitch==false -> NOT notified.
	sendSYN(41005, rules.Process{
		PID:  105,
		Name: "noks.exe",
		Path: `C:\Apps\NoKS\noks.exe`,
	})

	// 6. Direct rule even with KillSwitch==true -> NOT notified.
	sendSYN(41006, rules.Process{
		PID:  106,
		Name: "direct.exe",
		Path: `C:\Apps\Direct\direct.exe`,
	})

	mu.Lock()
	gotFirst := append([]string(nil), got...)
	got = nil
	mu.Unlock()

	wantFirst := []string{childPath, compPath, discordPath}
	if len(gotFirst) != len(wantFirst) {
		t.Fatalf("got %v, want %v", gotFirst, wantFirst)
	}
	for i := range wantFirst {
		if gotFirst[i] != wantFirst[i] {
			t.Fatalf("got[%d] = %q, want %q", i, gotFirst[i], wantFirst[i])
		}
	}

	// Apply resets deduplication: next packet notifies again.
	if err := e.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	sendSYN(41007, rules.Process{
		PID:  107,
		Name: "Discord.exe",
		Path: discordPath,
	})

	mu.Lock()
	gotAfterApply := append([]string(nil), got...)
	mu.Unlock()
	if len(gotAfterApply) != 1 || gotAfterApply[0] != discordPath {
		t.Fatalf("after Apply got %v, want [%q]", gotAfterApply, discordPath)
	}
}

func TestOnKillSwitchTargetAutoMatch(t *testing.T) {
	_ = logging.Close()
	if logging.Default() != nil {
		t.Fatal("expected logging.Default() == nil")
	}

	ins := newFakeAutoInspector()
	cand := ldHeadless("Ld9BoxHeadless.exe", ldBoxHeadless, autoBase+int64(3*time.Hour))
	ins.setModules(cand.PID, `c:\ldplayer\ldplayer9`)
	snap := newAutoSnapshot()
	snap.set(append(ldLiveProcs(), cand)...)

	ksTrue := true
	cfg := autoConfig(config.Rule{
		Process:    ldRuleExe,
		Action:     "proxy",
		Proxy:      "socks",
		KillSwitch: &ksTrue,
	})

	var mu sync.Mutex
	var got []string
	var e *Engine
	var err error
	e, err = New(cfg, Options{
		Alloc:       &seqAlloc{},
		Dialer:      &fakeDial{},
		SkipSelf:    true,
		Inspector:   ins,
		Snapshot:    snap.get,
		AutoRefresh: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)

	e.SetOnKillSwitchTarget(func(path string) {
		// Verify e.mu is not held during auto-match callback.
		_, _ = e.FlowCounts()
		mu.Lock()
		got = append(got, path)
		mu.Unlock()
	})

	waitMatch(t, e, cand.PID)
	waitAuto(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(got) == 1
	})
	mu.Lock()
	defer mu.Unlock()
	if got[0] != ldBoxHeadless {
		t.Fatalf("auto-match callback path = %q, want %q", got[0], ldBoxHeadless)
	}
}
