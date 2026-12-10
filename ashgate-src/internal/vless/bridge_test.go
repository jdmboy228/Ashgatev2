package vless

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ashgate/internal/logging"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	xoutbound "github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport"
)

// TestBuildXrayConfigBufferSize pins the per-connection pipe size to Xray's
// 512 KiB default: the generated document must not shrink it. A smaller
// buffer measured a load-throughput drop in CI, and the pipes carry a
// pipelined download, so the override must stay out.
func TestBuildXrayConfigBufferSize(t *testing.T) {
	raw, err := ClientJSON(ClientConfig{
		Server: "203.0.113.10", ServerPort: 443,
		Params: Params{UUID: sampleUUID, Network: "tcp", Security: "none"},
		Port:   1080, User: "u", Pass: "p",
	})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Policy struct {
			Levels map[string]map[string]any `json:"levels"`
		} `json:"policy"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	level := doc.Policy.Levels["0"]
	if got, ok := level["bufferSize"]; ok {
		t.Fatalf("policy.levels[0].bufferSize = %v, want the Xray 512 KiB default (no override)", got)
	}
	// The timeout overrides next to it must stay.
	if level["connIdle"] != float64(1800) || level["uplinkOnly"] != float64(2) || level["downlinkOnly"] != float64(5) {
		t.Fatalf("policy.levels[0] timeouts = %v", level)
	}
}

func TestFixedPortBusy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	_, err = Listen(context.Background(), "203.0.113.10:443", Params{
		UUID: sampleUUID, Network: "tcp", Security: "none",
	}, Inbound{Port: port})
	if err == nil || !strings.Contains(err.Error(), "занят") || !strings.Contains(err.Error(), "SOCKS5") {
		t.Fatalf("%v", err)
	}
}

func TestWaitPortRespectsCancel(t *testing.T) {
	port, err := freePort()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	err = waitPort(ctx, fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
	elapsed := time.Since(start)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if elapsed > time.Second {
		t.Fatalf("waitPort took %v after cancel", elapsed)
	}
}

func freePortPair(t *testing.T, skip ...int) int {
	t.Helper()
	// Pick from below the Windows dynamic ephemeral range (49152-65535) so a
	// bridge's private :0 listener cannot grab p or p+1 mid-Sync.
	used := func(p int) bool {
		for _, s := range skip {
			if p == s || p == s+1 || p+1 == s {
				return true
			}
		}
		return false
	}
	for p := 24100; p < 32000; p += 2 {
		if used(p) {
			continue
		}
		ln1, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			continue
		}
		ln2, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p+1))
		_ = ln1.Close()
		if err != nil {
			continue
		}
		_ = ln2.Close()
		return p
	}
	t.Fatal("could not find a free consecutive port pair")
	return 0
}

func TestManagerSyncRenameSwapAndDedup(t *testing.T) {
	p1 := freePortPair(t)
	p2 := freePortPair(t, p1)
	ep := func(name string, port int) Endpoint {
		return Endpoint{
			Name:    name,
			Address: "127.0.0.1:443",
			Params:  Params{UUID: sampleUUID, Network: "tcp", Security: "none"},
			Inbound: Inbound{Port: port},
		}
	}
	m := NewManager()
	defer m.Close()

	st, err := m.Sync(context.Background(), []Endpoint{ep("a", p1), ep("b", p2)})
	if err != nil {
		t.Fatalf("initial sync: %v", err)
	}
	if !st["a"].Up || st["a"].Published != fmt.Sprintf("127.0.0.1:%d", p1) {
		t.Fatalf("initial a: %+v", st["a"])
	}
	if !st["b"].Up || st["b"].Published != fmt.Sprintf("127.0.0.1:%d", p2) {
		t.Fatalf("initial b: %+v", st["b"])
	}

	// Rename "a" -> "a2" on the same fixed port p1.
	st, err = m.Sync(context.Background(), []Endpoint{ep("a2", p1), ep("b", p2)})
	if err != nil {
		t.Fatalf("rename sync: %v", err)
	}
	if !st["a2"].Up || st["a2"].Published != fmt.Sprintf("127.0.0.1:%d", p1) {
		t.Fatalf("renamed a2: %+v", st["a2"])
	}

	// Swap fixed ports between "a2" and "b".
	st, err = m.Sync(context.Background(), []Endpoint{ep("a2", p2), ep("b", p1)})
	if err != nil {
		t.Fatalf("swap sync: %v", err)
	}
	if !st["a2"].Up || st["a2"].Published != fmt.Sprintf("127.0.0.1:%d", p2) {
		t.Fatalf("swapped a2: %+v", st["a2"])
	}
	if !st["b"].Up || st["b"].Published != fmt.Sprintf("127.0.0.1:%d", p1) {
		t.Fatalf("swapped b: %+v", st["b"])
	}

	// Duplicate Name entries must not leak a second started bridge.
	st, err = m.Sync(context.Background(), []Endpoint{ep("a2", p1), ep("a2", p2)})
	if err != nil {
		t.Fatalf("dedup sync: %v", err)
	}
	if !st["a2"].Up || st["a2"].Published != fmt.Sprintf("127.0.0.1:%d", p1) {
		t.Fatalf("dedup a2: %+v", st["a2"])
	}
	if err := portFree(p2, false); err != nil {
		t.Fatalf("duplicate entry leaked bridge on port %d: %v", p2, err)
	}
}

func TestManagerCloseCancelsInFlightSync(t *testing.T) {
	oldResolve := ResolveServer
	started := make(chan struct{})
	ResolveServer = func(ctx context.Context, host string) ([]net.IP, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	t.Cleanup(func() { ResolveServer = oldResolve })

	m := NewManager()
	syncDone := make(chan error, 1)
	go func() {
		_, err := m.Sync(context.Background(), []Endpoint{{
			Name:    "slow",
			Address: "slow.example.invalid:443",
			Params:  Params{UUID: sampleUUID, Network: "tcp", Security: "none"},
		}})
		syncDone <- err
	}()
	<-started
	closeDone := make(chan struct{})
	go func() {
		m.Close()
		close(closeDone)
	}()
	select {
	case err := <-syncDone:
		if err == nil {
			t.Fatal("Sync succeeded after Close")
		}
	case <-time.After(time.Second):
		t.Fatal("Sync did not abort promptly when Manager.Close was called")
	}
	select {
	case <-closeDone:
	case <-time.After(time.Second):
		t.Fatal("Manager.Close hung")
	}
}

func TestClientJSONRUProtectionAndPublished(t *testing.T) {
	baseCfg := func(rt Routing, pub Inbound) map[string]any {
		t.Helper()
		raw, err := ClientJSON(ClientConfig{
			Server: "203.0.113.10", ServerPort: 443,
			Params:    Params{UUID: sampleUUID, Network: "tcp", Security: "none"},
			Port:      20000, User: "u1", Pass: "p1",
			Published: pub,
			Routing:   rt,
		})
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}

	pub := Inbound{Port: 10808, User: "pubu", Pass: "pubp"}

	t.Run("ProtectPublished=true with RUProtection and exclusions", func(t *testing.T) {
		doc := baseCfg(Routing{
			Direct:           []string{"ru", "yastatic.net"},
			ExcludeDomains:   []string{"example.ru"},
			ExcludeIPs:       []string{"77.88.8.8", "95.163.0.0/16"},
			RUProtection:     true,
			ProtectPublished: true,
			DNS:              []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"},
		}, pub)

		// Sniffing enabled on all three inbounds.
		inbounds := doc["inbounds"].([]any)
		if len(inbounds) != 3 {
			t.Fatalf("inbounds len = %d, want 3", len(inbounds))
		}
		for _, item := range inbounds {
			inb := item.(map[string]any)
			sniff, _ := inb["sniffing"].(map[string]any)
			if sniff == nil || sniff["enabled"] != true || sniff["routeOnly"] != true {
				t.Fatalf("inbound %v missing sniffing: %v", inb["tag"], inb["sniffing"])
			}
		}

		// Outbounds include tagDirect.
		var hasDirect bool
		for _, item := range doc["outbounds"].([]any) {
			if item.(map[string]any)["tag"] == tagDirect {
				hasDirect = true
			}
		}
		if !hasDirect {
			t.Fatal("missing direct outbound")
		}

		// DNS exclusion priority: DNS[0] for ExcludeDomains BEFORE localhost for Direct.
		dnsCfg := doc["dns"].(map[string]any)
		servers := dnsCfg["servers"].([]any)
		if len(servers) != 4 {
			t.Fatalf("dns servers len = %d, want 4: %v", len(servers), servers)
		}
		exclDNS := servers[0].(map[string]any)
		if exclDNS["address"] != "https://1.1.1.1/dns-query" {
			t.Fatalf("servers[0].address = %v, want https://1.1.1.1/dns-query", exclDNS["address"])
		}
		if !reflect.DeepEqual(exclDNS["domains"], []any{"domain:example.ru"}) {
			t.Fatalf("servers[0].domains = %v", exclDNS["domains"])
		}
		localDNS := servers[1].(map[string]any)
		if localDNS["address"] != "localhost" {
			t.Fatalf("servers[1].address = %v, want localhost", localDNS["address"])
		}

		// Routing rule priority:
		// 0: port 53 ashgate -> dns-out
		// 1: ExcludeDomains -> proxy (targetInbounds = ashgate, published, published-http)
		// 2: ExcludeIPs -> proxy (targetInbounds)
		// 3: Direct -> direct (targetInbounds)
		// 4: RUProtection IPs -> direct (targetInbounds)
		rules := doc["routing"].(map[string]any)["rules"].([]any)
		if len(rules) != 5 {
			t.Fatalf("rules len = %d, want 5", len(rules))
		}
		wantTags := []any{tagAshgate, tagPublished, tagPublishedHTTP}
		r0 := rules[0].(map[string]any)
		if r0["outboundTag"] != tagDNS || r0["port"] != "53" || !reflect.DeepEqual(r0["inboundTag"], []any{tagAshgate}) {
			t.Fatalf("rule 0 = %v", r0)
		}
		r1 := rules[1].(map[string]any)
		if r1["outboundTag"] != tagProxy || !reflect.DeepEqual(r1["domain"], []any{"domain:example.ru"}) || !reflect.DeepEqual(r1["inboundTag"], wantTags) {
			t.Fatalf("rule 1 = %v", r1)
		}
		r2 := rules[2].(map[string]any)
		if r2["outboundTag"] != tagProxy || !reflect.DeepEqual(r2["ip"], []any{"77.88.8.8", "95.163.0.0/16"}) || !reflect.DeepEqual(r2["inboundTag"], wantTags) {
			t.Fatalf("rule 2 = %v", r2)
		}
		r3 := rules[3].(map[string]any)
		if r3["outboundTag"] != tagDirect || !reflect.DeepEqual(r3["domain"], []any{"domain:ru", "domain:yastatic.net"}) || !reflect.DeepEqual(r3["inboundTag"], wantTags) {
			t.Fatalf("rule 3 = %v", r3)
		}
		r4 := rules[4].(map[string]any)
		if r4["outboundTag"] != tagDirect || !reflect.DeepEqual(r4["inboundTag"], wantTags) {
			t.Fatalf("rule 4 = %v", r4)
		}
		if ips, ok := r4["ip"].([]any); !ok || len(ips) < 1000 {
			t.Fatalf("rule 4 ip len = %d, want built-in RU CIDRs", len(ips))
		}
	})

	t.Run("ProtectPublished=false without OnRUTraffic", func(t *testing.T) {
		doc := baseCfg(Routing{
			Direct:           []string{"ru"},
			RUProtection:     true,
			ProtectPublished: false,
		}, pub)
		inbounds := doc["inbounds"].([]any)
		for _, item := range inbounds {
			inb := item.(map[string]any)
			hasSniff := inb["sniffing"] != nil
			if inb["tag"] == tagAshgate && !hasSniff {
				t.Fatal("ashgate missing sniffing")
			}
			if inb["tag"] != tagAshgate && hasSniff {
				t.Fatalf("inbound %v unexpectedly has sniffing when ProtectPublished=false and OnRUTraffic=nil", inb["tag"])
			}
		}
		rules := doc["routing"].(map[string]any)["rules"].([]any)
		for i, item := range rules {
			r := item.(map[string]any)
			if !reflect.DeepEqual(r["inboundTag"], []any{tagAshgate}) {
				t.Fatalf("rule %d inboundTag = %v, want [ashgate]", i, r["inboundTag"])
			}
		}
	})

	t.Run("OnRUTraffic enables sniffing even with RUProtection=false and ProtectPublished=false", func(t *testing.T) {
		doc := baseCfg(Routing{
			OnRUTraffic: func(RUTrafficEvent) {},
		}, pub)
		inbounds := doc["inbounds"].([]any)
		for _, item := range inbounds {
			inb := item.(map[string]any)
			if inb["sniffing"] == nil {
				t.Fatalf("inbound %v missing sniffing with OnRUTraffic set", inb["tag"])
			}
		}
		if _, hasRouting := doc["routing"]; hasRouting {
			t.Fatalf("unexpected routing rules: %v", doc["routing"])
		}
	})

	t.Run("RUProtection=true without Direct includes direct outbound", func(t *testing.T) {
		doc := baseCfg(Routing{RUProtection: true}, Inbound{})
		var hasDirect bool
		for _, item := range doc["outbounds"].([]any) {
			if item.(map[string]any)["tag"] == tagDirect {
				hasDirect = true
			}
		}
		if !hasDirect {
			t.Fatal("missing direct outbound when RUProtection=true")
		}
	})

	t.Run("SOCKS5 inbounds disable UDP ASSOCIATE", func(t *testing.T) {
		for _, protectPub := range []bool{false, true} {
			doc := baseCfg(Routing{
				RUProtection:     true,
				ProtectPublished: protectPub,
			}, pub)
			checked := map[string]bool{}
			for _, item := range doc["inbounds"].([]any) {
				inb := item.(map[string]any)
				tag, _ := inb["tag"].(string)
				if inb["protocol"] != "socks" {
					continue
				}
				settings, _ := inb["settings"].(map[string]any)
				if settings == nil {
					t.Fatalf("ProtectPublished=%v inbound %q missing settings", protectPub, tag)
				}
				udpVal, ok := settings["udp"].(bool)
				if !ok || udpVal {
					t.Fatalf("ProtectPublished=%v inbound %q settings.udp = %v (present=%v), want false", protectPub, tag, settings["udp"], ok)
				}
				checked[tag] = true
			}
			if !checked[tagAshgate] || !checked[tagPublished] {
				t.Fatalf("ProtectPublished=%v missing checked SOCKS5 inbounds: %v", protectPub, checked)
			}
		}
	})
}

func TestFingerprintIgnoresOnRUTrafficAndProxyName(t *testing.T) {
	ep1 := Endpoint{
		Name:    "srv",
		Address: "203.0.113.10:443",
		Params:  Params{UUID: sampleUUID, Network: "tcp", Security: "none"},
		Inbound: Inbound{Port: 10808},
		Routing: Routing{
			Direct:           []string{"ru"},
			ExcludeDomains:   []string{"example.ru"},
			ExcludeIPs:       []string{"77.88.8.8"},
			RUProtection:     true,
			ProtectPublished: true,
		},
	}
	ep2 := ep1
	ep2.Routing.ProxyName = "srv"
	ep2.Routing.OnRUTraffic = func(RUTrafficEvent) {}

	if fp1, fp2 := fingerprint(ep1), fingerprint(ep2); fp1 != fp2 {
		t.Fatalf("fingerprint changed when OnRUTraffic/ProxyName set: %s vs %s", fp1, fp2)
	}

	ep3 := ep1
	ep3.Routing.ProtectPublished = false
	if fingerprint(ep1) == fingerprint(ep3) {
		t.Fatal("fingerprint did not change when ProtectPublished changed")
	}
}

func TestRUObserverClassification(t *testing.T) {
	var events []RUTrafficEvent
	obs := newRUObserver(ClientConfig{
		ProxyName: "aeza",
		Routing: Routing{
			Direct:           []string{"ru", "yastatic.net"},
			ExcludeDomains:   []string{"example.ru"},
			ExcludeIPs:       []string{"77.88.8.8", "95.163.0.0/16"},
			RUProtection:     true,
			ProtectPublished: false,
			OnRUTraffic: func(ev RUTrafficEvent) {
				events = append(events, ev)
			},
		},
	})

	fire := func(inboundTag, outTag, origHost string, origPort uint16, routeDomain string) {
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: inboundTag})
		ob := &session.Outbound{
			OriginalTarget: xnet.TCPDestination(xnet.ParseAddress(origHost), xnet.Port(origPort)),
			Target:         xnet.TCPDestination(xnet.ParseAddress(origHost), xnet.Port(origPort)),
		}
		if routeDomain != "" {
			ob.RouteTarget = xnet.TCPDestination(xnet.DomainAddress(routeDomain), xnet.Port(origPort))
		}
		ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{ob})
		obs.observe(ctx, outTag)
	}

	// 1. Direct RU domain via sniffed SNI on ashgate.
	fire(tagAshgate, tagDirect, "127.0.0.1", 443, "cdn.yastatic.net")
	// 2. Direct RU IP without domain on ashgate.
	fire(tagAshgate, tagDirect, "77.88.8.8", 443, "")
	// 3. Excluded domain via proxy on ashgate.
	fire(tagAshgate, tagProxy, "1.2.3.4", 443, "sub.example.ru")
	// 4. Excluded IP via proxy on ashgate.
	fire(tagAshgate, tagProxy, "95.163.10.1", 443, "")
	// 5. Unprotected published inbound -> published_unprotected.
	fire(tagPublished, tagProxy, "77.88.8.8", 443, "ya.ru")
	fire(tagPublishedHTTP, tagProxy, "127.0.0.1", 80, "yastatic.net")
	// 6. Non-RU domain & non-RU IP -> ignored.
	fire(tagAshgate, tagProxy, "1.1.1.1", 443, "example.com")
	// 7. Port 53 -> ignored.
	fire(tagAshgate, tagDNS, "77.88.8.8", 53, "")

	want := []RUTrafficEvent{
		{Proxy: "aeza", Inbound: tagAshgate, Dest: "127.0.0.1:443", Domain: "cdn.yastatic.net", ViaProxy: false, Reason: "ru_domain"},
		{Proxy: "aeza", Inbound: tagAshgate, Dest: "77.88.8.8:443", Domain: "", ViaProxy: false, Reason: "ru_ip"},
		{Proxy: "aeza", Inbound: tagAshgate, Dest: "1.2.3.4:443", Domain: "sub.example.ru", ViaProxy: true, Reason: "excluded"},
		{Proxy: "aeza", Inbound: tagAshgate, Dest: "95.163.10.1:443", Domain: "", ViaProxy: true, Reason: "excluded"},
		{Proxy: "aeza", Inbound: tagPublished, Dest: "77.88.8.8:443", Domain: "ya.ru", ViaProxy: true, Reason: "published_unprotected"},
		{Proxy: "aeza", Inbound: tagPublishedHTTP, Dest: "127.0.0.1:80", Domain: "yastatic.net", ViaProxy: true, Reason: "published_unprotected"},
	}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("events mismatch:\ngot:  %+v\nwant: %+v", events, want)
	}

	// Protection disabled when ProtectPublished=true and routed to proxy.
	events = nil
	obsDisabled := newRUObserver(ClientConfig{
		ProxyName: "aeza",
		Routing: Routing{
			RUProtection:     false,
			ProtectPublished: true,
			OnRUTraffic: func(ev RUTrafficEvent) {
				events = append(events, ev)
			},
		},
	})
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: tagPublished})
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{
		OriginalTarget: xnet.TCPDestination(xnet.ParseAddress("77.88.8.8"), 443),
		Target:         xnet.TCPDestination(xnet.ParseAddress("77.88.8.8"), 443),
	}})
	obsDisabled.observe(ctx, tagProxy)
	if len(events) != 1 || events[0].Reason != "protection_disabled" || !events[0].ViaProxy {
		t.Fatalf("got %+v, want protection_disabled", events)
	}
}

func TestRUProtectionLoadTiming(t *testing.T) {
	priv := freePortPair(t)
	pub := freePortPair(t, priv)
	t0 := time.Now()
	raw, err := ClientJSON(ClientConfig{
		Server: "127.0.0.1", ServerPort: 443,
		Params:    Params{UUID: sampleUUID, Network: "tcp", Security: "none"},
		Port:      priv, User: "u1", Pass: "p1",
		Published: Inbound{Port: pub, User: "pubu", Pass: "pubp"},
		Routing: Routing{
			Direct:           []string{"ru", "yastatic.net"},
			ExcludeDomains:   []string{"example.ru"},
			ExcludeIPs:       []string{"77.88.8.8"},
			RUProtection:     true,
			ProtectPublished: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	jsonDur := time.Since(t0)

	t1 := time.Now()
	inst, err := loadAndStart(raw)
	if err != nil {
		t.Fatal(err)
	}
	loadDur := time.Since(t1)
	_ = inst.Close()
	t.Logf("RUProtection JSON len=%d bytes, ClientJSON=%v, loadAndStart=%v", len(raw), jsonDur, loadDur)
}

func readVLESSLogRecords(t *testing.T, dir string) []map[string]any {
	t.Helper()
	logging.Flush(5 * time.Second)
	f, err := os.Open(filepath.Join(dir, "ashgate.jsonl"))
	if err != nil {
		t.Fatalf("open ashgate.jsonl: %v", err)
	}
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		var rec map[string]any
		if err := json.Unmarshal(sc.Bytes(), &rec); err == nil {
			out = append(out, rec)
		}
	}
	return out
}

func TestManagerSelectiveRestartAndZeroDowntimeSwap(t *testing.T) {
	dir := t.TempDir()
	if err := logging.Init(logging.Options{
		Dir:   dir,
		Level: slog.LevelInfo,
	}); err != nil {
		t.Fatalf("logging.Init: %v", err)
	}
	t.Cleanup(func() { _ = logging.Close() })

	pubPort := freePortPair(t)
	ep := func(name, addr string, port int) Endpoint {
		return Endpoint{
			Name:    name,
			Address: addr,
			Params:  Params{UUID: sampleUUID, Network: "tcp", Security: "none"},
			Inbound: Inbound{Port: port},
		}
	}

	m := NewManager()
	defer m.Close()

	st0, err := m.Sync(context.Background(), []Endpoint{
		ep("p-priv", "127.0.0.1:443", 0),
		ep("p-fixed", "127.0.0.1:444", pubPort),
	})
	if err != nil {
		t.Fatalf("initial Sync: %v", err)
	}
	privAddr0 := st0["p-priv"].SOCKS
	fixedAddr0 := st0["p-fixed"].SOCKS
	if privAddr0 == "" || fixedAddr0 == "" {
		t.Fatalf("missing SOCKS addrs: %+v", st0)
	}

	// 1. Identical Sync must NOT restart either bridge.
	stSame, err := m.Sync(context.Background(), []Endpoint{
		ep("p-priv", "127.0.0.1:443", 0),
		ep("p-fixed", "127.0.0.1:444", pubPort),
	})
	if err != nil {
		t.Fatalf("same Sync: %v", err)
	}
	if stSame["p-priv"].SOCKS != privAddr0 || stSame["p-fixed"].SOCKS != fixedAddr0 {
		t.Fatalf("unchanged bridges restarted: before=(%s,%s) after=(%s,%s)", privAddr0, fixedAddr0, stSame["p-priv"].SOCKS, stSame["p-fixed"].SOCKS)
	}
	for _, rec := range readVLESSLogRecords(t, dir) {
		if rec["event"] == logging.EventVLESSBridgeRestart || rec["event"] == logging.EventVLESSBridgeStop {
			t.Fatalf("unexpected restart/stop on unchanged Sync: %+v", rec)
		}
	}

	// Helper that continuously dials oldAddr across concurrent goroutines while
	// fn runs, asserting zero ErrBridgeNotRunning failures.
	hammerDuring := func(oldAddr string, fn func()) int64 {
		t.Helper()
		stop := make(chan struct{})
		var dialCount atomic.Int64
		var notRunningCount atomic.Int64
		var wg sync.WaitGroup
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
					c, err := DialTCPContext(ctx, oldAddr, "127.0.0.1", 80)
					cancel()
					dialCount.Add(1)
					if err != nil {
						if errors.Is(err, ErrBridgeNotRunning) {
							notRunningCount.Add(1)
						}
					} else {
						_ = c.Close()
					}
					time.Sleep(time.Millisecond)
				}
			}()
		}
		time.Sleep(10 * time.Millisecond)
		fn()
		time.Sleep(10 * time.Millisecond)
		close(stop)
		wg.Wait()
		if n := notRunningCount.Load(); n != 0 {
			t.Fatalf("saw %d ErrBridgeNotRunning errors out of %d concurrent dials during swap", n, dialCount.Load())
		}
		return dialCount.Load()
	}

	// 2. Edit ONLY p-priv (private port -> make-before-break): p-fixed stays untouched.
	var st1 map[string]Status
	var syncErr error
	nPrivDials := hammerDuring(privAddr0, func() {
		st1, syncErr = m.Sync(context.Background(), []Endpoint{
			ep("p-priv", "127.0.0.1:445", 0),
			ep("p-fixed", "127.0.0.1:444", pubPort),
		})
	})
	if syncErr != nil {
		t.Fatalf("p-priv swap Sync: %v", syncErr)
	}
	if nPrivDials == 0 {
		t.Fatal("expected concurrent dials during p-priv swap")
	}
	if st1["p-fixed"].SOCKS != fixedAddr0 {
		t.Fatalf("unrelated bridge p-fixed restarted: %s -> %s", fixedAddr0, st1["p-fixed"].SOCKS)
	}
	if st1["p-priv"].SOCKS == privAddr0 || st1["p-priv"].SOCKS == "" {
		t.Fatalf("p-priv did not swap to a new bridge: %+v", st1["p-priv"])
	}
	// Stale old address must still dial via superseded alias after Sync completes.
	if c, err := DialTCPContext(context.Background(), privAddr0, "127.0.0.1", 80); err != nil {
		t.Fatalf("DialTCPContext on superseded old addr failed: %v", err)
	} else {
		_ = c.Close()
	}

	// 3. Edit ONLY p-fixed (same fixed published port -> break-before-make with swap waiter):
	// p-priv stays untouched and concurrent dials see 0 ErrBridgeNotRunning.
	privAddr1 := st1["p-priv"].SOCKS
	var st2 map[string]Status
	nFixedDials := hammerDuring(fixedAddr0, func() {
		st2, syncErr = m.Sync(context.Background(), []Endpoint{
			ep("p-priv", "127.0.0.1:445", 0),
			ep("p-fixed", "127.0.0.1:446", pubPort),
		})
	})
	if syncErr != nil {
		t.Fatalf("p-fixed swap Sync: %v", syncErr)
	}
	if nFixedDials == 0 {
		t.Fatal("expected concurrent dials during p-fixed swap")
	}
	if st2["p-priv"].SOCKS != privAddr1 {
		t.Fatalf("unrelated bridge p-priv restarted: %s -> %s", privAddr1, st2["p-priv"].SOCKS)
	}
	if st2["p-fixed"].Published != fmt.Sprintf("127.0.0.1:%d", pubPort) {
		t.Fatalf("p-fixed lost published port: %+v", st2["p-fixed"])
	}

	// 4. Edit vless.network and inbound.port separately to verify exact reason strings and no secrets.
	epNet := ep("p-priv", "127.0.0.1:445", 0)
	epNet.Params = Params{UUID: sampleUUID, Network: "xhttp", Security: "none"}
	if _, err := m.Sync(context.Background(), []Endpoint{
		epNet,
		ep("p-fixed", "127.0.0.1:446", pubPort),
	}); err != nil {
		t.Fatalf("p-priv network Sync: %v", err)
	}

	pubPort2 := freePortPair(t, pubPort)
	if _, err := m.Sync(context.Background(), []Endpoint{
		epNet,
		ep("p-fixed", "127.0.0.1:446", pubPort2),
	}); err != nil {
		t.Fatalf("p-fixed port Sync: %v", err)
	}

	// Verify vless.bridge.restart logs recorded both modes, exact reasons, and no secrets.
	recs := readVLESSLogRecords(t, dir)
	var sawMakeBeforeBreakAddr, sawBreakBeforeMakeAddr, sawNetwork, sawPort bool
	for _, rec := range recs {
		rawRec, _ := json.Marshal(rec)
		if strings.Contains(string(rawRec), sampleUUID) {
			t.Fatalf("secret UUID leaked into log record: %s", rawRec)
		}
		if rec["event"] != logging.EventVLESSBridgeRestart {
			continue
		}
		switch {
		case rec["proxy"] == "p-priv" && rec["mode"] == "make_before_break" && rec["reason"] == "address":
			sawMakeBeforeBreakAddr = true
		case rec["proxy"] == "p-fixed" && rec["mode"] == "break_before_make" && rec["reason"] == "address":
			sawBreakBeforeMakeAddr = true
		case rec["proxy"] == "p-priv" && rec["mode"] == "make_before_break" && rec["reason"] == "vless.network":
			sawNetwork = true
		case rec["proxy"] == "p-fixed" && rec["mode"] == "make_before_break" && rec["reason"] == "inbound.port":
			sawPort = true
		}
	}
	if !sawMakeBeforeBreakAddr || !sawBreakBeforeMakeAddr || !sawNetwork || !sawPort {
		t.Fatalf("missing expected vless.bridge.restart events: mbb_addr=%v bbm_addr=%v net=%v port=%v",
			sawMakeBeforeBreakAddr, sawBreakBeforeMakeAddr, sawNetwork, sawPort)
	}
}

func TestEndpointMetaDetectsSecretChangesWithoutStoringPlaintext(t *testing.T) {
	ep1 := Endpoint{
		Name:    "v1",
		Address: "203.0.113.10:443",
		Params: Params{
			UUID:      sampleUUID,
			Network:   "xhttp",
			Security:  "reality",
			SNI:       "example.com",
			PublicKey: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
			ShortID:   "deadbeefcafebabe",
		},
		Inbound: Inbound{Port: 10808, User: "u1", Pass: "secret-pass-1"},
	}
	meta := metaOf(ep1)
	raw, _ := json.Marshal(meta)
	for _, secret := range []string{sampleUUID, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", "deadbeefcafebabe", "secret-pass-1"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("endpointMeta retained plaintext secret %q: %s", secret, raw)
		}
	}
	if got := diffEndpoint(meta, ep1); len(got) != 0 {
		t.Fatalf("identical endpoint reported changes: %v", got)
	}
	ep2 := ep1
	ep2.Params.ShortID = "0011223344556677"
	if got := diffEndpoint(meta, ep2); !reflect.DeepEqual(got, []string{"vless.params"}) {
		t.Fatalf("ShortID change diff = %v, want [vless.params]", got)
	}
	ep3 := ep1
	ep3.Inbound.Pass = "secret-pass-2"
	if got := diffEndpoint(meta, ep3); !reflect.DeepEqual(got, []string{"inbound.auth"}) {
		t.Fatalf("Inbound.Pass change diff = %v, want [inbound.auth]", got)
	}
}

type stubOutboundHandler struct {
	xoutbound.Handler
	tag string
}

func (s *stubOutboundHandler) Tag() string                               { return s.tag }
func (s *stubOutboundHandler) Dispatch(context.Context, *transport.Link) {}
func (s *stubOutboundHandler) Start() error                              { return nil }
func (s *stubOutboundHandler) Close() error                              { return nil }
func (s *stubOutboundHandler) Type() any                                 { return xoutbound.Handler(s) }

func TestRUGuardCompactAndDesktop(t *testing.T) {
	directH := &stubOutboundHandler{tag: tagDirect}
	blockH := &stubOutboundHandler{tag: tagBlock}

	makeCtx := func(inbound, ip string, port uint16, domain string) (context.Context, *session.Outbound) {
		target := xnet.Destination{Network: xnet.Network_TCP, Address: xnet.ParseAddress(ip), Port: xnet.Port(port)}
		ob := &session.Outbound{OriginalTarget: target, Target: target, Tag: tagProxy}
		if domain != "" {
			ob.RouteTarget = xnet.Destination{Network: xnet.Network_TCP, Address: xnet.DomainAddress(domain), Port: xnet.Port(port)}
		}
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: inbound})
		ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{ob})
		return ctx, ob
	}

	// Desktop guard: protects ashgate (and published when ProtectPublished=true),
	// respects ExcludeIPs and ExcludeDomains.
	dg := newDesktopRUGuard(ClientConfig{
		Routing: Routing{
			RUProtection:     true,
			ProtectPublished: false,
			ExcludeIPs:       []string{"95.163.1.1"},
			ExcludeDomains:   []string{"excluded.ru"},
		},
	})
	if h, _ := dg.prepareDispatch(func() (context.Context, xoutbound.Handler, xoutbound.Handler) {
		ctx, _ := makeCtx(tagAshgate, "87.250.250.242", 443, "")
		return ctx, directH, blockH
	}()); h != directH {
		t.Fatalf("desktop RU IP on ashgate -> %v, want directH", h)
	}
	ctxExIP, _ := makeCtx(tagAshgate, "95.163.1.1", 443, "")
	if h, _ := dg.prepareDispatch(ctxExIP, directH, blockH); h != nil {
		t.Fatalf("desktop excluded RU IP -> %v, want nil (proxy)", h)
	}
	ctxExDom, _ := makeCtx(tagAshgate, "87.250.250.242", 443, "sub.excluded.ru")
	if h, _ := dg.prepareDispatch(ctxExDom, directH, blockH); h != nil {
		t.Fatalf("desktop excluded domain -> %v, want nil (proxy)", h)
	}
	ctxPub, _ := makeCtx(tagPublished, "87.250.250.242", 443, "")
	if h, _ := dg.prepareDispatch(ctxPub, directH, blockH); h != nil {
		t.Fatalf("desktop unprotected published RU IP -> %v, want nil (proxy)", h)
	}
	ctxForeign, _ := makeCtx(tagAshgate, "1.1.1.1", 443, "")
	if h, _ := dg.prepareDispatch(ctxForeign, directH, blockH); h != nil {
		t.Fatalf("desktop foreign IP -> %v, want nil (proxy)", h)
	}

	// Mobile compact guard: reroutes RU IPv4 to direct, RU IPv6 to block when
	// allowDirectIPv6=false, keeps foreign IP and DoT port 853 on proxy.
	mg := &ruGuard{matchRUCIDRs: true, allowDirectIPv6: false}
	ctxM4, obM4 := makeCtx("tun", "87.250.250.242", 443, "")
	if h, _ := mg.prepareDispatch(ctxM4, directH, blockH); h != directH || obM4.Tag != tagDirect {
		t.Fatalf("mobile compact RU IPv4 -> h=%v tag=%q, want direct", h, obM4.Tag)
	}
	ctxM6, obM6 := makeCtx("tun", "2a02:6b8::1", 443, "")
	if h, _ := mg.prepareDispatch(ctxM6, directH, blockH); h != blockH || obM6.Tag != tagBlock {
		t.Fatalf("mobile compact RU IPv6 (v6 off) -> h=%v tag=%q, want block", h, obM6.Tag)
	}
	ctxDoT, _ := makeCtx("tun", "87.250.250.242", 853, "")
	if h, _ := mg.prepareDispatch(ctxDoT, directH, blockH); h != nil {
		t.Fatalf("mobile compact port 853 -> %v, want nil (proxy)", h)
	}
}

func TestBridgePrivateSOCKSContractAndProbeMode(t *testing.T) {
	params := Params{
		UUID:     "33333333-3333-4333-8333-333333333333",
		Network:  "tcp",
		Security: "none",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Normal bridge must bind a private loopback SOCKS5 listener with random credentials.
	br, err := Listen(ctx, "127.0.0.1:443", params, Inbound{})
	if err != nil {
		t.Fatalf("normal Listen: %v", err)
	}
	defer br.Close()
	if !strings.HasPrefix(br.Addr, "127.0.0.1:") {
		t.Fatalf("normal bridge Addr = %q, want 127.0.0.1:<port>", br.Addr)
	}
	if br.User == "" || br.Pass == "" {
		t.Fatalf("normal bridge credentials empty: user=%q passLen=%d", br.User, len(br.Pass))
	}
	conn, err := net.DialTimeout("tcp", br.Addr, time.Second)
	if err != nil {
		t.Fatalf("normal bridge private SOCKS5 port %s not listening: %v", br.Addr, err)
	}
	_ = conn.Close()

	// Probe bridge (WithProbe, no published port) skips private loopback SOCKS5 and runs in-process.
	probeBr, err := Listen(WithProbe(ctx), "127.0.0.1:443", params, Inbound{})
	if err != nil {
		t.Fatalf("probe Listen: %v", err)
	}
	defer probeBr.Close()
	if !strings.HasPrefix(probeBr.Addr, "inproc:") {
		t.Fatalf("probe bridge Addr = %q, want inproc:<id>", probeBr.Addr)
	}
	if probeBr.User != "" || probeBr.Pass != "" {
		t.Fatalf("probe bridge should have empty credentials, got user=%q passLen=%d", probeBr.User, len(probeBr.Pass))
	}
}
