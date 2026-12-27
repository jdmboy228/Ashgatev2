package mobilecfg

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/xtls/xray-core/infra/conf/serial"

	"ashgate/internal/rubypass"
	"ashgate/internal/vless"
)

// Fake servers only: documentation addresses and made-up keys.
const (
	fakeUUID  = "11111111-2222-4333-8444-555555555555"
	fakeKey   = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	xhttpLink = "vless://" + fakeUUID + "@server.example:8443?type=xhttp&security=reality&pbk=" + fakeKey +
		"&sid=ab12&sni=www.example.org&fp=chrome&path=%2Fapi&host=cdn.example.org&mode=packet-up#Test%20XHTTP"
	rawLink = "vless://" + fakeUUID + "@server.example:443?type=tcp&security=reality&pbk=" + fakeKey +
		"&sid=ab12&sni=www.example.org&flow=xtls-rprx-vision#Test%20RAW"
)

func TestFromLinkXHTTP(t *testing.T) {
	p, err := FromLink("  " + xhttpLink + "\n")
	if err != nil {
		t.Fatal(err)
	}
	want := Profile{Name: "Test XHTTP", Kind: KindVLESS, Link: xhttpLink, Host: "server.example", Port: 8443}
	if p != want {
		t.Fatalf("got %+v, want %+v", p, want)
	}
	out := outbounds(t, p)[0]
	if out["tag"] != TagProxy || out["protocol"] != "vless" {
		t.Fatalf("first outbound is %v/%v", out["tag"], out["protocol"])
	}
	stream := out["streamSettings"].(map[string]any)
	if stream["network"] != "xhttp" || stream["security"] != "reality" {
		t.Fatalf("stream is %v/%v", stream["network"], stream["security"])
	}
	xs, ok := stream["xhttpSettings"].(map[string]any)
	if !ok {
		t.Fatalf("xhttpSettings missing or wrong type: %T", stream["xhttpSettings"])
	}
	if xs["path"] != "/api" || xs["host"] != "cdn.example.org" || xs["mode"] != "packet-up" {
		t.Fatalf("xhttpSettings = %v", xs)
	}
	extra, ok := xs["extra"].(map[string]any)
	if !ok {
		t.Fatalf("xhttpSettings.extra missing: %v", xs)
	}
	if extra["xPaddingBytes"] == nil || extra["xmux"] == nil {
		t.Fatalf("xhttpSettings.extra missing defaults: %v", extra)
	}
	reality := stream["realitySettings"].(map[string]any)
	if reality["serverName"] != "www.example.org" || reality["publicKey"] != fakeKey || reality["shortId"] != "ab12" {
		t.Fatalf("realitySettings = %v", reality)
	}
	server := out["settings"].(map[string]any)["vnext"].([]any)[0].(map[string]any)
	if server["address"] != "server.example" || server["port"] != float64(8443) {
		t.Fatalf("server = %v", server)
	}
}

func TestFromLinkRejectsOtherTransports(t *testing.T) {
	if _, err := FromLink(rawLink); err != errNotXHTTP {
		t.Fatalf("RAW link: err = %v", err)
	}
	if _, err := FromLink("https://example.org/"); err == nil {
		t.Fatal("a non-VLESS link was accepted")
	}
	if _, err := XrayJSON(Profile{Kind: KindVLESS, Link: rawLink}); err != errNotXHTTP {
		t.Fatalf("RAW profile: err = %v", err)
	}
}

func TestFromSubscription(t *testing.T) {
	second := strings.Replace(xhttpLink, "server.example:8443", "198.51.100.7:443", 1)
	second = strings.Replace(second, "#Test%20XHTTP", "#Second", 1)
	plain := rawLink + "\n" + xhttpLink + "\nss://ignored\n" + second + "\n"
	for name, body := range map[string]string{
		"plain":  plain,
		"base64": base64.StdEncoding.EncodeToString([]byte(plain)),
	} {
		got, err := FromSubscription([]byte(body))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(got) != 2 || got[0].Name != "Test XHTTP" || got[1].Name != "Second" || got[1].Host != "198.51.100.7" || got[1].Port != 443 {
			t.Fatalf("%s: got %+v", name, got)
		}
	}
	if _, err := FromSubscription([]byte(rawLink)); err == nil {
		t.Fatal("a subscription without XHTTP servers was accepted")
	}
}

func TestProxy(t *testing.T) {
	p, err := Proxy("SOCKS5", "", " proxy.example ", 1080, "user", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if want := (Profile{Name: "proxy.example", Kind: KindSOCKS5, Host: "proxy.example", Port: 1080, User: "user", Pass: "secret"}); p != want {
		t.Fatalf("got %+v", p)
	}
	out := outbounds(t, p)[0]
	wantSettings := map[string]any{"address": "proxy.example", "port": float64(1080), "user": "user", "pass": "secret"}
	if out["tag"] != TagProxy || out["protocol"] != "socks" || !reflect.DeepEqual(out["settings"], wantSettings) {
		t.Fatalf("socks outbound = %v", out)
	}

	p, err = Proxy("http", "Office", "[2001:db8::1]", 3128, "", "")
	if err != nil {
		t.Fatal(err)
	}
	out = outbounds(t, p)[0]
	wantSettings = map[string]any{"address": "2001:db8::1", "port": float64(3128)}
	if p.Name != "Office" || out["protocol"] != "http" || !reflect.DeepEqual(out["settings"], wantSettings) {
		t.Fatalf("http outbound = %v", out)
	}

	bad := []struct {
		kind, host       string
		port             int
		user, pass, what string
	}{
		{"ftp", "proxy.example", 1080, "", "", "kind"},
		{"socks5", "", 1080, "", "", "empty host"},
		{"socks5", "http://proxy.example", 1080, "", "", "host with a scheme"},
		{"socks5", "proxy.example:1080", 1080, "", "", "host with a port"},
		{"http", "proxy.example", 0, "", "", "port 0"},
		{"http", "proxy.example", 70000, "", "", "port 70000"},
		{"http", "proxy.example", 3128, "", "secret", "password without a login"},
		{"http", "[2001:db8::1", 3128, "", "", "unbalanced IPv6 bracket"},
		{"http", "2001:db8::1]", 3128, "", "", "trailing IPv6 bracket"},
	}
	for _, b := range bad {
		if _, err := Proxy(b.kind, "", b.host, b.port, b.user, b.pass); err == nil {
			t.Errorf("%s was accepted", b.what)
		}
	}
}

func doc(t *testing.T, p Profile) map[string]any {
	t.Helper()
	raw, err := XrayJSON(p)
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func outbounds(t *testing.T, p Profile) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, o := range doc(t, p)["outbounds"].([]any) {
		out = append(out, o.(map[string]any))
	}
	return out
}

func profiles(t *testing.T) map[string]Profile {
	t.Helper()
	v, err := FromLink(xhttpLink)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]Profile{
		"vless":  v,
		"socks5": {Name: "s", Kind: KindSOCKS5, Host: "192.0.2.10", Port: 1080},
		"http":   {Name: "h", Kind: KindHTTP, Host: "192.0.2.11", Port: 3128, User: "u", Pass: "p"},
	}
}

// The only inbound is the TUN: nothing listens on a local port.
func TestNoLocalPort(t *testing.T) {
	for name, p := range profiles(t) {
		in := doc(t, p)["inbounds"].([]any)
		if len(in) != 1 {
			t.Fatalf("%s: %d inbounds", name, len(in))
		}
		tun := in[0].(map[string]any)
		if tun["protocol"] != "tun" || tun["port"] != float64(0) || tun["listen"] != nil {
			t.Fatalf("%s: inbound = %v", name, tun)
		}
		sniff := tun["sniffing"].(map[string]any)
		if sniff["enabled"] != true || sniff["routeOnly"] != true {
			t.Fatalf("%s: sniffing = %v", name, sniff)
		}
		if _, ok := doc(t, p)["api"]; ok {
			t.Fatalf("%s: the document has an API section", name)
		}
	}
}

func TestRouting(t *testing.T) {
	for name, p := range profiles(t) {
		d := doc(t, p)
		outs := outbounds(t, p)
		if outs[0]["tag"] != TagProxy {
			t.Fatalf("%s: the default outbound is %v", name, outs[0]["tag"])
		}
		protocols := map[string]any{}
		for _, o := range outs {
			protocols[o["tag"].(string)] = o["protocol"]
		}
		if protocols[TagDirect] != "freedom" || protocols[TagDNS] != "dns" || protocols[TagBlock] != "blackhole" {
			t.Fatalf("%s: outbounds = %v", name, protocols)
		}
		rules := d["routing"].(map[string]any)["rules"].([]any)
		rule := func(i int) map[string]any { return rules[i].(map[string]any) }
		tun := []any{TagTun}

		// DNS first: no later rule may send port 53 direct.
		if r := rule(0); r["port"] != "53" || r["outboundTag"] != TagDNS || !reflect.DeepEqual(r["inboundTag"], tun) || len(r) != 4 {
			t.Fatalf("%s: rule 0 = %v", name, r)
		}
		// Xray's own DNS queries leave through the proxy.
		if r := rule(1); r["outboundTag"] != TagProxy || !reflect.DeepEqual(r["inboundTag"], []any{TagDNSIn}) || len(r) != 3 {
			t.Fatalf("%s: rule 1 = %v", name, r)
		}
		// Yandex DoH/DoT domains and IPs MUST be blocked BEFORE port 853 (DoT) -> proxy and direct RU rules.
		if r := rule(2); !contains(r["domain"].([]any), "domain:dns.yandex.net") || !contains(r["domain"].([]any), "domain:dns.yandex.ru") || r["outboundTag"] != TagBlock {
			t.Fatalf("%s: rule 2 (Yandex DoH/DoT names) = %v", name, r)
		}
		if r := rule(3); !contains(r["ip"].([]any), "77.88.8.0/24") || !contains(r["ip"].([]any), "2a02:6b8::feed:0ff") || r["outboundTag"] != TagBlock {
			t.Fatalf("%s: rule 3 (Yandex DoH/DoT addresses) = %v", name, r)
		}
		// Non-Russian DoT goes through the proxy, after Yandex blocks and before direct rules.
		if r := rule(4); r["port"] != "853" || r["outboundTag"] != TagProxy || !reflect.DeepEqual(r["inboundTag"], tun) || len(r) != 4 {
			t.Fatalf("%s: rule 4 (DoT) = %v", name, r)
		}
		domains := rule(5)["domain"].([]any)
		for _, want := range []string{"domain:ru", "domain:su", "domain:xn--p1ai", "domain:wbbasket.net", "domain:yandex.net", "domain:gosuslugi.ru", "geosite:category-ru"} {
			if !contains(domains, want) {
				t.Errorf("%s: %s is not direct", name, want)
			}
		}
		if rule(5)["outboundTag"] != TagDirect {
			t.Fatalf("%s: rule 5 = %v", name, rule(5))
		}
		// RU IPv4 CIDRs and RU IPv6 CIDRs go direct when allowDirectIPv6=true.
		wantV4 := rubypass.V4CIDRs()
		wantV6 := rubypass.V6CIDRs()
		if r := rule(6); len(r["ip"].([]any)) != len(wantV4) || r["ip"].([]any)[0] != wantV4[0] || r["outboundTag"] != TagDirect {
			t.Fatalf("%s: rule 6 (RU v4 CIDRs) len=%d want=%d outbound=%v", name, len(r["ip"].([]any)), len(wantV4), r["outboundTag"])
		}
		if r := rule(7); len(r["ip"].([]any)) != len(wantV6) || r["ip"].([]any)[0] != wantV6[0] || r["outboundTag"] != TagDirect {
			t.Fatalf("%s: rule 7 (RU v6 CIDRs) len=%d want=%d outbound=%v", name, len(r["ip"].([]any)), len(wantV6), r["outboundTag"])
		}
		// LAN ranges go direct by address: no geoip:ru.
		if r := rule(8); !contains(r["ip"].([]any), "192.168.0.0/16") ||
			!contains(r["ip"].([]any), "fc00::/7") ||
			!contains(r["ip"].([]any), "127.0.0.0/8") ||
			!contains(r["ip"].([]any), "::1/128") ||
			!contains(r["ip"].([]any), "224.0.0.0/4") ||
			!contains(r["ip"].([]any), "255.255.255.255/32") ||
			!contains(r["ip"].([]any), "ff00::/8") ||
			r["outboundTag"] != TagDirect {
			t.Fatalf("%s: rule 8 = %v", name, r)
		}
		if strings.Contains(fmt.Sprint(rules), "geoip:") {
			t.Fatalf("%s: a geoip rule is left: %v", name, rules)
		}
		// Only direct domains (5), RU v4 CIDRs (6), RU v6 CIDRs (7), and LANRanges (8) are direct.
		for i := range rules {
			if i < 5 || i > 8 {
				if rule(i)["outboundTag"] == TagDirect {
					t.Fatalf("%s: rule %d is direct: %v", name, i, rule(i))
				}
			}
		}
		if p.Kind == KindHTTP {
			if r := rule(9); r["network"] != "udp" || r["outboundTag"] != TagBlock || len(rules) != 10 {
				t.Fatalf("http: rule 9 = %v (%d rules)", r, len(rules))
			}
		} else if len(rules) != 9 {
			t.Fatalf("%s: %d rules", name, len(rules))
		}
	}
}

// Xray writes nothing: its access log would keep every site in logcat.
func TestNoLogs(t *testing.T) {
	for name, p := range profiles(t) {
		log := doc(t, p)["log"].(map[string]any)
		if log["access"] != "none" || log["error"] != "none" || log["loglevel"] != "none" || log["dnsLog"] == true {
			t.Fatalf("%s: log = %v", name, log)
		}
	}
}

// A link without security would send the UUID and the traffic in the clear.
func TestRejectsUnencryptedLink(t *testing.T) {
	plain := "vless://" + fakeUUID + "@server.example:80?type=xhttp&security=none&path=%2Fapi#Plain"
	missing := "vless://" + fakeUUID + "@server.example:80?type=xhttp&path=%2Fapi#Plain"
	for _, link := range []string{plain, missing} {
		if _, err := FromLink(link); err != errNoEncryption {
			t.Fatalf("%s: err = %v", link, err)
		}
		// A profile saved before the check does not start either.
		if _, err := XrayJSON(Profile{Kind: KindVLESS, Link: link}); err != errNoEncryption {
			t.Fatalf("saved %s: err = %v", link, err)
		}
	}
	body := plain + "\n" + xhttpLink + "\n"
	got, err := FromSubscription([]byte(body))
	if err != nil || len(got) != 1 || got[0].Link != xhttpLink {
		t.Fatalf("subscription kept %+v, %v", got, err)
	}
}

// Any non-null downloadSettings in extra is rejected by vless.ParseLink's
// extra sanitizer (prevents arbitrary StreamConfig / masterKeyLog / plaintext
// download legs); null no-ops from 3x-ui exports and safe tuning keys pass.
func TestRejectsPlainDownload(t *testing.T) {
	link := func(extra string) string { return xhttpLink + "&extra=" + url.QueryEscape(extra) }
	for _, extra := range []string{
		`{"downloadSettings":{"address":"192.0.2.1","port":80,"network":"xhttp"}}`,
		`{"downloadSettings":{"address":"192.0.2.1","port":80,"network":"xhttp","security":"none"}}`,
		`{"DownloadSettings":{"security":"NONE"}}`,
		`{"downloadSettings":{"security":1}}`,
		`{"downloadSettings":{"security":"tls","xhttpSettings":{"extra":{"downloadSettings":{"security":"none"}}}}}`,
		`{"downloadSettings":{"security":"TLS"}}`,
		`{"downloadSettings":{"security":"reality"}}`,
	} {
		raw := strings.Replace(link(extra), "#Test%20XHTTP", "", 1)
		if _, err := FromLink(raw); err == nil {
			t.Errorf("%s: expected error, got nil", extra)
		}
		if _, err := XrayJSON(Profile{Kind: KindVLESS, Link: raw}); err == nil {
			t.Errorf("saved %s: expected error, got nil", extra)
		}
	}
	for _, extra := range []string{`{"xPaddingBytes":"100-1000"}`, `{"downloadSettings":null}`} {
		if _, err := FromLink(strings.Replace(link(extra), "#Test%20XHTTP", "", 1)); err != nil {
			t.Errorf("%s: %v", extra, err)
		}
	}
}

// DNS flows stay open until they idle out, so theirs is short; mobile
// level-0 connections idle out after 5 minutes to save cellular battery, and
// both levels cap per-connection pipe bufferSize.
func TestDNSFlowsIdleOutQuickly(t *testing.T) {
	for name, p := range profiles(t) {
		levels := doc(t, p)["policy"].(map[string]any)["levels"].(map[string]any)
		l0 := levels["0"].(map[string]any)
		l1 := levels["1"].(map[string]any)
		if l0["connIdle"] != float64(300) || l0["bufferSize"] != float64(64) ||
			l1["connIdle"] != float64(10) || l1["bufferSize"] != float64(16) {
			t.Fatalf("%s: levels = %v", name, levels)
		}
		for _, o := range outbounds(t, p) {
			if o["tag"] == TagDNS && o["settings"].(map[string]any)["userLevel"] != float64(DNSLevel) {
				t.Fatalf("%s: dns outbound = %v", name, o)
			}
		}
	}
}

func TestDNSThroughTunnel(t *testing.T) {
	for name, p := range profiles(t) {
		d := doc(t, p)
		dns := d["dns"].(map[string]any)
		if dns["tag"] != TagDNSIn {
			t.Fatalf("%s: dns tag = %v", name, dns["tag"])
		}
		if dns["queryStrategy"] != "UseIPv4" {
			t.Fatalf("%s: dns queryStrategy = %v, want UseIPv4", name, dns["queryStrategy"])
		}
		servers := dns["servers"].([]any)
		if len(servers) < 2 {
			t.Fatalf("%s: DNS servers = %v", name, servers)
		}
		// The system resolver answers only the names that go direct: the
		// same list as the routing rule, and no fallback to it or from it.
		// enableParallelQuery is false so non-direct queries hit primary DoH
		// first and only fall back on failure instead of doubling XHTTP streams.
		local := servers[0].(map[string]any)
		direct := d["routing"].(map[string]any)["rules"].([]any)[5].(map[string]any)["domain"]
		if local["address"] != "localhost" || local["skipFallback"] != true || local["finalQuery"] != true || dns["disableFallbackIfMatch"] != true || dns["enableParallelQuery"] != false || !reflect.DeepEqual(local["domains"], direct) {
			t.Fatalf("%s: system resolver entry = %v (dns = %v)", name, local, dns)
		}
		// Every other name goes to DoH, which leaves through the proxy.
		for _, s := range servers[1:] {
			text, ok := s.(string)
			if !ok || !strings.HasPrefix(text, "https://") || strings.Contains(text, "local") {
				t.Fatalf("%s: DNS server %v does not go through the proxy", name, s)
			}
		}
		for _, o := range outbounds(t, p) {
			if o["tag"] != TagDNS {
				continue
			}
			proxy := o["streamSettings"].(map[string]any)["sockopt"].(map[string]any)["dialerProxy"]
			s := o["settings"].(map[string]any)
			dnsRules := s["rules"].([]any)
			if proxy != TagProxy || s["rewriteNetwork"] != "tcp" || s["rewriteAddress"] != RawDNS || len(dnsRules) != 3 {
				t.Fatalf("%s: dns outbound = %v", name, o)
			}
			r1 := dnsRules[1].(map[string]any)
			if r1["action"] != "return" || !reflect.DeepEqual(r1["domain"], direct) {
				t.Fatalf("%s: dns direct non-A/AAAA rule = %v", name, r1)
			}
		}
	}
}

func contains(list []any, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func TestMask(t *testing.T) {
	v, _ := FromLink(xhttpLink)
	if got := v.Mask("bad id " + fakeUUID + " key " + fakeKey + " sid ab12"); got != "bad id *** key *** sid ***" {
		t.Fatalf("got %q", got)
	}
	// The server's address and names never reach the screen (screenshots).
	msg := "dial tcp server.example:8443: refused; sni www.example.org; host cdn.example.org"
	if got := v.Mask(msg); got != "dial tcp ***:8443: refused; sni ***; host ***" {
		t.Fatalf("got %q", got)
	}
	ip, err := FromLink(strings.Replace(xhttpLink, "server.example", "198.51.100.7", 1))
	if err != nil {
		t.Fatal(err)
	}
	if got := ip.Mask("dial tcp 198.51.100.7:8443: i/o timeout"); got != "dial tcp ***:8443: i/o timeout" {
		t.Fatalf("got %q", got)
	}
	s := Profile{Kind: KindSOCKS5, Host: "192.0.2.10", Port: 1080, User: "alice", Pass: "secret"}
	if got := s.Mask("auth alice/secret to 192.0.2.10:1080 failed"); got != "auth ***/*** to ***:1080 failed" {
		t.Fatalf("got %q", got)
	}
	// Allowed extra custom string tokens, path, and uppercase UUIDs are masked too.
	extraJSON := `{"headers":{"X-Custom-Token":"my-secret-header-token"},"xPaddingKey":"my-pad-secret","xPaddingHeader":"X-Pad-Secret"}`
	withExtra, err := FromLink(strings.Replace(xhttpLink, "#Test%20XHTTP", "&extra="+url.QueryEscape(extraJSON)+"#Test%20XHTTP", 1))
	if err != nil {
		t.Fatal(err)
	}
	leakMsg := "uuid " + strings.ToUpper(fakeUUID) + " path /api hdr my-secret-header-token padkey my-pad-secret padhdr X-Pad-Secret"
	if got := withExtra.Mask(leakMsg); got != "uuid *** path *** hdr *** padkey *** padhdr ***" {
		t.Fatalf("got %q", got)
	}
}

func TestXrayJSONWithAddressPreservesSNI(t *testing.T) {
	// При подстановке зарезолвленного IP адрес outbound меняется на IP, а TLS SNI сохраняет исходный домен.
	tlsLink := "vless://" + fakeUUID + "@vpn.example.org:443?type=xhttp&security=tls&path=%2Fapi#TLS"
	p, err := FromLink(tlsLink)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := XrayJSONWithAddress(p, "198.51.100.42")
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	out := d["outbounds"].([]any)[0].(map[string]any)
	vnext := out["settings"].(map[string]any)["vnext"].([]any)[0].(map[string]any)
	if vnext["address"] != "198.51.100.42" {
		t.Fatalf("address = %v, want 198.51.100.42", vnext["address"])
	}
	tlsSettings := out["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)
	if tlsSettings["serverName"] != "vpn.example.org" {
		t.Fatalf("serverName = %v, want vpn.example.org", tlsSettings["serverName"])
	}
}

func TestDirectDomainsDeduplicatedAndShared(t *testing.T) {
	list := DirectDomains()
	seen := make(map[string]bool, len(list))
	for _, d := range list {
		if seen[d] {
			t.Fatalf("duplicate entry in DirectDomains: %q", d)
		}
		seen[d] = true
	}
	for _, want := range []string{
		"domain:ru", "domain:su", "domain:xn--p1ai",
		"domain:wbbasket.net", "domain:yandex.net", "domain:vk.com",
		"domain:gosuslugi.ru", "domain:sberbank.ru", "geosite:category-ru",
	} {
		if !seen[want] {
			t.Fatalf("DirectDomains missing %q", want)
		}
	}
	if list[len(list)-1] != "geosite:category-ru" {
		t.Fatalf("last entry = %q, want geosite:category-ru", list[len(list)-1])
	}
}

func TestRoutingDisallowsDirectIPv6WhenNoPhysicalIPv6(t *testing.T) {
	wantV4 := rubypass.V4CIDRs()
	wantV6 := rubypass.V6CIDRs()
	for name, p := range profiles(t) {
		raw, err := XrayJSONWithOptions(p, "", false)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var d map[string]any
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		rules := d["routing"].(map[string]any)["rules"].([]any)
		rule := func(i int) map[string]any { return rules[i].(map[string]any) }

		// Rule 5 (immediately BEFORE domain: direct -> TagDirect) MUST block direct domains on ::/0.
		r5 := rule(5)
		if r5["outboundTag"] != TagBlock || !contains(r5["ip"].([]any), "::/0") || !contains(r5["domain"].([]any), "domain:ru") {
			t.Fatalf("%s: rule 5 (direct domain IPv6 block) = %v", name, r5)
		}
		// Rule 6 is domain: direct -> TagDirect.
		r6 := rule(6)
		if r6["outboundTag"] != TagDirect || !contains(r6["domain"].([]any), "domain:ru") {
			t.Fatalf("%s: rule 6 (direct domain) = %v", name, r6)
		}
		// Rule 7 is RU v4 CIDRs -> TagDirect.
		r7 := rule(7)
		if r7["outboundTag"] != TagDirect || len(r7["ip"].([]any)) != len(wantV4) || r7["ip"].([]any)[0] != wantV4[0] {
			t.Fatalf("%s: rule 7 (RU v4 CIDRs) len=%d want=%d outbound=%v", name, len(r7["ip"].([]any)), len(wantV4), r7["outboundTag"])
		}
		// Rule 8 is RU v6 CIDRs -> TagBlock.
		r8 := rule(8)
		if r8["outboundTag"] != TagBlock || len(r8["ip"].([]any)) != len(wantV6) || r8["ip"].([]any)[0] != wantV6[0] {
			t.Fatalf("%s: rule 8 (RU v6 CIDRs block) len=%d want=%d outbound=%v", name, len(r8["ip"].([]any)), len(wantV6), r8["outboundTag"])
		}
		// Rule 9 is LANRanges -> TagDirect.
		r9 := rule(9)
		if r9["outboundTag"] != TagDirect || !contains(r9["ip"].([]any), "fc00::/7") {
			t.Fatalf("%s: rule 9 (LANRanges) = %v", name, r9)
		}
		if p.Kind == KindHTTP {
			if r := rule(10); r["network"] != "udp" || r["outboundTag"] != TagBlock || len(rules) != 11 {
				t.Fatalf("http: rule 10 = %v (%d rules)", r, len(rules))
			}
		} else if len(rules) != 10 {
			t.Fatalf("%s: %d rules, want 10", name, len(rules))
		}
	}
}

func TestXHTTPDefaultsAndOverrides(t *testing.T) {
	p, err := FromLink(xhttpLink)
	if err != nil {
		t.Fatal(err)
	}
	origLink := p.Link

	parsed, err := vless.ParseLink(p.Link)
	if err != nil {
		t.Fatal(err)
	}
	wantPad := vless.DefaultXPaddingBytes(p.Host, p.Port, parsed.Params)

	d := doc(t, p)
	if p.Link != origLink {
		t.Fatalf("XrayJSON mutated Profile.Link: got %q, want %q", p.Link, origLink)
	}
	out := d["outbounds"].([]any)[0].(map[string]any)
	xs := out["streamSettings"].(map[string]any)["xhttpSettings"].(map[string]any)
	extra := xs["extra"].(map[string]any)
	if extra["xPaddingBytes"] != wantPad {
		t.Fatalf("xPaddingBytes = %v, want %q", extra["xPaddingBytes"], wantPad)
	}
	loStr, hiStr, ok := strings.Cut(wantPad, "-")
	if !ok || loStr == "" || hiStr == "" {
		t.Fatalf("invalid padding range %q", wantPad)
	}
	var lo, hi int
	if _, err := fmt.Sscanf(wantPad, "%d-%d", &lo, &hi); err != nil || lo < 100 || hi > 1000 || lo >= hi {
		t.Fatalf("padding %q out of [100, 1000]", wantPad)
	}
	xmux := extra["xmux"].(map[string]any)
	if xmux["maxConcurrency"] != vless.DefaultXmuxMaxConcurrency ||
		xmux["hMaxRequestTimes"] != vless.DefaultXmuxHMaxRequestTimes ||
		xmux["cMaxReuseTimes"] != vless.DefaultXmuxCMaxReuseTimes ||
		xmux["hMaxReusableSecs"] != vless.DefaultXmuxHMaxReusableSecs {
		t.Fatalf("xmux defaults = %v", xmux)
	}

	// User overrides in extra are preserved while missing keys get smart defaults.
	customExtra := `{"xPaddingBytes":"150-300","xmux":{"maxConcurrency":"4-8","hMaxRequestTimes":250}}`
	overrideLink := strings.Replace(xhttpLink, "#Test%20XHTTP", "&extra="+url.QueryEscape(customExtra)+"#Test%20XHTTP", 1)
	p2, err := FromLink(overrideLink)
	if err != nil {
		t.Fatal(err)
	}
	out2 := outbounds(t, p2)[0]
	extra2 := out2["streamSettings"].(map[string]any)["xhttpSettings"].(map[string]any)["extra"].(map[string]any)
	if extra2["xPaddingBytes"] != "150-300" {
		t.Fatalf("overridden xPaddingBytes = %v, want 150-300", extra2["xPaddingBytes"])
	}
	xmux2 := extra2["xmux"].(map[string]any)
	if xmux2["maxConcurrency"] != "4-8" || xmux2["hMaxRequestTimes"] != float64(250) {
		t.Fatalf("overridden xmux keys lost: %v", xmux2)
	}
	if xmux2["cMaxReuseTimes"] != vless.DefaultXmuxCMaxReuseTimes || xmux2["hMaxReusableSecs"] != vless.DefaultXmuxHMaxReusableSecs {
		t.Fatalf("missing xmux defaults in partial override: %v", xmux2)
	}
}

func TestMobileRealitySpiderSettings(t *testing.T) {
	link := strings.Split(xhttpLink, "#")[0]
	p, err := FromLink(link + "&spx=" + url.QueryEscape("/path?p=999999&c=200&t=400&i=900&r=300"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := proxyOutbound(p, "203.0.113.1")
	if err != nil {
		t.Fatal(err)
	}
	stream := out["streamSettings"].(map[string]any)
	reality := stream["realitySettings"].(map[string]any)
	if stream["security"] != "reality" || reality["publicKey"] != fakeKey || reality["shortId"] != "ab12" {
		t.Fatal("REALITY authentication settings lost")
	}
	raw, err := json.Marshal(stream)
	if err != nil || strings.Contains(strings.ToLower(string(raw)), "spider") {
		t.Fatalf("crawler settings survived: %s (%v)", raw, err)
	}
	for _, extra := range []string{`{"spiderY":[999]}`, `{"realitySettings":{"spiderX":"/?c=999"}}`, `{"downloadSettings":{"security":"reality","realitySettings":{"spiderX":"/?c=999"}}}`} {
		if _, err := FromLink(link + "&extra=" + url.QueryEscape(extra)); err == nil {
			t.Errorf("accepted %s", extra)
		}
	}
}

func TestMobileXHTTPKeepAlive(t *testing.T) {
	for _, tc := range []struct {
		extra string
		want  float64
	}{
		{"", -1},
		{`{"xmux":{"hKeepAlivePeriod":0}}`, 0},
		{`{"xmux":{"hKeepAlivePeriod":123}}`, 123},
	} {
		link, _, _ := strings.Cut(xhttpLink, "#")
		if tc.extra != "" {
			link += "&extra=" + url.QueryEscape(tc.extra)
		}
		p, err := FromLink(link)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := XrayJSONCompact(p, "192.0.2.1", false)
		if err != nil {
			t.Fatal(err)
		}
		// As in the mobile router tests, omit only the external geosite.dat dependency.
		withoutGeosite := bytes.ReplaceAll(raw, []byte(`,"geosite:category-ru"`), nil)
		if _, err := serial.LoadJSONConfig(bytes.NewReader(withoutGeosite)); err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		if got := mobileXMux(doc)["hKeepAlivePeriod"]; got != tc.want {
			t.Fatalf("period = %v, want %v", got, tc.want)
		}
	}
}

func mobileXMux(doc map[string]any) map[string]any {
	proxy := doc["outbounds"].([]any)[0].(map[string]any)
	stream := proxy["streamSettings"].(map[string]any)
	xs := stream["xhttpSettings"].(map[string]any)
	return xs["extra"].(map[string]any)["xmux"].(map[string]any)
}

func TestSubscriptionLimitsAndLinkParity(t *testing.T) {
	if _, err := FromSubscription([]byte(xhttpLink + strings.Repeat(" ", maxSubscriptionBytes))); err == nil {
		t.Fatal("oversized subscription accepted")
	}
	body := strings.Repeat(xhttpLink+"\n", maxSubscriptionProfiles)
	if got, err := FromSubscription([]byte(body)); err != nil || len(got) != maxSubscriptionProfiles {
		t.Fatalf("at cap: %d %v", len(got), err)
	}
	if got, err := FromSubscription([]byte(body + xhttpLink)); err == nil || got != nil {
		t.Fatal("excess profiles accepted")
	}
	links := []string{xhttpLink, rawLink, strings.Split(xhttpLink, "#")[0], strings.Replace(xhttpLink, "security=reality", "security=none", 1), strings.Replace(xhttpLink, "#", "&spx=%2Fsecret#", 1)}
	var want []Profile
	for _, link := range links {
		if p, err := FromLink(link); err == nil {
			want = append(want, p)
		}
	}
	got, err := FromSubscription([]byte(strings.Join(links, "\n")))
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("subscription differed from FromLink: %v", err)
	}
}
