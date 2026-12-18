package config

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"ashgate/internal/secret"
	"ashgate/internal/vless"
)

func TestLoadSaveRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ashgate.json")
	on := true
	cfg := &Config{
		Proxies: []Proxy{{
			Name:     "home",
			Type:     "socks5",
			Address:  "127.0.0.1:1080",
			Username: "u",
			Password: "p",
		}},
		Rules: []Rule{{
			Enabled: &on,
			Process: `C:\Tools\curl.exe`,
			Action:  "proxy",
			Proxy:   "home",
		}},
	}
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != 1 || got.DNS.Mode != "proxy" || got.UDPUnsupported != "block" {
		t.Fatalf("defaults not applied: %+v", got)
	}
	if len(got.DNS.Servers) != 2 || got.Proxies[0].Password != "p" {
		t.Fatalf("fields lost: %+v", got)
	}
	if !got.Rules[0].IsEnabled() || got.Rules[0].Process != `C:\Tools\curl.exe` {
		t.Fatalf("rule: %+v", got.Rules[0])
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Windows reports only the read-only bit (0666 or 0444); there the
	// folder ACL protects the file (path_windows.go).
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o", st.Mode().Perm())
	}
}

func TestMissingEnabledMeansOn(t *testing.T) {
	raw := []byte(`{
		"proxies": [{"name": "h", "type": "http", "address": "10.0.0.1:8080"}],
		"rules": [{"process": "curl.exe", "action": "proxy", "proxy": "h"}]
	}`)
	dir := t.TempDir()
	path := filepath.Join(dir, "c.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Rules[0].IsEnabled() {
		t.Fatal("omitted enabled should be true")
	}
	if cfg.Relay.TCP4 != "127.0.0.1:34010" {
		t.Fatal(cfg.Relay.TCP4)
	}
}

func TestValidateErrors(t *testing.T) {
	cases := []struct {
		name string
		cfg  Config
		want string
	}{
		{"bad type", Config{Proxies: []Proxy{{Name: "a", Type: "ss", Address: "127.0.0.1:1"}}}, "type"},
		{"dup", Config{Proxies: []Proxy{
			{Name: "a", Type: "socks5", Address: "127.0.0.1:1"},
			{Name: "a", Type: "socks5", Address: "127.0.0.1:2"},
		}}, "duplicate"},
		{"unknown proxy", Config{Rules: []Rule{{Process: "a.exe", Action: "proxy", Proxy: "missing"}}}, "unknown proxy"},
		{"svchost", Config{Rules: []Rule{{Process: `C:\Windows\System32\svchost.exe`, Action: "direct"}}}, "svchost"},
		{"direct with proxy", Config{
			Proxies: []Proxy{{Name: "a", Type: "http", Address: "127.0.0.1:1"}},
			Rules:   []Rule{{Process: "a.exe", Action: "direct", Proxy: "a"}},
		}, "must be empty"},
		{"block with proxy", Config{
			Proxies: []Proxy{{Name: "a", Type: "http", Address: "127.0.0.1:1"}},
			Rules:   []Rule{{Process: "a.exe", Action: "block", Proxy: "a"}},
		}, "must be empty"},
		{"bad theme", Config{UI: UI{Theme: "blue"}}, "theme"},
		{"bad udp", Config{UDPUnsupported: "drop"}, "udpUnsupported"},
		{"system dns mode", Config{DNS: DNS{SystemResolver: "on"}}, "systemResolver"},
		{"bootstrap name", Config{DNS: DNS{Bootstrap: []string{"https://dns.google/dns-query"}}}, "IP address"},
		{"bootstrap plain http", Config{DNS: DNS{Bootstrap: []string{"http://1.1.1.1/dns-query"}}}, "https"},
		{"empty companion", Config{Rules: []Rule{{Process: "a.exe", Action: "direct", Companions: []string{"  "}}}}, "companions"},
		{"quoted empty companion", Config{Rules: []Rule{{Process: "a.exe", Action: "direct", Companions: []string{`""`}}}}, "companions"},
		{"svchost companion", Config{Rules: []Rule{{Process: "a.exe", Action: "direct", Companions: []string{`C:\Windows\System32\svchost.exe`}}}}, "svchost"},
		{"companion mask", Config{Rules: []Rule{{Process: "a.exe", Action: "direct", Companions: []string{"*"}}}}, "matches every program"},
		{"companion exe mask", Config{Rules: []Rule{{Process: "a.exe", Action: "direct", Companions: []string{"*.exe"}}}}, "matches every program"},
		{"empty exclude companion", Config{Rules: []Rule{{Process: "a.exe", Action: "direct", ExcludeCompanions: []string{"  "}}}}, "exclude_companions"},
		{"quoted empty exclude companion", Config{Rules: []Rule{{Process: "a.exe", Action: "direct", ExcludeCompanions: []string{`""`}}}}, "exclude_companions"},
		{"svchost exclude companion", Config{Rules: []Rule{{Process: "a.exe", Action: "direct", ExcludeCompanions: []string{`C:\Windows\System32\svchost.exe`}}}}, "svchost"},
		{"exclude companion mask", Config{Rules: []Rule{{Process: "a.exe", Action: "direct", ExcludeCompanions: []string{"*"}}}}, "matches every program"},
		{"exclude companion exe mask", Config{Rules: []Rule{{Process: "a.exe", Action: "direct", ExcludeCompanions: []string{"*.exe"}}}}, "matches every program"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.cfg.ApplyDefaults()
			err := tc.cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestLoadOrInit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "config.json")
	cfg, err := LoadOrInit(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Version != 1 {
		t.Fatal(cfg.Version)
	}
	again, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if again.DNS.Mode != "proxy" {
		t.Fatal(again.DNS.Mode)
	}

	// If the parent path cannot be created as a directory, LoadOrInit fails
	// before trying to read or secure it.
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrInit(filepath.Join(blocker, "config.json")); err == nil {
		t.Fatal("LoadOrInit succeeded when parent path is a file")
	}
}

func TestExampleConfig(t *testing.T) {
	cfg, err := Load("../../configs/ashgate.example.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Proxies) != 1 || cfg.Proxies[0].Type != "socks5" {
		t.Fatalf("%+v", cfg.Proxies)
	}
	if len(cfg.Rules) != 1 || cfg.Rules[0].IsEnabled() {
		t.Fatal("the sample curl rule must ship disabled")
	}
	if cfg.UI.Theme != "" {
		t.Fatal("0.1.0 example has no theme")
	}
}

func TestBlockActionRoundTrip(t *testing.T) {
	raw := []byte(`{
		"version": 1,
		"proxies": [{"name": "h", "type": "socks5", "address": "127.0.0.1:1080"}],
		"rules": [
			{"process": "curl.exe", "action": "proxy", "proxy": "h"},
			{"process": "telemetry.exe", "action": "block"}
		]
	}`)
	path := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Rules[1].Action != "block" || cfg.Rules[1].Proxy != "" {
		t.Fatalf("%+v", cfg.Rules[1])
	}
	cfg.UI.Theme = "dark"
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	again, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if again.UI.Theme != "dark" || again.Rules[0].Action != "proxy" {
		t.Fatalf("%+v", again)
	}
}

func TestVLESSLinkRoundTrip(t *testing.T) {
	const link = "vless://b7e2c1a0-4f3a-4c2b-9a11-111111111111@203.0.113.10:443?encryption=none&security=reality&type=xhttp&path=%2Fxhttp&mode=auto&sni=www.microsoft.com&fp=chrome&pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&sid=ab12&flow=xtls-rprx-vision#aeza-se"
	raw := []byte(`{
		"proxies": [
			{"name": "local", "type": "socks5", "address": "127.0.0.1:1080"},
			{"name": "aeza", "type": "vless", "link": "` + link + `"}
		],
		"rules": [{"process": "telegram.exe", "action": "proxy", "proxy": "aeza"}]
	}`)
	path := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Proxies[0].Type != "socks5" || cfg.Proxies[0].VLESS != nil {
		t.Fatalf("socks proxy changed: %+v", cfg.Proxies[0])
	}
	p := cfg.Proxies[1]
	if p.Address != "203.0.113.10:443" || p.VLESS == nil || p.VLESS.Network != "xhttp" || p.VLESS.UUID == "" {
		t.Fatalf("%+v", p)
	}
	if p.Local != "" {
		t.Fatal("local bridge address must not be loaded from disk")
	}
	if p.SOCKSPort != 0 {
		t.Fatalf("socks port %d", p.SOCKSPort)
	}
	cfg.Proxies[1].Local = "127.0.0.1:9"
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	again, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(again), "127.0.0.1:9") {
		t.Fatal("local bridge address was written to config.json")
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Proxies[1].VLESS.Security != "reality" || loaded.Rules[0].Proxy != "aeza" {
		t.Fatalf("%+v", loaded.Proxies[1])
	}
}

func TestLocalSOCKSPortValidation(t *testing.T) {
	const link = "vless://b7e2c1a0-4f3a-4c2b-9a11-111111111111@203.0.113.10:443?encryption=none&type=tcp&security=none"
	base := func() *Config {
		cfg := Default()
		cfg.Proxies = []Proxy{{
			Name: "aeza", Type: "vless", Address: "203.0.113.10:443", SOCKSPort: 10808, Link: link,
		}}
		return cfg
	}
	cfg := base()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "c.json")
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Proxies[0].SOCKSPort != 10808 || loaded.Proxies[0].Local != "" {
		t.Fatalf("%+v", loaded.Proxies[0])
	}
	dup := base()
	dup.Proxies = append(dup.Proxies, Proxy{
		Name: "b", Type: "vless", Address: "203.0.113.11:443", SOCKSPort: 10808, Link: link,
	})
	if err := dup.Validate(); err == nil || !strings.Contains(err.Error(), "10808") {
		t.Fatal(err)
	}
	bad := base()
	bad.Proxies[0].SOCKSPort = 34010
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "приёмником") {
		t.Fatal(err)
	}
	old := Default()
	old.Proxies = []Proxy{{Name: "local", Type: "socks5", Address: "127.0.0.1:1080"}}
	if err := old.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestPathFromArgs(t *testing.T) {
	if got := PathFromArgs([]string{"run", "-config", `D:\a.json`}); got != `D:\a.json` {
		t.Fatal(got)
	}
	if got := PathFromArgs([]string{"--config=./ash.json"}); got != "./ash.json" {
		t.Fatal(got)
	}
	if got := PathFromArgs(nil); got == "" {
		t.Fatal("empty default path")
	}
}

func TestDolphinFieldsSurviveRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	body := []byte(`{
  "version": 1,
  "dolphin": {"apiRoute": "auto", "apiProxy": "aeza"},
  "proxies": [{"name": "local", "type": "socks5", "address": "127.0.0.1:1080"}],
  "rules": []
}`)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Proxies[0].Name != "local" || cfg.Extra["dolphin"] == nil {
		t.Fatalf("load %+v extra %s", cfg.Proxies, cfg.Extra["dolphin"])
	}
	on := true
	cfg.Rules = []Rule{{Enabled: &on, Process: "curl.exe", Action: "direct"}}
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"apiRoute"`)) || !bytes.Contains(raw, []byte("curl.exe")) {
		t.Fatalf("round trip dropped fields: %s", raw)
	}
	again, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if again.Extra["dolphin"] == nil || len(again.Rules) != 1 {
		t.Fatalf("reload extra %s rules %d", again.Extra["dolphin"], len(again.Rules))
	}
}

func TestDNSServerMustBeIP(t *testing.T) {
	cfg := Default()
	cfg.DNS.Servers = []string{"dns.google:53"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("older files with a host name must still load: %v", err)
	}
	if err := cfg.CheckDNSServers(); err == nil {
		t.Fatal("host name accepted as dns server")
	}
	cfg.DNS.Servers = []string{"[2606:4700::1111]:53", "1.1.1.1:53"}
	if err := cfg.CheckDNSServers(); err != nil {
		t.Fatal(err)
	}
}

func TestGroupValidation(t *testing.T) {
	base := func() *Config {
		c := Default()
		c.Proxies = []Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080"}}
		c.Groups = []Group{{Name: "Игры", Action: "proxy", Proxy: "p"}}
		c.Rules = []Rule{{Process: "steam.exe", Action: "direct", Group: "Игры"}}
		return c
	}
	if err := base().Validate(); err != nil {
		t.Fatal(err)
	}
	c := base()
	c.Rules[0].Group = "Нет"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "unknown group") {
		t.Fatalf("unknown group: %v", err)
	}
	c = base()
	c.Groups = append(c.Groups, Group{Name: "Игры", Action: "direct"})
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "duplicate group") {
		t.Fatalf("duplicate: %v", err)
	}
	c = base()
	c.Groups[0].Proxy = "gone"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "unknown proxy") {
		t.Fatalf("group proxy: %v", err)
	}
}

func TestMaskMatchingEverythingRejected(t *testing.T) {
	for _, p := range []string{"*", "*.exe", `*\*.exe`, "?*", `C:\*`, `D:\*.exe`, `?:\*`, `c:/*.exe`} {
		c := Default()
		c.Rules = []Rule{{Process: p, Action: "direct"}}
		if err := c.Validate(); err == nil {
			t.Fatalf("process %q accepted", p)
		}
		c2 := Default()
		c2.Rules = []Rule{{Process: "app.exe", Action: "direct", Companions: []string{p}}}
		if err := c2.Validate(); err == nil {
			t.Fatalf("companion %q accepted", p)
		}
	}
	for _, bad := range []string{"svchost", "svchost.exe", `C:\Windows\System32\svchost.exe`, "  ", `""`} {
		c := Default()
		c.Rules = []Rule{{Process: "app.exe", Action: "direct", Companions: []string{bad}}}
		if err := c.Validate(); err == nil {
			t.Fatalf("companion %q accepted", bad)
		}
	}
	c := Default()
	c.Rules = []Rule{{Process: `*\Discord\*.exe`, Action: "direct", Companions: []string{`C:\Apps\Helper\helper-*.exe`}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestProxyNames(t *testing.T) {
	for _, name := range []string{"aeza", "Швеция 1", "Sweden-1.vless", "Узел_2", "我的服务器"} {
		if !validName(name) {
			t.Errorf("%q rejected", name)
		}
	}
	for _, name := range []string{"", " lead", "trail ", "-dash", "a/b", "a:b", `quo"te`, "tab\tname", strings.Repeat("я", 65)} {
		if validName(name) {
			t.Errorf("%q accepted", name)
		}
	}
	// Every name the link parser suggests must be a valid name.
	for _, frag := range []string{"🇸🇪 Швеция-1 (VLESS)", "aeza se", "  _node_ ", "a+b/c", strings.Repeat("я", 100)} {
		if s := vless.SuggestName(frag); s != "" && !validName(s) {
			t.Errorf("SuggestName(%q) = %q is not a valid name", frag, s)
		}
	}
}

func TestRelayMustBeLoopback(t *testing.T) {
	for _, tc := range []struct {
		tcp4, tcp6 string
		ok         bool
	}{
		{"127.0.0.1:34010", "[::1]:34010", true},
		{"127.0.0.2:34010", "[::1]:34010", true},
		{"0.0.0.0:34010", "[::1]:34010", false},
		{"192.168.1.10:34010", "[::1]:34010", false},
		{"127.0.0.1:34010", "[::]:34010", false},
		{"[::1]:34010", "[::1]:34010", false},
		{"localhost:34010", "[::1]:34010", false},
	} {
		c := Default()
		c.Relay.TCP4, c.Relay.TCP6 = tc.tcp4, tc.tcp6
		if err := c.Validate(); (err == nil) != tc.ok {
			t.Errorf("relay %s %s: err=%v", tc.tcp4, tc.tcp6, err)
		}
	}
}

// A 0.9.1 file always wrote includeSystemResolver, false by default. It
// must not keep system lookups out of the tunnel, and a leftover proxy
// name kept for a deleted proxy means the automatic choice.
func TestOldSystemResolverFieldsLoad(t *testing.T) {
	raw := []byte(`{
		"version": 1,
		"dns": {"mode": "proxy", "servers": ["1.1.1.1:53"], "includeSystemResolver": false, "systemResolverProxy": "gone"},
		"proxies": [{"name": "h", "type": "socks5", "address": "127.0.0.1:1080"}],
		"rules": []
	}`)
	path := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.DNS.SystemTunnel() {
		t.Fatal("system lookups must go through the tunnel by default")
	}
	if cfg.DNS.SystemResolverProxy != "" {
		t.Fatalf("stale proxy name kept: %q", cfg.DNS.SystemResolverProxy)
	}
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	saved, _ := os.ReadFile(path)
	if strings.Contains(string(saved), "includeSystemResolver") {
		t.Fatal("the old field is written back")
	}
}

// .ru, .рф and .su are ordinary entries of the starter list. Names are
// kept as typed and matched in DNS spelling.
func TestBypassDomainsAreTheListInDNSSpelling(t *testing.T) {
	c := Default()
	if got := strings.Join(c.DirectDomains[:3], ","); got != "ru,рф,su" {
		t.Fatalf("starter list begins with %s", got)
	}
	c.DirectDomains = []string{"example.org", "госуслуги.рф", "рф"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.BypassDomains(), ","); got != "example.org,xn--c1aapkosapc.xn--p1ai,xn--p1ai" {
		t.Fatalf("BypassDomains = %s", got)
	}
	c.DirectDomains = []string{}
	if got := c.BypassDomains(); len(got) != 0 {
		t.Fatalf("an empty list bypasses %v", got)
	}
}

func TestDirectDomainValidation(t *testing.T) {
	for _, d := range []string{"ru", "su", "рф", "gosuslugi.ru", "госуслуги.рф", "xn--c1aapkosapc.xn--p1ai", "a-b.example.com"} {
		if !validDomain(d) {
			t.Errorf("%q rejected", d)
		}
	}
	for _, d := range []string{"", ".", "a..b", "-a.ru", "a-.ru", "a_b.ru", "Gosuslugi.ru", "ГОСУСЛУГИ.РФ", "a b.ru", "vk.com/feed", "ru.", strings.Repeat("a", 64) + ".ru"} {
		if validDomain(d) {
			t.Errorf("%q accepted", d)
		}
	}
}

// A file from before 0.9.3 had the zones always direct and the window
// saved Cyrillic names as xn--. Once upgraded, deleting a zone sticks and
// an empty list stays empty.
func TestDirectDomainsUpgradeOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json")
	write := func(raw string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	load := func() *Config {
		t.Helper()
		c, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	write(`{"version": 1, "directDomains": ["vk.com", "xn--c1aapkosapc.xn--p1ai", "su"]}`)
	c := load()
	if got := strings.Join(c.DirectDomains, ","); got != "ru,рф,vk.com,госуслуги.рф,su" {
		t.Fatalf("upgraded list %s", got)
	}
	if c.Revision != currentRevision {
		t.Fatalf("revision %d", c.Revision)
	}
	c.DirectDomains = []string{"vk.com"}
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(load().DirectDomains, ","); got != "vk.com" {
		t.Fatalf("deleted zones came back: %s", got)
	}

	write(`{"version": 1, "directDomains": []}`)
	if got := strings.Join(load().DirectDomains, ","); got != "ru,рф,su" {
		t.Fatalf("an old empty list keeps the zones direct: got %s", got)
	}
	write(`{"version": 1, "revision": 1, "directDomains": []}`)
	c = load()
	if c.DirectDomains == nil || len(c.DirectDomains) != 0 {
		t.Fatalf("an empty list did not stay empty: %#v", c.DirectDomains)
	}
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	if got := load().DirectDomains; got == nil || len(got) != 0 {
		t.Fatalf("an empty list did not survive a save: %#v", got)
	}
	write(`{"version": 1}`)
	if got := load().DirectDomains; len(got) != len(DefaultDirectDomains) {
		t.Fatalf("no list in the file: %v", got)
	}
}

// A missing ruProtection flag means on, both for the tunnel and for the
// published SOCKS5/HTTP port, including on a nil config.
func TestRUProtectionDefaults(t *testing.T) {
	c := Default()
	if !c.RUProtectionEnabled() {
		t.Fatal("RUProtectionEnabled() = false by default, want true")
	}
	if !c.RUProtectPublishedEnabled() {
		t.Fatal("RUProtectPublishedEnabled() = false by default, want true")
	}
	var nilCfg *Config
	if !nilCfg.RUProtectionEnabled() || !nilCfg.RUProtectPublishedEnabled() {
		t.Fatal("nil config must treat RU protection as on")
	}

	// README-style file that omits the keys.
	path := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(path, []byte(`{"version": 1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.RUProtectionEnabled() || !loaded.RUProtectPublishedEnabled() {
		t.Fatal("omitted flags must load as on")
	}
}

func TestRUProtectionExplicitFalseRoundTrip(t *testing.T) {
	off := false
	c := Default()
	c.RUProtection = &off
	c.RUProtectPublished = &off
	if c.RUProtectionEnabled() {
		t.Fatal("RUProtectionEnabled() = true for explicit false")
	}
	if c.RUProtectPublishedEnabled() {
		t.Fatal("RUProtectPublishedEnabled() = true for explicit false")
	}

	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte(`"ruProtection":false`)) {
		t.Fatalf("explicit false not marshaled: %s", data)
	}
	var decoded Config
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.RUProtection == nil || *decoded.RUProtection {
		t.Fatalf("ruProtection did not round-trip through JSON: %#v", decoded.RUProtection)
	}
	if decoded.RUProtectPublished == nil || *decoded.RUProtectPublished {
		t.Fatalf("ruProtectPublished did not round-trip through JSON: %#v", decoded.RUProtectPublished)
	}

	path := filepath.Join(t.TempDir(), "c.json")
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.RUProtectionEnabled() || loaded.RUProtectPublishedEnabled() {
		t.Fatal("explicit false did not survive Save/Load")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"ruProtection": false`)) {
		t.Fatalf("saved file lost explicit false: %s", raw)
	}
}

func TestEffectiveBypassDomains(t *testing.T) {
	has := func(list []string, want string) bool {
		for _, d := range list {
			if d == want {
				return true
			}
		}
		return false
	}

	c := Default()
	c.DirectDomains = []string{}
	if !c.RUProtectionEnabled() {
		t.Fatal("RU protection off by default")
	}
	eff := c.EffectiveBypassDomains()
	for _, want := range []string{"ru", "xn--p1ai", "su", "yandex.com", "vk.com", "ozon.com"} {
		if !has(eff, want) {
			t.Errorf("EffectiveBypassDomains() missing built-in %q", want)
		}
	}
	if n := countValue(eff, "ru"); n != 1 {
		t.Errorf("EffectiveBypassDomains() has %d copies of ru, want 1", n)
	}

	off := false
	c.RUProtection = &off
	if got := c.EffectiveBypassDomains(); len(got) != 0 {
		t.Fatalf("with RU protection off and no DirectDomains, got %v", got)
	}

	// An exact-match exclusion hides that domain while a broader zone stays.
	c = Default()
	c.RUProtection = nil
	c.DirectDomains = []string{"example.ru", "su"}
	c.RUBypassExclude = []string{"example.ru"}
	eff = c.EffectiveBypassDomains()
	if has(eff, "example.ru") {
		t.Error("excluded example.ru is still in EffectiveBypassDomains()")
	}
	if !has(eff, "ru") || !has(eff, "su") {
		t.Errorf("broader zones lost when example.ru excluded: %v", eff)
	}
	if got := c.ExcludedBypassDomains(); len(got) != 1 || got[0] != "example.ru" {
		t.Errorf("ExcludedBypassDomains() = %v, want [example.ru]", got)
	}
}

func countValue(list []string, want string) int {
	n := 0
	for _, v := range list {
		if v == want {
			n++
		}
	}
	return n
}

func TestRUBypassExcludeValidation(t *testing.T) {
	good := []string{
		"example.ru",
		"госуслуги.рф",
		"77.88.8.8",
		"2a02:6b8::1",
		"77.88.8.0/24",
	}
	c := Default()
	c.RUBypassExclude = good
	if err := c.Validate(); err != nil {
		t.Fatalf("valid exclusions rejected: %v", err)
	}

	for _, bad := range []string{"not a domain", "ftp://example.ru", "", "example.ru:443"} {
		c := Default()
		c.RUBypassExclude = []string{bad}
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), "ruBypassExclude") {
			t.Errorf("ruBypassExclude %q: err = %v, want ruBypassExclude error", bad, err)
		}
	}
}

func TestRUBypassExcludeHelpers(t *testing.T) {
	c := Default()
	c.RUBypassExclude = []string{"example.ru", "77.88.8.0/24", "2a02:6b8::1"}
	if got := c.ExcludedBypassDomains(); len(got) != 1 || got[0] != "example.ru" {
		t.Fatalf("ExcludedBypassDomains() = %v", got)
	}
	prefixes := c.ExcludedBypassPrefixes()
	want := []netip.Prefix{
		netip.MustParsePrefix("77.88.8.0/24"),
		netip.MustParsePrefix("2a02:6b8::1/128"),
	}
	if len(prefixes) != len(want) {
		t.Fatalf("ExcludedBypassPrefixes() = %v, want %v", prefixes, want)
	}
	for i := range want {
		if prefixes[i] != want[i] {
			t.Fatalf("ExcludedBypassPrefixes()[%d] = %v, want %v", i, prefixes[i], want[i])
		}
	}
}

func TestBootstrapURLs(t *testing.T) {
	c := Default()
	c.DNS.Bootstrap = []string{"https://1.1.1.1/dns-query", "http://127.0.0.1:8053/dns-query", "https://[2606:4700:4700::1111]/dns-query"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestRuleCompanionsJSON(t *testing.T) {
	// An empty list leaves the key out entirely.
	data, err := json.Marshal(Rule{Process: "a.exe", Action: "direct"})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("companions")) {
		t.Fatalf("empty companions written: %s", data)
	}

	raw := []byte(`{"process": "dnplayer.exe", "action": "direct", "companions": ["Ld9BoxHeadless.exe", "C:\\VM\\Service\\svc.exe"]}`)
	var r Rule
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Companions) != 2 || r.Companions[0] != "Ld9BoxHeadless.exe" || r.Companions[1] != `C:\VM\Service\svc.exe` {
		t.Fatalf("companions: %#v", r.Companions)
	}
	data, err = json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var again Rule
	if err := json.Unmarshal(data, &again); err != nil {
		t.Fatal(err)
	}
	if strings.Join(again.Companions, ",") != strings.Join(r.Companions, ",") {
		t.Fatalf("round trip: %#v", again.Companions)
	}
}

func TestRuleCompanionsDeepCopy(t *testing.T) {
	cfg := &Config{Rules: []Rule{{
		Process: "a.exe", Action: "direct",
		Companions: []string{"b.exe", "c.exe"},
	}}}
	cp := deepCopy(cfg)
	cfg.Rules[0].Companions[0] = "changed"
	if cp.Rules[0].Companions[0] != "b.exe" {
		t.Fatalf("deepCopy shares the companions slice: %#v", cp.Rules[0].Companions)
	}
	// EffectiveRules must not hand the engine a slice that config edits mutate.
	eff := cfg.EffectiveRules()
	cfg.Rules[0].Companions[1] = "changed too"
	if eff[0].Companions[1] != "c.exe" {
		t.Fatalf("EffectiveRules shares the companions slice: %#v", eff[0].Companions)
	}
	if len(eff[0].Companions) != 2 {
		t.Fatalf("EffectiveRules lost companions: %#v", eff[0].Companions)
	}
}

func TestRuleCompanionsSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	cfg := Default()
	cfg.Rules = []Rule{{
		Process:    `C:\LDPlayer\dnplayer.exe`,
		Action:     "direct",
		Companions: []string{`C:\Program Files\ldplayer9box\Ld9BoxHeadless.exe`, "helper.exe"},
	}}
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Rules) != 1 || strings.Join(got.Rules[0].Companions, ",") != strings.Join(cfg.Rules[0].Companions, ",") {
		t.Fatalf("loaded companions = %#v, want %#v", got.Rules, cfg.Rules[0].Companions)
	}
}

func TestRuleExcludeCompanionsJSON(t *testing.T) {
	// An empty list leaves the key out entirely.
	data, err := json.Marshal(Rule{Process: "a.exe", Action: "direct"})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("exclude_companions")) {
		t.Fatalf("empty exclude companions written: %s", data)
	}

	raw := []byte(`{"process": "dnplayer.exe", "action": "direct", "exclude_companions": ["chrome.exe", "C:\\VM\\Service\\svc.exe"]}`)
	var r Rule
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if len(r.ExcludeCompanions) != 2 || r.ExcludeCompanions[0] != "chrome.exe" || r.ExcludeCompanions[1] != `C:\VM\Service\svc.exe` {
		t.Fatalf("exclude companions: %#v", r.ExcludeCompanions)
	}
	data, err = json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var again Rule
	if err := json.Unmarshal(data, &again); err != nil {
		t.Fatal(err)
	}
	if strings.Join(again.ExcludeCompanions, ",") != strings.Join(r.ExcludeCompanions, ",") {
		t.Fatalf("round trip: %#v", again.ExcludeCompanions)
	}
}

func TestRuleExcludeCompanionsDeepCopy(t *testing.T) {
	cfg := &Config{Rules: []Rule{{
		Process: "a.exe", Action: "direct",
		ExcludeCompanions: []string{"b.exe", "c.exe"},
	}}}
	cp := deepCopy(cfg)
	cfg.Rules[0].ExcludeCompanions[0] = "changed"
	if cp.Rules[0].ExcludeCompanions[0] != "b.exe" {
		t.Fatalf("deepCopy shares the exclude companions slice: %#v", cp.Rules[0].ExcludeCompanions)
	}
	// EffectiveRules must not hand the engine a slice that config edits mutate.
	eff := cfg.EffectiveRules()
	cfg.Rules[0].ExcludeCompanions[1] = "changed too"
	if eff[0].ExcludeCompanions[1] != "c.exe" {
		t.Fatalf("EffectiveRules shares the exclude companions slice: %#v", eff[0].ExcludeCompanions)
	}
	if len(eff[0].ExcludeCompanions) != 2 {
		t.Fatalf("EffectiveRules lost exclude companions: %#v", eff[0].ExcludeCompanions)
	}
}

// EffectiveRules keeps one entry per configured rule, in the configured
// order: rules.Decision.RuleIndex indexes this slice. Matching is by
// specificity now, so duplicate rules are kept as written.
func TestEffectiveRulesKeepOrderAndDuplicates(t *testing.T) {
	off := false
	cfg := &Config{
		KillSwitch: true,
		Rules: []Rule{
			{Process: "b.exe", Action: "proxy", Proxy: "v"},
			{Process: "a.exe", Action: "direct"},
			{Process: "b.exe", Action: "proxy", Proxy: "v", Enabled: &off},
			{Process: "b.exe", Action: "proxy", Proxy: "v"},
		},
	}
	eff := cfg.EffectiveRules()
	if len(eff) != len(cfg.Rules) {
		t.Fatalf("EffectiveRules returned %d rules, want %d", len(eff), len(cfg.Rules))
	}
	for i, want := range []string{"b.exe", "a.exe", "b.exe", "b.exe"} {
		if eff[i].Process != want {
			t.Fatalf("EffectiveRules[%d].Process = %q, want %q", i, eff[i].Process, want)
		}
	}
	if !eff[0].IsEnabled() || eff[2].IsEnabled() || !eff[3].IsEnabled() {
		t.Fatalf("EffectiveRules changed the switches: %+v", eff)
	}
}

func sealedMachinePrefix() string {
	if runtime.GOOS == "windows" {
		return "dpapi-lm:"
	}
	return "plain-lm:"
}

func TestSecretsEncryptedAtRestRoundTrip(t *testing.T) {
	const (
		socksPass = "SocksSecretPass!42"
		localPass = "LocalBridgeSecret!99"
		uuid      = "b7e2c1a0-4f3a-4c2b-9a11-111111111111"
		pbk       = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
		sid       = "ab12cd34"
		link      = "vless://" + uuid + "@203.0.113.10:443?encryption=none&security=reality&type=xhttp&path=%2Fxhttp&mode=auto&sni=www.microsoft.com&fp=chrome&pbk=" + pbk + "&sid=" + sid + "#aeza-se"
	)

	cfg := Default()
	cfg.Proxies = []Proxy{
		{
			Name:     "socks",
			Type:     "socks5",
			Address:  "203.0.113.20:1080",
			Username: "u1",
			Password: socksPass,
		},
		{
			Name:      "aeza",
			Type:      "vless",
			Address:   "203.0.113.10:443",
			Link:      link,
			LocalUser: "locu",
			LocalPass: localPass,
			VLESS: &vless.Params{
				UUID:        uuid,
				Network:     "xhttp",
				Security:    "reality",
				SNI:         "www.microsoft.com",
				Fingerprint: "chrome",
				PublicKey:   pbk,
				ShortID:     sid,
				Path:        "/xhttp",
				Mode:        "auto",
			},
		},
	}

	path := filepath.Join(t.TempDir(), "config.json")
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}

	// Caller's cfg must never be mutated by Save.
	if cfg.Proxies[0].Password != socksPass ||
		cfg.Proxies[1].LocalPass != localPass ||
		cfg.Proxies[1].Link != link ||
		cfg.Proxies[1].VLESS.UUID != uuid ||
		cfg.Proxies[1].VLESS.PublicKey != pbk ||
		cfg.Proxies[1].VLESS.ShortID != sid {
		t.Fatalf("Save mutated caller cfg: %+v", cfg.Proxies)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rawStr := string(raw)
	for _, plain := range []string{socksPass, localPass, link, uuid, pbk, sid} {
		if strings.Contains(rawStr, plain) {
			t.Errorf("plaintext secret %q found on disk:\n%s", plain, rawStr)
		}
	}

	var diskCfg Config
	if err := json.Unmarshal(raw, &diskCfg); err != nil {
		t.Fatal(err)
	}
	wantPfx := sealedMachinePrefix()
	for _, field := range []string{
		diskCfg.Proxies[0].Password,
		diskCfg.Proxies[1].LocalPass,
		diskCfg.Proxies[1].Link,
		diskCfg.Proxies[1].VLESS.UUID,
		diskCfg.Proxies[1].VLESS.PublicKey,
		diskCfg.Proxies[1].VLESS.ShortID,
	} {
		if !strings.HasPrefix(field, wantPfx) {
			t.Errorf("on-disk field %q does not start with %q", field, wantPfx)
		}
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Proxies[0].Password != socksPass {
		t.Errorf("Password = %q, want %q", loaded.Proxies[0].Password, socksPass)
	}
	if loaded.Proxies[1].LocalPass != localPass {
		t.Errorf("LocalPass = %q, want %q", loaded.Proxies[1].LocalPass, localPass)
	}
	if loaded.Proxies[1].Link != link {
		t.Errorf("Link = %q, want %q", loaded.Proxies[1].Link, link)
	}
	if loaded.Proxies[1].VLESS.UUID != uuid ||
		loaded.Proxies[1].VLESS.PublicKey != pbk ||
		loaded.Proxies[1].VLESS.ShortID != sid {
		t.Errorf("VLESS secrets mismatch: %+v", loaded.Proxies[1].VLESS)
	}
}

func TestLegacyPlaintextConfigMigration(t *testing.T) {
	const (
		socksPass = "LegacyPlainPass1"
		localPass = "LegacyLocalPass2"
		uuid      = "b7e2c1a0-4f3a-4c2b-9a11-111111111111"
		pbk       = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
		sid       = "cafe"
		link      = "vless://" + uuid + "@203.0.113.10:443?encryption=none&security=reality&type=xhttp&path=%2Fx&mode=auto&sni=example.com&fp=chrome&pbk=" + pbk + "&sid=" + sid
	)
	legacySub, err := secret.Seal([]byte(`{"url":"https://sub.example.com/sub/tok","links":["` + link + `"]}`))
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{
		"version": 1,
		"proxies": [
			{"name": "s", "type": "socks5", "address": "203.0.113.1:1080", "username": "u", "password": "` + socksPass + `"},
			{"name": "v", "type": "vless", "address": "203.0.113.10:443", "link": "` + link + `", "localUser": "lu", "localPass": "` + localPass + `", "vless": {"uuid": "` + uuid + `", "network": "xhttp", "security": "reality", "sni": "example.com", "fp": "chrome", "pbk": "` + pbk + `", "sid": "` + sid + `", "path": "/x", "mode": "auto"}},
			{"name": "sub", "type": "vless", "address": "", "subscription": {"sealed": "` + legacySub + `", "count": 1}}
		],
		"rules": []
	}`)

	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Load must accept plaintext transparently without mutating the file on disk.
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Proxies[0].Password != socksPass ||
		cfg.Proxies[1].LocalPass != localPass ||
		cfg.Proxies[1].VLESS.UUID != uuid ||
		cfg.Proxies[1].VLESS.PublicKey != pbk ||
		cfg.Proxies[1].VLESS.ShortID != sid {
		t.Fatalf("legacy plaintext not preserved in memory: %+v", cfg.Proxies)
	}
	afterLoad, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterLoad, raw) {
		t.Fatal("Load mutated legacy config.json on disk")
	}

	// First Save encrypts all secret fields and upgrades legacy subscription blob.
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	savedRaw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, plain := range []string{socksPass, localPass, link, uuid, pbk, sid} {
		if strings.Contains(string(savedRaw), plain) {
			t.Errorf("plaintext %q survived Save:\n%s", plain, savedRaw)
		}
	}
	var diskCfg Config
	if err := json.Unmarshal(savedRaw, &diskCfg); err != nil {
		t.Fatal(err)
	}
	if diskCfg.Proxies[2].Sub.Sealed != legacySub {
		t.Errorf("user-scoped subscription should stay preserved across Save: got %q", diskCfg.Proxies[2].Sub.Sealed)
	}
	openedSub, err := secret.Open(diskCfg.Proxies[2].Sub.Sealed)
	if err != nil || !strings.Contains(string(openedSub), "https://sub.example.com/sub/tok") {
		t.Fatalf("subscription corrupted: %q %v", openedSub, err)
	}
}

func TestLoadFailsOnCorruptSealedField(t *testing.T) {
	raw := []byte(`{
		"version": 1,
		"proxies": [
			{"name": "s", "type": "socks5", "address": "127.0.0.1:1080", "password": "dpapi-lm:not-valid-base64!!!"}
		],
		"rules": []
	}`)
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load succeeded on corrupt sealed password")
	}
}

func TestSaveAndValidateRejectMaskedSecret(t *testing.T) {
	const validUUID = "b7e2c1a0-4f3a-4c2b-9a11-111111111111"
	const validLink = "vless://" + validUUID + "@203.0.113.10:443?encryption=none&type=tcp&security=none"

	cases := []struct {
		name  string
		proxy Proxy
	}{
		{"password", Proxy{Name: "p", Type: "socks5", Address: "127.0.0.1:1080", Password: MaskedSecret}},
		{"localPass", Proxy{Name: "p", Type: "vless", Address: "203.0.113.10:443", Link: validLink, LocalUser: "u", LocalPass: MaskedSecret}},
		{"link", Proxy{Name: "p", Type: "vless", Address: "203.0.113.10:443", Link: MaskedSecret, VLESS: &vless.Params{UUID: validUUID, Network: "tcp", Security: "none"}}},
		{"vless.uuid", Proxy{Name: "p", Type: "vless", Address: "203.0.113.10:443", VLESS: &vless.Params{UUID: MaskedSecret, Network: "tcp", Security: "none"}}},
		{"vless.pbk", Proxy{Name: "p", Type: "vless", Address: "203.0.113.10:443", VLESS: &vless.Params{UUID: validUUID, Network: "xhttp", Security: "reality", SNI: "example.com", PublicKey: MaskedSecret}}},
		{"vless.sid", Proxy{Name: "p", Type: "vless", Address: "203.0.113.10:443", VLESS: &vless.Params{UUID: validUUID, Network: "xhttp", Security: "reality", SNI: "example.com", PublicKey: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", ShortID: MaskedSecret}}},
		{"sub.sealed", Proxy{Name: "p", Type: "vless", Sub: &Subscription{Sealed: MaskedSecret, Count: 1}}},
	}

	path := filepath.Join(t.TempDir(), "config.json")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			cfg.Proxies = []Proxy{tc.proxy}
			if err := cfg.Validate(); err == nil {
				t.Fatalf("Validate accepted MaskedSecret in %s", tc.name)
			}
			if err := Save(path, cfg); err == nil {
				t.Fatalf("Save accepted MaskedSecret in %s", tc.name)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("Save wrote file despite MaskedSecret in %s", tc.name)
			}
		})
	}
}

func TestUIThemeLightNormalizesToDark(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"version": 1, "ui": {"theme": "light"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load legacy light theme failed: %v", err)
	}
	if cfg.UI.Theme != "dark" {
		t.Fatalf("UI.Theme = %q, want %q", cfg.UI.Theme, "dark")
	}
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"light"`) {
		t.Fatalf("saved config still contains light theme:\n%s", raw)
	}
}

func TestDeepCopyHelper(t *testing.T) {
	if DeepCopy(nil) != nil {
		t.Fatal("DeepCopy(nil) != nil")
	}
	orig := Default()
	orig.Proxies = []Proxy{{Name: "p", Type: "socks5", Address: "127.0.0.1:1080", Password: "sec"}}
	cp := DeepCopy(orig)
	cp.Proxies[0].Password = "changed"
	if orig.Proxies[0].Password != "sec" {
		t.Fatal("DeepCopy mutated original")
	}
}

func TestGlobalProxyValidation(t *testing.T) {
	c := Default()
	if c.GlobalProxy != "" {
		t.Fatal("old config must use selected apps")
	}
	c.GlobalProxy = "missing"
	if c.Validate() == nil {
		t.Fatal("missing proxy accepted")
	}
	c.Proxies = []Proxy{{Name: "missing", Type: "http", Address: "127.0.0.1:8080"}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var got Config
	if err := json.Unmarshal(b, &got); err != nil || got.GlobalProxy != c.GlobalProxy {
		t.Fatal("global route not preserved", err)
	}
}
