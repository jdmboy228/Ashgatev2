package logging

import (
	"context"
	"encoding/json"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMaskServerAddr(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"127.0.0.1:34010", "127.0.0.1:34010"},
		{"[::1]:34010", "[::1]:34010"},
		{"localhost:8080", "localhost:8080"},
		{"10.1.2.3:1080", "10.1.2.3:1080"},
		{"172.16.5.9:8080", "172.16.5.9:8080"},
		{"192.168.1.5", "192.168.1.5"},
		{"203.0.113.10:443", "203.0.*.*:443"},
		{"203.0.113.10", "203.0.*.*"},
		{"[2001:db8:85a3::8a2e:370:7334]:443", "[2001:db8:*:*]:443"},
		{"vpn-node1.example.com:443", "v***.example.com:443"},
		{"myvps.ru:443", "m***.ru:443"},
		{"myhost:443", "m***:443"},
		{"example.com", "e***.com"},
		// maskLabel's degenerate "***" for U+FFFD is a mask shape of its own.
		{"�.example.com:443", "***.example.com:443"},
		{"�:443", "***:443"},
	}
	for _, c := range cases {
		if got := MaskServerAddr(c.in); got != c.want {
			t.Errorf("MaskServerAddr(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestSanitizeTextProxyLinks(t *testing.T) {
	links := []string{
		"vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=xhttp&security=reality&pbk=PkBValue123&sid=ab12#My%20Node",
		"vmess://eyJhZGQiOiIyMDMuMC4xMTMuMTAifQ==",
		"trojan://Mypassword123@203.0.113.10:443#Trojan",
		"ss://YWVzLTI1Ni1nY206c2VjcmV0@203.0.113.10:8388#SS",
		"ssr://c2VjcmV0LXNzci1ibG9i",
		"hysteria2://hy2secret@203.0.113.10:443/?sni=x",
		"hy2://hy2secret2@203.0.113.10:443",
		"tuic://tuicsecrettoken@203.0.113.10:443",
	}
	for _, link := range links {
		got := SanitizeText("dialing " + link + " now")
		if !strings.Contains(got, RedactedProxyLink) {
			t.Errorf("SanitizeText(%q) did not mark the link: %q", link, got)
		}
		if !strings.HasPrefix(got, "dialing ") || !strings.HasSuffix(got, " now") {
			t.Errorf("SanitizeText(%q) damaged surrounding text: %q", link, got)
		}
	}
	got := SanitizeText(links[0])
	for _, secret := range []string{"11111111-2222-3333-4444-555555555555", "PkBValue123", "ab12"} {
		if strings.Contains(got, secret) {
			t.Errorf("secret %q survived: %q", secret, got)
		}
	}
}

func TestSanitizeTextURLs(t *testing.T) {
	sub := "https://sub.example.com:8443/sub/superSecretToken123?format=base64"
	got := SanitizeText("fetch " + sub)
	if strings.Contains(got, "superSecretToken123") {
		t.Fatalf("subscription token survived: %q", got)
	}
	if want := "https://s***.example.com:8443/[REDACTED_SUB_URL]"; !strings.Contains(got, want) {
		t.Errorf("got %q, want it to contain %q", got, want)
	}

	creds := "socks5://myuser:mypass123@203.0.113.10:1080"
	got = SanitizeText(creds)
	if strings.Contains(got, "myuser") || strings.Contains(got, "mypass123") {
		t.Fatalf("credentials survived: %q", got)
	}
	if want := "socks5://[REDACTED]@203.0.*.*:1080"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}

	// A secret query parameter on a non-subscription path is redacted and the
	// host masked, while safe parameters stay readable.
	got = SanitizeText("https://api.example.com/v1/data?token=abc123&format=json")
	if strings.Contains(got, "abc123") {
		t.Fatalf("token survived: %q", got)
	}
	if !strings.Contains(got, "a***.example.com") || !strings.Contains(got, "format=json") {
		t.Errorf("unexpected masked URL: %q", got)
	}

	// Ordinary links are untouched, including a path that merely starts with
	// "sub" (only /sub/ and /subscription/ are subscription paths).
	for _, safe := range []string{
		"see https://example.org/docs/page for details",
		"POST https://api.example.com/submit form",
	} {
		if got := SanitizeText(safe); got != safe {
			t.Errorf("safe URL changed: %q", got)
		}
	}

	// A subscription path under another prefix is still redacted.
	got = SanitizeText("https://panel.example.com/api/sub/secret-token-42")
	if strings.Contains(got, "secret-token-42") || !strings.Contains(got, RedactedSubURL) {
		t.Errorf("nested subscription path not redacted: %q", got)
	}
}

func TestSanitizeTextUUIDAndHeaders(t *testing.T) {
	uuid := "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
	got := SanitizeText("client " + uuid + " connected")
	if strings.Contains(strings.ToLower(got), strings.ToLower(uuid)) {
		t.Fatalf("UUID survived: %q", got)
	}
	if !strings.Contains(got, RedactedUUID) {
		t.Errorf("UUID not marked: %q", got)
	}

	headers := []struct{ in, secret string }{
		{"Authorization: Bearer abc.def.ghi", "abc.def.ghi"},
		{"Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"},
		{"Cookie: session=s3cr3tcookie; theme=dark", "s3cr3tcookie"},
		{"Set-Cookie: auth=zzz999; Path=/", "zzz999"},
		{"X-Ashgate-Token: tok-123456", "tok-123456"},
	}
	for _, h := range headers {
		got := SanitizeText(h.in)
		if strings.Contains(got, h.secret) {
			t.Errorf("SanitizeText(%q) leaked %q: %q", h.in, h.secret, got)
		}
		if !strings.Contains(got, Redacted) {
			t.Errorf("SanitizeText(%q) not redacted: %q", h.in, got)
		}
	}

	for _, blob := range []string{
		"dpapi:AQAAANCMnd8BFdERjHoAwE/Cl+sBAAAA",
		"dpapi-lm:AQAAANCMnd8BFdERjHoAwE/Cl+sBAAAA",
		"plain-lm:c2VjcmV0LXZhbHVl",
		"plain-lm:cA==",
		"plain:c2VjcmV0LXZhbHVl",
	} {
		got = SanitizeText("blob " + blob)
		payload := strings.SplitN(blob, ":", 2)[1]
		if strings.Contains(got, payload) {
			t.Errorf("sealed blob %q survived: %q", blob, got)
		}
		if !strings.Contains(got, Redacted) {
			t.Errorf("sealed blob %q not marked: %q", blob, got)
		}
	}
	if got := SanitizeText("masked •••••••• and password=••••••••"); strings.Contains(got, "••••••••") || !strings.Contains(got, Redacted) {
		t.Errorf("MaskedSecret sentinel leaked: %q", got)
	}
}

func TestSanitizeTextKeyValue(t *testing.T) {
	cases := []struct{ in, secret string }{
		{"password=hunter2", "hunter2"},
		{`{"password":"hunter2"}`, "hunter2"},
		{"pbk=KEYabc123", "KEYabc123"},
		{"sid=ab12cd", "ab12cd"},
		{"sealed=DPAPIblobXYZ==", "DPAPIblobXYZ"},
		{"publicKey=pubkeyvalue", "pubkeyvalue"},
		{"localPass=LocalSecret", "LocalSecret"},
		{"token=tok9988", "tok9988"},
		{"secret=s3cr3t", "s3cr3t"},
		{"password: spacedSecret", "spacedSecret"},
		{`"uuid":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"`, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"},
		{`{"pbk":"PkBSecret"}`, "PkBSecret"},
	}
	for _, c := range cases {
		got := SanitizeText(c.in)
		if strings.Contains(got, c.secret) {
			t.Errorf("SanitizeText(%q) leaked %q: %q", c.in, c.secret, got)
		}
		if !strings.Contains(got, Redacted) {
			t.Errorf("SanitizeText(%q) not redacted: %q", c.in, got)
		}
	}

	// JSON stays valid JSON after redaction.
	got := SanitizeText(`{"password":"hunter2","pbk":"PkBSecret","sid":"ab12"}`)
	var decoded map[string]any
	if err := json.Unmarshal([]byte(got), &decoded); err != nil {
		t.Fatalf("redacted JSON is invalid: %v (%q)", err, got)
	}
	if decoded["password"] != Redacted {
		t.Errorf("password = %v, want %s", decoded["password"], Redacted)
	}
}

func TestSanitizeTextLeavesSafeText(t *testing.T) {
	safe := []string{
		"connection established to relay 127.0.0.1:34010",
		`process C:\Program Files\Ashgate\ashgate.exe started`,
		"rule_key browser action proxy event connect",
		"dns query example.org resolved in 12ms",
		"tunnel active, 42 packets forwarded",
	}
	for _, s := range safe {
		if got := SanitizeText(s); got != s {
			t.Errorf("SanitizeText(%q) = %q, want unchanged", s, got)
		}
	}
}

func TestSanitizeTextRuntimeSecret(t *testing.T) {
	ClearRuntimeSecrets()
	defer ClearRuntimeSecrets()

	const token = "gui-token-9f3a2b7c"
	in := "request from " + token + " accepted"
	if got := SanitizeText(in); !strings.Contains(got, token) {
		t.Fatalf("token vanished before registration: %q", got)
	}
	RegisterRuntimeSecret(token)
	got := SanitizeText(in)
	if strings.Contains(got, token) {
		t.Fatalf("runtime secret survived: %q", got)
	}
	if !strings.Contains(got, Redacted) {
		t.Errorf("runtime secret not marked: %q", got)
	}

	if got := MaskKnownSecrets("dynamic token-abc-123 here", []string{"token-abc-123"}); strings.Contains(got, "token-abc-123") {
		t.Errorf("MaskKnownSecrets leaked: %q", got)
	}
}

func TestSanitizeTextRobust(t *testing.T) {
	invalid := string([]byte{0xff, 0xfe, 0x80}) + " password=zzzsecret"
	got := SanitizeText(invalid)
	if strings.Contains(got, "zzzsecret") {
		t.Errorf("invalid UTF-8 hid a secret: %q", got)
	}

	long := strings.Repeat("a", 1<<18) + " password=longsecret"
	got = SanitizeText(long)
	if strings.Contains(got, "longsecret") {
		t.Errorf("long input leaked a secret")
	}
}

func TestSanitizeValue(t *testing.T) {
	sensitive := []string{
		"password", "PASSWORD", "pass", "passwd", "pwd", "localPass", "localAuthPass",
		"pubPass", "secret", "token", "api_key", "access_token", "refreshToken",
		"public_key", "private_key", "publicKey", "pbk", "sid", "short_id", "spx",
		"sealed", "link", "subUrl", "uuid", "authorization", "cookie", "auth",
		"key", "credentials", "X-Ashgate-Token",
	}
	for _, key := range sensitive {
		if got := SanitizeValue(key, "value-123"); got != Redacted {
			t.Errorf("SanitizeValue(%q) = %v, want %s", key, got, Redacted)
		}
	}

	users := []string{"username", "user", "localUser", "localAuthUser", "pubUser"}
	for _, key := range users {
		if got := SanitizeValue(key, "bob"); got != Redacted {
			t.Errorf("SanitizeValue(%q) = %v, want %s", key, got, Redacted)
		}
		if got := SanitizeValue(key, ""); got != "" {
			t.Errorf("SanitizeValue(%q, empty) = %v, want empty", key, got)
		}
	}

	safe := map[string]string{
		"rule_key": "browser",
		"ruleKey":  "browser",
		"hotkey":   "ctrl+shift+a",
		"key_name": "primary",
		"process":  `C:\Program Files\App\app.exe`,
		"action":   "proxy",
		"event":    "connect",
		"network":  "xhttp",
	}
	for key, val := range safe {
		if got := SanitizeValue(key, val); got != val {
			t.Errorf("SanitizeValue(%q) = %v, want %q (safe)", key, got, val)
		}
	}

	if got := SanitizeValue("server", "203.0.113.10:443"); got != "203.0.*.*:443" {
		t.Errorf("server = %v", got)
	}
	if got := SanitizeValue("endpoint", "127.0.0.1:34010"); got != "127.0.0.1:34010" {
		t.Errorf("loopback endpoint = %v", got)
	}
	if got := SanitizeValue("address", "https://example.com/path"); got != "https://example.com/path" {
		t.Errorf("URL address = %v", got)
	}

	nested := map[string]any{
		"user":     "bob",
		"password": "hunter2",
		"count":    7,
		"inner": map[string]any{
			"token": "tok-1",
			"ok":    true,
		},
		"list": []any{
			map[string]any{"secret": "s3", "rule_key": "browser"},
		},
		"servers": []string{"1.1.1.1:53", "8.8.8.8:53"},
	}
	got := SanitizeValue("attrs", nested)
	m, ok := got.(map[string]any)
	if !ok {
		t.Fatalf("nested = %T, want map", got)
	}
	if m["user"] != Redacted || m["password"] != Redacted || m["count"] != 7 {
		t.Errorf("flat fields: %#v", m)
	}
	inner := m["inner"].(map[string]any)
	if inner["token"] != Redacted || inner["ok"] != true {
		t.Errorf("inner: %#v", inner)
	}
	list := m["list"].([]any)
	item := list[0].(map[string]any)
	if item["secret"] != Redacted || item["rule_key"] != "browser" {
		t.Errorf("list item: %#v", item)
	}
	if servers := m["servers"].([]string); servers[0] != "1.1.1.1:53" {
		t.Errorf("servers: %#v", servers)
	}

	// Primitive non-string values pass through untouched.
	if v := SanitizeValue("count", 42); v != 42 {
		t.Errorf("count = %v", v)
	}
	if v := SanitizeValue("ratio", 1.5); v != 1.5 {
		t.Errorf("ratio = %v", v)
	}
	if v := SanitizeValue("enabled", true); v != true {
		t.Errorf("enabled = %v", v)
	}
	if v := SanitizeValue("elapsed", 3*time.Second); v != 3*time.Second {
		t.Errorf("elapsed = %v", v)
	}
	now := time.Now()
	if v := SanitizeValue("at", now); !v.(time.Time).Equal(now) {
		t.Errorf("at = %v", v)
	}
	if v := SanitizeValue("nothing", nil); v != nil {
		t.Errorf("nil = %v", v)
	}
}

const testConfigJSON = `{
  "version": 1,
  "relay": {"tcp4": "127.0.0.1:34010", "tcp6": "[::1]:34010"},
  "dns": {"mode": "proxy", "servers": ["1.1.1.1:53", "8.8.8.8:53"], "bootstrap": ["https://1.1.1.1/dns-query"]},
  "bypassPrivate": true,
  "udpUnsupported": "block",
  "killSwitch": false,
  "log": {"file": "", "level": "debug"},
  "ui": {"theme": "dark"},
  "revision": 1,
  "proxies": [
    {
      "name": "Socks",
      "type": "socks5",
      "address": "203.0.113.20:1080",
      "username": "socksuser",
      "password": "SocksSuperPass"
    },
    {
      "name": "HTTP",
      "type": "http",
      "address": "203.0.113.21:8080",
      "username": "httpuser",
      "password": "HttpSuperPass"
    },
    {
      "name": "VLESS",
      "type": "vless",
      "address": "203.0.113.10:443",
      "link": "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@203.0.113.10:443?type=xhttp&security=reality&pbk=PkBSecretPublicKey123&sid=deadbeef&spx=%2Fsecret-spider&pcs=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef#Node",
      "localUser": "locuser",
      "localPass": "LocalSuperPass",
      "vless": {
        "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "network": "xhttp",
        "security": "reality",
        "flow": "",
        "fp": "firefox",
        "mode": "auto",
        "alpn": "h2,http/1.1",
        "allowInsecure": false,
        "sni": "sni.example.com",
        "host": "cdn.example.com",
        "pbk": "PkBSecretPublicKey123",
        "sid": "deadbeef",
        "spx": "/secret-spider",
        "pcs": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "extra": {
          "scMaxBufferedPosts": 8,
          "headers": {"X-Secret-Key": "HeaderSecretValue"}
        }
      }
    },
    {
      "name": "Sub",
      "type": "vless",
      "address": "",
      "subscription": {
        "sealed": "DPAPI-BLOB-SECRET-XYZ",
        "count": 3,
        "host": "sub.example.com",
        "error": "fetch https://sub.example.com:8443/sub/tok123secret?token=abc failed"
      }
    }
  ],
  "rules": [
    {"process": "chrome.exe", "action": "proxy", "proxy": "VLESS", "companions": ["C:\\Apps\\chrome-helper.exe"]}
  ],
  "groups": [{"name": "Default", "action": "direct"}],
  "directDomains": ["gosuslugi.ru"],
  "Dolphin": {"token": "ExtraTokenSecret", "note": "hello"}
}`

func TestSanitizeConfigJSON(t *testing.T) {
	raw, err := SanitizeConfigJSON([]byte(testConfigJSON))
	if err != nil {
		t.Fatalf("SanitizeConfigJSON: %v", err)
	}
	out := string(raw)

	uuid := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	pins := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	secrets := []string{
		"socksuser", "SocksSuperPass",
		"httpuser", "HttpSuperPass",
		"locuser", "LocalSuperPass",
		"PkBSecretPublicKey123",
		"deadbeef",
		"secret-spider",
		"DPAPI-BLOB-SECRET-XYZ",
		"tok123secret",
		"ExtraTokenSecret",
		"HeaderSecretValue",
	}
	for _, sec := range secrets {
		if strings.Contains(out, sec) {
			t.Errorf("secret %q survived in:\n%s", sec, out)
		}
		if up := strings.ToUpper(sec); up != sec && strings.Contains(out, up) {
			t.Errorf("uppercase secret %q survived in:\n%s", up, out)
		}
		if enc := url.QueryEscape(sec); enc != sec && strings.Contains(out, enc) {
			t.Errorf("URL-encoded secret %q survived in:\n%s", enc, out)
		}
	}
	for _, u := range []string{uuid, strings.ToUpper(uuid), strings.ReplaceAll(uuid, "-", "")} {
		if strings.Contains(out, u) {
			t.Errorf("UUID form %q survived in:\n%s", u, out)
		}
	}
	if strings.Contains(out, pins) || strings.Contains(out, strings.ReplaceAll(pins, "-", "")) {
		t.Errorf("pinned certificate hash survived in:\n%s", out)
	}

	// Non-secret debugging fields must survive.
	keep := []string{
		`"network": "xhttp"`,
		`"security": "reality"`,
		`"fp": "firefox"`,
		`"mode": "auto"`,
		`"count": 3`,
		`"process": "chrome.exe"`,
		`"mode": "proxy"`,
		`"revision": 1`,
		`"name": "Socks"`,
		`"sni": "sni.example.com"`,
		`gosuslugi.ru`,
		`"bypassPrivate": true`,
		`"level": "debug"`,
	}
	for _, k := range keep {
		if !strings.Contains(out, k) {
			t.Errorf("expected %q to be preserved in:\n%s", k, out)
		}
	}

	// Addresses and hosts are partially masked, not wiped.
	for _, want := range []string{"203.0.*.*:1080", "203.0.*.*:8080", "203.0.*.*:443", "s***.example.com", RedactedSubURL} {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q in:\n%s", want, out)
		}
	}

	// Output must be valid JSON.
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	proxies := doc["proxies"].([]any)
	first := proxies[0].(map[string]any)
	if first["password"] != Redacted {
		t.Errorf("password = %v", first["password"])
	}
	sub := proxies[3].(map[string]any)["subscription"].(map[string]any)
	if sub["sealed"] != Redacted || sub["count"] != float64(3) {
		t.Errorf("subscription = %#v", sub)
	}
}

func TestSanitizeConfigJSONUnchangedTopLevel(t *testing.T) {
	// A minimal config without secrets must round-trip its debugging fields.
	raw := []byte(`{"version":1,"dns":{"mode":"proxy","servers":["1.1.1.1:53"]},"rules":[{"process":"game.exe","action":"direct"}],"directDomains":["ru"]}`)
	out, err := SanitizeConfigJSON(raw)
	if err != nil {
		t.Fatalf("SanitizeConfigJSON: %v", err)
	}
	var original, sanitized map[string]any
	if err := json.Unmarshal(raw, &original); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out, &sanitized); err != nil {
		t.Fatalf("invalid output: %v\n%s", err, out)
	}
	origJSON, _ := json.Marshal(original)
	sanJSON, _ := json.Marshal(sanitized)
	if string(origJSON) != string(sanJSON) {
		t.Errorf("harmless config changed:\n%s\nvs\n%s", origJSON, sanJSON)
	}
}

func TestSanitizeConfigMap(t *testing.T) {
	m, err := SanitizeConfigMap([]byte(testConfigJSON))
	if err != nil {
		t.Fatalf("SanitizeConfigMap: %v", err)
	}
	proxies := m["proxies"].([]any)
	p := proxies[2].(map[string]any)
	if p["localPass"] != Redacted {
		t.Errorf("localPass = %v", p["localPass"])
	}
	vless := p["vless"].(map[string]any)
	if vless["uuid"] != Redacted || vless["pbk"] != Redacted {
		t.Errorf("vless = %#v", vless)
	}
	if vless["network"] != "xhttp" {
		t.Errorf("network = %v", vless["network"])
	}
	if p["address"] != "203.0.*.*:443" {
		t.Errorf("address = %v", p["address"])
	}
}

func TestSanitizeConfigJSONInvalid(t *testing.T) {
	if _, err := SanitizeConfigJSON([]byte("{not json")); err == nil {
		t.Fatal("expected an error for invalid JSON")
	}
	if _, err := SanitizeConfigMap([]byte("[]")); err == nil {
		t.Fatal("expected an error for a non-object root")
	}
}

// ---------------------------------------------------------------------------
// URL masking and idempotency (0.9.16)
//
// The 3x-ui client stores subscription.host as "scheme://host:port/…", so
// MaskServerAddr must treat a whole URL as a URL instead of as a host name:
// otherwise three IPv4 octets and the subscription token leak into logs.

func TestMaskServerAddrURL(t *testing.T) {
	cases := []struct{ in, want string }{
		{"http://203.0.113.5:2096/panel", "http://203.0.*.*:2096/…"},
		{"https://[2001:db8::1]:2096/panel", "https://[2001:db8:*:*]:2096/…"},
		{"https://[2001:db8::1]/panel", "https://[2001:db8:*:*]/…"},
		{"https://sub.example.com:2096/sub", "https://s***.example.com:2096/…"},
		{"https://user:pass@203.0.113.5:2096/x", "https://203.0.*.*:2096/…"},
		{"https://sub.example.com/sub/abc123?token=xyz", "https://s***.example.com/…"},
		{"https://203.0.113.5:2096", "https://203.0.*.*:2096"},
		{"http://203.0.113.5:2096/%zz", "http://…"},
		{"http://?token=xyz", "http://…"},
		{"http://", "http://"},
		{"garbage", "g***"},
	}
	for _, c := range cases {
		if got := MaskServerAddr(c.in); got != c.want {
			t.Errorf("MaskServerAddr(%q) = %q, want %q", c.in, got, c.want)
		}
	}

	// Neither the path token nor the query token may survive.
	got := MaskServerAddr("https://sub.example.com/sub/abc123?token=xyz")
	if strings.Contains(got, "abc123") || strings.Contains(got, "xyz") {
		t.Errorf("token survived: %q", got)
	}
	// Userinfo is dropped entirely, not masked.
	got = MaskServerAddr("https://user:pass@203.0.113.5:2096/x")
	for _, leak := range []string{"user", "pass"} {
		if strings.Contains(got, leak) {
			t.Errorf("userinfo %q survived: %q", leak, got)
		}
	}
	// A URL url.Parse rejects must still be hidden, never returned verbatim.
	got = MaskServerAddr("http://203.0.113.5:2096/%zz")
	for _, leak := range []string{"203.0", "113", "2096"} {
		if strings.Contains(got, leak) {
			t.Errorf("malformed URL leaked %q: %q", leak, got)
		}
	}
	// An empty host with a query carries the secret there; hide it too.
	got = MaskServerAddr("http://?token=xyz")
	for _, leak := range []string{"token", "xyz"} {
		if strings.Contains(got, leak) {
			t.Errorf("empty-host URL leaked %q: %q", leak, got)
		}
	}
}

func TestMaskServerAddrIdempotent(t *testing.T) {
	inputs := []string{
		"203.0.113.10:443",
		"203.0.113.10",
		"[2001:db8:85a3::8a2e:370:7334]:443",
		"[2001:db8:85a3::8a2e:370:7334]",
		"vpn-node1.example.com:443",
		"myhost:443",
		"http://203.0.113.5:2096/sub",
		"https://[2001:db8::1]:2096/panel",
		"https://[2001:db8::1]/panel",
		"https://sub.example.com/sub/abc123?token=xyz",
		"https://user:pass@203.0.113.5:2096/x",
		"http://203.0.113.5:2096/%zz",
		"http://?token=xyz",
		"http://",
		"203.0.113.5*:443",
		"http://203.0.113.5*/sub/abc123?token=xyz",
		"http://[2001:db8::1]*",
		// U+FFFD masks to the degenerate label "***", which is itself a mask.
		"�.example.com:443",
		"�:443",
	}
	for _, in := range inputs {
		once := MaskServerAddr(in)
		if twice := MaskServerAddr(once); twice != once {
			t.Errorf("not idempotent: MaskServerAddr(%q) = %q, then %q", in, once, twice)
		}
	}
}

func TestServerAttributeMaskedOnce(t *testing.T) {
	l := newTestLogger(t, Options{})
	masked := MaskServerAddr("203.0.113.5:443")
	if masked != "203.0.*.*:443" {
		t.Fatalf("MaskServerAddr = %q", masked)
	}
	l.Info(context.Background(), "tunnel", "test.server_attr", "server", "server", masked)
	flush(t, l)

	lines := readJSONL(t, filepath.Join(l.LogDir(), mainLogName))
	m := findOne(t, lines, "test.server_attr")
	wantString(t, m, "server", "203.0.*.*:443")
	if strings.Contains(str(t, m, "server"), "2***") {
		t.Errorf("server masked twice: %q", str(t, m, "server"))
	}
}

func TestSanitizeConfigSubscriptionURLHost(t *testing.T) {
	in := map[string]any{
		"sealed": "DPAPI-BLOB-SECRET-XYZ",
		"count":  3,
		"host":   "https://203.0.113.5:2096/sub/abc123?token=xyz",
	}
	out, ok := sanitizeSubscriptionValue(in).(map[string]any)
	if !ok {
		t.Fatal("sanitizeSubscriptionValue returned a non-map")
	}
	if got := out["host"]; got != "https://203.0.*.*:2096/…" {
		t.Errorf("host = %v", got)
	}
	if out["sealed"] != Redacted || out["count"] != 3 {
		t.Errorf("subscription fields changed: %#v", out)
	}
	if s, _ := out["host"].(string); strings.Contains(s, "203.0.113") || strings.Contains(s, "abc123") {
		t.Errorf("host leaked: %q", s)
	}
}

// A crafted host that merely contains "*" is not one of this function's masks:
// the real address behind it must not reach the log.
func TestMaskServerAddrCraftedMaskHost(t *testing.T) {
	cases := []struct{ in, want string }{
		{"203.0.113.5*:443", "*:443"},
		{"http://203.0.113.5*/sub/abc123?token=xyz", "http://*/…"},
		{"http://[2001:db8::1]*", "http://…"},
	}
	for _, c := range cases {
		got := MaskServerAddr(c.in)
		if got != c.want {
			t.Errorf("MaskServerAddr(%q) = %q, want %q", c.in, got, c.want)
		}
		for _, leak := range []string{"203", "113", "2001", "db8", "abc123", "xyz"} {
			if strings.Contains(got, leak) {
				t.Errorf("MaskServerAddr(%q) leaked %q: %q", c.in, leak, got)
			}
		}
	}
}

func TestSanitizeConfigJSONSealedAndMaskedSentinel(t *testing.T) {
	raw := []byte(`{
		"version": 1,
		"proxies": [
			{
				"name": "Socks",
				"type": "socks5",
				"address": "203.0.113.20:1080",
				"password": "dpapi-lm:AQAAANCMnd8BFdERjHoAwE/Cl+sBAAAAsecret"
			},
			{
				"name": "VLESS",
				"type": "vless",
				"address": "203.0.113.10:443",
				"link": "plain-lm:c2VjcmV0LWxpbms=",
				"localPass": "••••••••",
				"vless": {
					"uuid": "dpapi-lm:AQAAuuidSecretPayload==",
					"network": "xhttp",
					"security": "reality",
					"pbk": "plain-lm:cGJrU2VjcmV0",
					"sid": "••••••••"
				}
			},
			{
				"name": "Sub",
				"type": "vless",
				"address": "",
				"subscription": {
					"sealed": "dpapi-lm:AQAAsubSecretPayload==",
					"count": 2,
					"error": "failed decoding plain-lm:c2VjcmV0LWVycm9y"
				}
			}
		],
		"extraSealed": "dpapi-lm:AQAAextraSecretPayload=="
	}`)

	outBytes, err := SanitizeConfigJSON(raw)
	if err != nil {
		t.Fatalf("SanitizeConfigJSON: %v", err)
	}
	out := string(outBytes)
	for _, leak := range []string{
		"AQAAANCMnd8BFdERjHoAwE",
		"c2VjcmV0LWxpbms=",
		"AQAAuuidSecretPayload==",
		"cGJrU2VjcmV0",
		"AQAAsubSecretPayload==",
		"c2VjcmV0LWVycm9y",
		"AQAAextraSecretPayload==",
		"••••••••",
	} {
		if strings.Contains(out, leak) {
			t.Errorf("secret/sentinel %q leaked in SanitizeConfigJSON:\n%s", leak, out)
		}
	}

	var doc map[string]any
	if err := json.Unmarshal(outBytes, &doc); err != nil {
		t.Fatalf("output invalid JSON: %v", err)
	}
	proxies := doc["proxies"].([]any)
	socks := proxies[0].(map[string]any)
	if socks["password"] != Redacted {
		t.Errorf("socks password = %v, want %s", socks["password"], Redacted)
	}
	vl := proxies[1].(map[string]any)
	if vl["link"] != Redacted || vl["localPass"] != Redacted {
		t.Errorf("vless top-level secrets = %#v", vl)
	}
	vp := vl["vless"].(map[string]any)
	if vp["uuid"] != Redacted || vp["pbk"] != Redacted || vp["sid"] != Redacted {
		t.Errorf("vless params secrets = %#v", vp)
	}
	if vp["network"] != "xhttp" {
		t.Errorf("network = %v, want xhttp", vp["network"])
	}
}
