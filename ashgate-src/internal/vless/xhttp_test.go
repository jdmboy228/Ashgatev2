package vless

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"ashgate/internal/logging"

	xraylog "github.com/xtls/xray-core/common/log"
)

func TestDefaultXPaddingBytesDeterministicAndInRange(t *testing.T) {
	p := Params{
		UUID: sampleUUID,
		SNI:  "sni.example.com",
		Host: "cdn.example.com",
		Path: "/xhttp-path",
	}
	r1 := DefaultXPaddingBytes("198.51.100.10", 443, p)
	r2 := DefaultXPaddingBytes("203.0.113.99", 8443, p)
	if r1 != r2 {
		t.Fatalf("resolved IP/port changed DefaultXPaddingBytes: %q vs %q", r1, r2)
	}

	lo, hi, err := parseExtraRange(json.RawMessage(`"` + r1 + `"`))
	if err != nil {
		t.Fatalf("invalid range %q: %v", r1, err)
	}
	if lo < 100 || hi > 1000 || lo >= hi {
		t.Fatalf("range %q out of [100, 1000]", r1)
	}

	// Changing UUID, path, or SNI yields distinct ranges.
	pDiffUUID := p
	pDiffUUID.UUID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	pDiffPath := p
	pDiffPath.Path = "/other"
	pDiffSNI := p
	pDiffSNI.SNI = "other.example.com"

	for name, other := range map[string]Params{
		"uuid": pDiffUUID,
		"path": pDiffPath,
		"sni":  pDiffSNI,
	} {
		got := DefaultXPaddingBytes("198.51.100.10", 443, other)
		if got == r1 {
			t.Fatalf("changing %s did not change DefaultXPaddingBytes (%q)", name, got)
		}
		lo2, hi2, err := parseExtraRange(json.RawMessage(`"` + got + `"`))
		if err != nil || lo2 < 100 || hi2 > 1000 || lo2 >= hi2 {
			t.Fatalf("%s range %q out of [100, 1000]: %v", name, got, err)
		}
	}

	// Fallback to Host when SNI is empty, and to server when both are empty.
	noSNI := Params{UUID: sampleUUID, Host: "cdn.example.com", Path: "/p"}
	if a, b := DefaultXPaddingBytes("198.51.100.1", 443, noSNI), DefaultXPaddingBytes("203.0.113.2", 443, noSNI); a != b {
		t.Fatalf("Host fallback varied by server IP: %q vs %q", a, b)
	}
	onlySrv := Params{UUID: sampleUUID, Path: "/p"}
	if a, b := DefaultXPaddingBytes("198.51.100.1", 443, onlySrv), DefaultXPaddingBytes("203.0.113.2", 443, onlySrv); a == b {
		t.Fatalf("expected different server fallbacks when SNI and Host are empty: %q", a)
	}
}

func TestEffectiveXHTTPExtraDefaultsAndOverrides(t *testing.T) {
	base := Params{
		UUID:      sampleUUID,
		Network:   "xhttp",
		Security:  "reality",
		SNI:       "sni.example.com",
		PublicKey: samplePBK,
		Path:      "/xh",
	}

	// 1. Empty Extra gets smart xmux defaults and per-profile xPaddingBytes without mutating Params.
	p := base
	raw, err := effectiveXHTTPExtra("203.0.113.10", 443, p)
	if err != nil {
		t.Fatal(err)
	}
	if p.Extra != nil {
		t.Fatalf("effectiveXHTTPExtra mutated Params.Extra: %s", p.Extra)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got["xPaddingBytes"] != DefaultXPaddingBytes("203.0.113.10", 443, p) {
		t.Fatalf("xPaddingBytes = %v", got["xPaddingBytes"])
	}
	xmux := got["xmux"].(map[string]any)
	if xmux["maxConcurrency"] != DefaultXmuxMaxConcurrency ||
		xmux["hMaxRequestTimes"] != DefaultXmuxHMaxRequestTimes ||
		xmux["cMaxReuseTimes"] != DefaultXmuxCMaxReuseTimes ||
		xmux["hMaxReusableSecs"] != DefaultXmuxHMaxReusableSecs {
		t.Fatalf("xmux defaults = %v", xmux)
	}

	// 2. Partial xmux merges with defaults and preserves user overrides.
	pPartial := base
	pPartial.Extra = json.RawMessage(`{"xPaddingBytes":"120-240","xmux":{"maxConcurrency":"4-8","hKeepAlivePeriod":15}}`)
	origExtra := string(pPartial.Extra)
	rawPartial, err := effectiveXHTTPExtra("203.0.113.10", 443, pPartial)
	if err != nil {
		t.Fatal(err)
	}
	if string(pPartial.Extra) != origExtra {
		t.Fatalf("effectiveXHTTPExtra mutated pPartial.Extra")
	}
	var gotPartial map[string]any
	if err := json.Unmarshal(rawPartial, &gotPartial); err != nil {
		t.Fatal(err)
	}
	if gotPartial["xPaddingBytes"] != "120-240" {
		t.Fatalf("overridden xPaddingBytes = %v", gotPartial["xPaddingBytes"])
	}
	xmuxP := gotPartial["xmux"].(map[string]any)
	if xmuxP["maxConcurrency"] != "4-8" || xmuxP["hKeepAlivePeriod"] != float64(15) {
		t.Fatalf("overridden xmux lost: %v", xmuxP)
	}
	if xmuxP["hMaxRequestTimes"] != DefaultXmuxHMaxRequestTimes ||
		xmuxP["cMaxReuseTimes"] != DefaultXmuxCMaxReuseTimes ||
		xmuxP["hMaxReusableSecs"] != DefaultXmuxHMaxReusableSecs {
		t.Fatalf("missing xmux defaults in partial merge: %v", xmuxP)
	}

	// 3. Explicit maxConnections > 0 suppresses default maxConcurrency.
	pConn := base
	pConn.Extra = json.RawMessage(`{"xmux":{"maxConnections":"2-4"}}`)
	rawConn, err := effectiveXHTTPExtra("203.0.113.10", 443, pConn)
	if err != nil {
		t.Fatal(err)
	}
	var gotConn map[string]any
	if err := json.Unmarshal(rawConn, &gotConn); err != nil {
		t.Fatal(err)
	}
	xmuxC := gotConn["xmux"].(map[string]any)
	if _, exists := xmuxC["maxConcurrency"]; exists {
		t.Fatalf("maxConcurrency must be omitted when maxConnections > 0: %v", xmuxC)
	}
	if xmuxC["maxConnections"] != "2-4" ||
		xmuxC["hMaxRequestTimes"] != DefaultXmuxHMaxRequestTimes ||
		xmuxC["cMaxReuseTimes"] != DefaultXmuxCMaxReuseTimes ||
		xmuxC["hMaxReusableSecs"] != DefaultXmuxHMaxReusableSecs {
		t.Fatalf("xmux with maxConnections = %v", xmuxC)
	}

	// 4. Explicit maxConnections: 0 still receives default maxConcurrency.
	pConnZero := base
	pConnZero.Extra = json.RawMessage(`{"xmux":{"maxConnections":0}}`)
	rawConnZero, err := effectiveXHTTPExtra("203.0.113.10", 443, pConnZero)
	if err != nil {
		t.Fatal(err)
	}
	var gotConnZero map[string]any
	_ = json.Unmarshal(rawConnZero, &gotConnZero)
	if gotConnZero["xmux"].(map[string]any)["maxConcurrency"] != DefaultXmuxMaxConcurrency {
		t.Fatalf("maxConnections: 0 should get default maxConcurrency: %v", gotConnZero["xmux"])
	}
}

func TestExtraValidationStrictAllowlist(t *testing.T) {
	base := "vless://" + sampleUUID + "@1.2.3.4:443?type=xhttp&security=reality&pbk=" + samplePBK + "&sni=example.com&sid=ab"

	// h2Params must be rejected with clear server-only Russian message.
	_, err := ParseLink(base + "&extra=" + url.QueryEscape(`{"h2Params":{"maxConcurrentStreams":100}}`))
	if err == nil || !strings.Contains(err.Error(), "только на сервере Xray") {
		t.Fatalf("expected server-only h2Params error, got: %v", err)
	}

	badCases := []struct {
		name  string
		mode  string
		extra string
	}{
		{"h2Params-null", "", `{"h2Params":null}`},
		{"unknown-key", "", `{"foo":"bar"}`},
		{"downloadSettings-non-null", "", `{"downloadSettings":{"address":"1.1.1.1"}}`},
		{"xmux-both-maxConnections-and-maxConcurrency", "", `{"xmux":{"maxConnections":2,"maxConcurrency":4}}`},
		{"xmux-both-ranges", "", `{"xmux":{"maxConnections":"1-2","maxConcurrency":"4-8"}}`},
		{"xPaddingBytes-zero", "", `{"xPaddingBytes":"0"}`},
		{"xPaddingBytes-zero-range", "", `{"xPaddingBytes":"0-100"}`},
		{"xPaddingBytes-too-big", "", `{"xPaddingBytes":"100-70000"}`},
		{"xPaddingBytes-float", "", `{"xPaddingBytes":12.5}`},
		{"xPaddingObfsMode-string", "", `{"xPaddingObfsMode":"true"}`},
		{"noGRPCHeader-int", "", `{"noGRPCHeader":1}`},
		{"noSSEHeader-string", "", `{"noSSEHeader":"false"}`},
		{"xPaddingPlacement-bad", "", `{"xPaddingPlacement":"body"}`},
		{"xPaddingMethod-bad", "", `{"xPaddingMethod":"random"}`},
		{"xPaddingKey-space", "", `{"xPaddingKey":"bad key"}`},
		{"xPaddingKey-crlf", "", `{"xPaddingKey":"bad\r\nkey"}`},
		{"xPaddingHeader-too-long", "", `{"xPaddingHeader":"` + strings.Repeat("a", 129) + `"}`},
		{"uplinkHTTPMethod-bad", "packet-up", `{"uplinkHTTPMethod":"DELETE"}`},
		{"uplinkHTTPMethod-GET-auto", "auto", `{"uplinkHTTPMethod":"GET"}`},
		{"uplinkHTTPMethod-GET-empty-mode", "", `{"uplinkHTTPMethod":"get"}`},
		{"uplinkHTTPMethod-GET-stream-up", "stream-up", `{"uplinkHTTPMethod":"GET"}`},
		{"scMaxEachPostBytes-zero", "", `{"scMaxEachPostBytes":"0"}`},
		{"scMinPostsIntervalMs-neg", "", `{"scMinPostsIntervalMs":-1}`},
		{"scMinPostsIntervalMs-high", "", `{"scMinPostsIntervalMs":60001}`},
		{"scStreamUpServerSecs-neg", "", `{"scStreamUpServerSecs":-1}`},
		{"scStreamUpServerSecs-high", "", `{"scStreamUpServerSecs":"10-3601"}`},
		{"headers-host", "", `{"headers":{"Host":"evil.example"}}`},
		{"headers-host-lower", "", `{"headers":{"host":"evil.example"}}`},
		{"headers-empty-key", "", `{"headers":{"":"val"}}`},
		{"headers-key-crlf", "", `{"headers":{"X-Bad\n":"val"}}`},
		{"headers-val-crlf", "", `{"headers":{"X-Ok":"val\r\nInjected: 1"}}`},
		{"headers-null-val", "", `{"headers":{"X-Ok":null}}`},
		{"xmux-maxConcurrency-high", "", `{"xmux":{"maxConcurrency":1025}}`},
		{"xmux-maxConnections-high", "", `{"xmux":{"maxConnections":129}}`},
		{"xmux-cMaxReuseTimes-high", "", `{"xmux":{"cMaxReuseTimes":100001}}`},
		{"xmux-hMaxRequestTimes-high", "", `{"xmux":{"hMaxRequestTimes":100001}}`},
		{"xmux-hMaxReusableSecs-high", "", `{"xmux":{"hMaxReusableSecs":86401}}`},
		{"xmux-hKeepAlivePeriod-string", "", `{"xmux":{"hKeepAlivePeriod":"10"}}`},
		{"xmux-hKeepAlivePeriod-low", "", `{"xmux":{"hKeepAlivePeriod":-2}}`},
		{"xmux-hKeepAlivePeriod-high", "", `{"xmux":{"hKeepAlivePeriod":3601}}`},
	}

	// Also build >32 headers test case.
	manyHdrs := map[string]string{}
	for i := 0; i < 33; i++ {
		manyHdrs["X-H-"+string(rune('A'+i%26))+string(rune('0'+i/26))] = "1"
	}
	manyRaw, _ := json.Marshal(map[string]any{"headers": manyHdrs})
	badCases = append(badCases, struct {
		name, mode, extra string
	}{"headers-over-32", "", string(manyRaw)})

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			link := base
			if tc.mode != "" {
				link += "&mode=" + tc.mode
			}
			link += "&extra=" + url.QueryEscape(tc.extra)
			if _, err := ParseLink(link); err == nil {
				t.Fatalf("ParseLink accepted invalid extra %s", tc.name)
			}
			p := Params{UUID: sampleUUID, Network: "xhttp", Security: "none", Mode: tc.mode, Extra: json.RawMessage(tc.extra)}
			if err := p.Normalize(); err == nil {
				t.Fatalf("Normalize accepted invalid extra %s", tc.name)
			}
		})
	}

	// Valid combinations must pass.
	goodCases := []struct {
		name  string
		mode  string
		extra string
	}{
		{"packet-up-GET", "packet-up", `{"uplinkHTTPMethod":"get"}`},
		{"put-method", "auto", `{"uplinkHTTPMethod":"PUT","xPaddingPlacement":"queryInHeader","xPaddingMethod":"tokenish","xPaddingKey":"x_pad","xPaddingHeader":"Referer","xPaddingObfsMode":true,"noGRPCHeader":true,"noSSEHeader":true,"scMinPostsIntervalMs":"10-50","scStreamUpServerSecs":"0-3600"}`},
		{"xmux-bounds", "", `{"xmux":{"maxConnections":"0","maxConcurrency":"1-1024","cMaxReuseTimes":"0-100000","hMaxRequestTimes":"0-100000","hMaxReusableSecs":"0-86400","hKeepAlivePeriod":-1}}`},
		{"xmux-keepalive-max", "", `{"xmux":{"hKeepAlivePeriod":3600}}`},
	}
	for _, tc := range goodCases {
		t.Run(tc.name, func(t *testing.T) {
			link := base
			if tc.mode != "" {
				link += "&mode=" + tc.mode
			}
			link += "&extra=" + url.QueryEscape(tc.extra)
			if _, err := ParseLink(link); err != nil {
				t.Fatalf("ParseLink rejected valid extra %s: %v", tc.name, err)
			}
		})
	}

	// Null subkeys inside xmux are omitted, and an all-null/empty xmux object is omitted cleanly.
	pNullXmux := Params{
		UUID: sampleUUID, Network: "xhttp", Security: "none",
		Extra: json.RawMessage(`{"xPaddingBytes":"100-200","xmux":{"maxConcurrency":null,"cMaxReuseTimes":null}}`),
	}
	if err := pNullXmux.Normalize(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(pNullXmux.Extra), "xmux") {
		t.Fatalf("empty/null xmux was not omitted: %s", pNullXmux.Extra)
	}
}

func TestNonXHTTPTransportsUnchanged(t *testing.T) {
	cases := []struct {
		name string
		p    Params
		want string
	}{
		{
			name: "tcp-raw-vision-reality",
			p: Params{
				UUID: sampleUUID, Network: "tcp", Security: "reality", Flow: "xtls-rprx-vision",
				SNI: "example.com", Fingerprint: "firefox", PublicKey: samplePBK, ShortID: "abcd", SpiderX: "/",
			},
			want: `{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"1.2.3.4","port":443,"users":[{"id":"` + sampleUUID + `","encryption":"none","flow":"xtls-rprx-vision"}]}]},"streamSettings":{"network":"raw","security":"reality","realitySettings":{"serverName":"example.com","fingerprint":"firefox","publicKey":"` + samplePBK + `","shortId":"abcd","spiderX":"/"}}}`,
		},
		{
			name: "ws-tls",
			p: Params{
				UUID: sampleUUID, Network: "ws", Security: "tls",
				SNI: "cdn.example", Fingerprint: "firefox", Path: "/ws", Host: "cdn.example",
			},
			want: `{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"1.2.3.4","port":443,"users":[{"id":"` + sampleUUID + `","encryption":"none"}]}]},"streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"cdn.example","fingerprint":"firefox"},"wsSettings":{"path":"/ws","host":"cdn.example"}}}`,
		},
		{
			name: "grpc-tls",
			p: Params{
				UUID: sampleUUID, Network: "grpc", Security: "tls",
				SNI: "grpc.example", Fingerprint: "firefox", ServiceName: "svc", Authority: "grpc.example", Mode: "multi",
			},
			want: `{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"1.2.3.4","port":443,"users":[{"id":"` + sampleUUID + `","encryption":"none"}]}]},"streamSettings":{"network":"grpc","security":"tls","tlsSettings":{"serverName":"grpc.example","fingerprint":"firefox"},"grpcSettings":{"serviceName":"svc","authority":"grpc.example","multiMode":true}}}`,
		},
		{
			name: "httpupgrade-none",
			p: Params{
				UUID: sampleUUID, Network: "httpupgrade", Security: "none", Path: "/up", Host: "up.example",
			},
			want: `{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"1.2.3.4","port":443,"users":[{"id":"` + sampleUUID + `","encryption":"none"}]}]},"streamSettings":{"network":"httpupgrade","security":"none","httpupgradeSettings":{"path":"/up","host":"up.example"}}}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := Outbound("1.2.3.4", 443, tc.p)
			if err != nil {
				t.Fatal(err)
			}
			b, err := json.Marshal(out)
			if err != nil {
				t.Fatal(err)
			}
			s := string(b)
			for _, forbidden := range []string{"xhttpSettings", "xmux", "xPaddingBytes"} {
				if strings.Contains(s, forbidden) {
					t.Fatalf("%s unexpectedly contained %q: %s", tc.name, forbidden, s)
				}
			}
			var gotObj, wantObj any
			if err := json.Unmarshal(b, &gotObj); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(tc.want), &wantObj); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(gotObj, wantObj) {
				t.Fatalf("%s mismatch:\ngot:  %s\nwant: %s", tc.name, s, tc.want)
			}
		})
	}
}

func TestParseAndObserveXmuxDebug(t *testing.T) {
	cases := []struct {
		name        string
		line        string
		wantOK      bool
		wantMsg     string
		wantReason  string
		wantTrigger string
		wantRunning int
		wantPool    int
	}{
		{
			name:        "rotate-closed",
			line:        "[Debug] [100] transport/internet/splithttp: XMUX: removing xmuxClient, IsClosed() = true, Running = 0, leftUsage = 4, LeftRequests = 12, UnreusableAt = 2026-12-06 20:00:00 +0000 UTC",
			wantOK:      true,
			wantMsg:     "XHTTP connection rotated",
			wantReason:  "rotate",
			wantTrigger: "closed",
			wantRunning: 0,
		},
		{
			name:        "rotate-reuse-limit",
			line:        "[Debug] [101] transport/internet/splithttp: XMUX: removing xmuxClient, IsClosed() = false, Running = 2, leftUsage = 0, LeftRequests = 50, UnreusableAt = 0001-01-01 00:00:00 +0000 UTC",
			wantOK:      true,
			wantMsg:     "XHTTP connection rotated",
			wantReason:  "rotate",
			wantTrigger: "reuse_limit",
			wantRunning: 2,
		},
		{
			name:        "rotate-request-limit-zero",
			line:        "[Debug] [102] transport/internet/splithttp: XMUX: removing xmuxClient, IsClosed() = false, Running = 1, leftUsage = 5, LeftRequests = 0, UnreusableAt = 0001-01-01 00:00:00 +0000 UTC",
			wantOK:      true,
			wantMsg:     "XHTTP connection rotated",
			wantReason:  "rotate",
			wantTrigger: "request_limit",
			wantRunning: 1,
		},
		{
			name:        "rotate-request-limit-negative",
			line:        "[Debug] [103] transport/internet/splithttp: XMUX: removing xmuxClient, IsClosed() = false, Running = 3, leftUsage = -1, LeftRequests = -2, UnreusableAt = 0001-01-01 00:00:00 +0000 UTC",
			wantOK:      true,
			wantMsg:     "XHTTP connection rotated",
			wantReason:  "rotate",
			wantTrigger: "request_limit",
			wantRunning: 3,
		},
		{
			name:        "rotate-max-age",
			line:        "[Debug] [104] transport/internet/splithttp: XMUX: removing xmuxClient, IsClosed() = false, Running = 1, leftUsage = 10, LeftRequests = 300, UnreusableAt = 2026-12-06 19:45:00 +0300 MSK m=+2.123",
			wantOK:      true,
			wantMsg:     "XHTTP connection rotated",
			wantReason:  "rotate",
			wantTrigger: "max_age",
			wantRunning: 1,
		},
		{
			name:        "rotate-fallback-limit",
			line:        "[Debug] [105] transport/internet/splithttp: XMUX: removing xmuxClient, IsClosed() = false, Running = 0, leftUsage = -1, LeftRequests = 100, UnreusableAt = 0001-01-01 00:00:00 +0000 UTC",
			wantOK:      true,
			wantMsg:     "XHTTP connection rotated",
			wantReason:  "rotate",
			wantTrigger: "limit",
			wantRunning: 0,
		},
		{
			name:       "scale-max-concurrency",
			line:       "[Debug] [106] transport/internet/splithttp: XMUX: creating xmuxClient because maxConcurrency was hit, xmuxClients = 2",
			wantOK:     true,
			wantMsg:    "XHTTP connection scaled",
			wantReason: "scale",
			wantPool:   3,
		},
		{
			name:   "ignore-empty-pool",
			line:   "[Debug] [107] transport/internet/splithttp: XMUX: creating xmuxClient because xmuxClients is empty",
			wantOK: false,
		},
		{
			name:   "ignore-max-connections",
			line:   "[Debug] [108] transport/internet/splithttp: XMUX: creating xmuxClient because maxConnections was not hit, xmuxClients = 1",
			wantOK: false,
		},
		{
			name:   "ignore-unrelated",
			line:   "[Debug] [109] transport/internet/splithttp: XHTTP is dialing to https://203.0.113.10/secret-path",
			wantOK: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg, fields, ok := parseXmuxDebug(tc.line)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if !ok {
				return
			}
			if msg != tc.wantMsg {
				t.Fatalf("msg = %q, want %q", msg, tc.wantMsg)
			}
			if fields["reason"] != tc.wantReason {
				t.Fatalf("reason = %v, want %v", fields["reason"], tc.wantReason)
			}
			if tc.wantReason == "rotate" {
				if fields["trigger"] != tc.wantTrigger {
					t.Fatalf("trigger = %v, want %v", fields["trigger"], tc.wantTrigger)
				}
				if fields["running"] != tc.wantRunning {
					t.Fatalf("running = %v, want %d", fields["running"], tc.wantRunning)
				}
			}
			if tc.wantReason == "scale" {
				if fields["pool_size"] != tc.wantPool {
					t.Fatalf("pool_size = %v, want %d", fields["pool_size"], tc.wantPool)
				}
			}
			raw, _ := json.Marshal(fields)
			for _, k := range []string{"ip", "uuid", "sni", "path", "key"} {
				if strings.Contains(strings.ToLower(string(raw)), k) {
					t.Fatalf("unexpected key %q in fields: %s", k, raw)
				}
			}
		})
	}

	// Verify logHook + LogObserver routing and Desktop logging.Init routing.
	t.Run("logHook-observer-and-desktop-logger", func(t *testing.T) {
		xmuxRotateRL.reset()
		t.Cleanup(xmuxRotateRL.reset)
		var obsLevel, obsComp, obsEvent, obsMsg string
		var obsFields map[string]any
		SetLogObserver(func(level, component, event, message string, fields map[string]any) {
			obsLevel, obsComp, obsEvent, obsMsg, obsFields = level, component, event, message, fields
		})
		t.Cleanup(func() { SetLogObserver(nil) })

		xhttpActiveCount.Store(1)
		t.Cleanup(func() { xhttpActiveCount.Store(0) })

		beforeLines := len(RecentLog(time.Time{}))
		logHook{}.Handle(&xraylog.GeneralMessage{
			Severity: xraylog.Severity_Debug,
			Content:  "XMUX: removing xmuxClient, IsClosed() = false, Running = 1, leftUsage = 0, LeftRequests = 10, UnreusableAt = 0001-01-01 00:00:00 +0000 UTC",
		})
		if obsLevel != "DEBUG" || obsComp != "vless" || obsEvent != logging.EventVLESSXHTTPRotate || obsMsg != "XHTTP connection rotated" {
			t.Fatalf("observer got (%q, %q, %q, %q)", obsLevel, obsComp, obsEvent, obsMsg)
		}
		if obsFields["reason"] != "rotate" || obsFields["trigger"] != "reuse_limit" || obsFields["running"] != 1 {
			t.Fatalf("observer fields = %v", obsFields)
		}
		// Debug messages must never enter RecentLog ring buffer.
		if gotLines := len(RecentLog(time.Time{})); gotLines != beforeLines {
			t.Fatalf("Debug message entered logLines (%d -> %d)", beforeLines, gotLines)
		}

		// When LogObserver is nil, desktop logging.Init receives vless.xhttp.rotate at DEBUG.
		SetLogObserver(nil)
		dir := t.TempDir()
		if err := logging.Init(logging.Options{Dir: dir, Level: slog.LevelDebug}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = logging.Close() })

		logHook{}.Handle(&xraylog.GeneralMessage{
			Severity: xraylog.Severity_Debug,
			Content:  "XMUX: creating xmuxClient because maxConcurrency was hit, xmuxClients = 3",
		})
		recs := readVLESSLogRecords(t, dir)
		found := false
		for _, rec := range recs {
			if rec["event"] == logging.EventVLESSXHTTPRotate {
				found = true
				if rec["level"] != "DEBUG" || rec["component"] != "vless" || rec["reason"] != "scale" || rec["pool_size"] != float64(4) {
					t.Fatalf("unexpected desktop record: %+v", rec)
				}
			}
		}
		if !found {
			t.Fatalf("desktop logger did not record %s: %+v", logging.EventVLESSXHTTPRotate, recs)
		}
	})

	t.Run("rate-limit-suppresses-rotate-storm", func(t *testing.T) {
		xmuxRotateRL.reset()
		now := time.Date(2026, 12, 30, 22, 55, 0, 0, time.UTC)
		origNow := xmuxRotateRL.now
		xmuxRotateRL.now = func() time.Time { return now }
		t.Cleanup(func() {
			xmuxRotateRL.now = origNow
			xmuxRotateRL.reset()
		})

		hookCalls := 0
		setXHTTPRotateHook(func(string, map[string]any) { hookCalls++ })
		t.Cleanup(func() { setXHTTPRotateHook(nil) })

		var emitted []map[string]any
		SetLogObserver(func(_, _, event, _ string, fields map[string]any) {
			if event == logging.EventVLESSXHTTPRotate {
				emitted = append(emitted, fields)
			}
		})
		t.Cleanup(func() { SetLogObserver(nil) })

		closedLine := "XMUX: removing xmuxClient, IsClosed() = true, Running = 0, leftUsage = 4, LeftRequests = 12, UnreusableAt = 0001-01-01 00:00:00 +0000 UTC"
		scaleLine := "XMUX: creating xmuxClient because maxConcurrency was hit, xmuxClients = 2"

		// Burst of 10 identical rotate|closed events in the same window -> only 1 emitted.
		for i := 0; i < 10; i++ {
			observeXmuxDebug(closedLine)
		}
		// Distinct key (scale|) is not suppressed by rotate|closed.
		observeXmuxDebug(scaleLine)

		if hookCalls != 11 {
			t.Fatalf("hookCalls = %d, want 11", hookCalls)
		}
		if len(emitted) != 2 {
			t.Fatalf("emitted %d records in window, want 2 (1 closed + 1 scale): %+v", len(emitted), emitted)
		}
		if _, hasSup := emitted[0]["suppressed"]; hasSup {
			t.Fatalf("first emission unexpectedly had suppressed: %+v", emitted[0])
		}

		// After the window elapses, the next rotate|closed emits and reports the 9 suppressed entries.
		now = now.Add(xmuxLogWindow)
		observeXmuxDebug(closedLine)
		if len(emitted) != 3 {
			t.Fatalf("emitted %d records after window, want 3: %+v", len(emitted), emitted)
		}
		if emitted[2]["suppressed"] != int64(9) {
			t.Fatalf("suppressed = %v, want 9: %+v", emitted[2]["suppressed"], emitted[2])
		}
	})
}

func TestProbeContextAndExtractProxyNetwork(t *testing.T) {
	if isProbeContext(nil) || isProbeContext(context.Background()) {
		t.Fatal("non-probe context reported as probe")
	}
	if !isProbeContext(WithProbe(context.Background())) {
		t.Fatal("WithProbe context not recognized")
	}
	if got := extractProxyNetwork([]byte(`{"outbounds":[{"tag":"proxy","streamSettings":{"network":"xhttp"}}]}`)); got != "xhttp" {
		t.Fatalf("extractProxyNetwork xhttp = %q", got)
	}
	if got := extractProxyNetwork([]byte(`{"outbounds":[{"tag":"proxy","streamSettings":{"network":"splithttp"}}]}`)); got != "xhttp" {
		t.Fatalf("extractProxyNetwork splithttp = %q", got)
	}
	if got := extractProxyNetwork([]byte(`{"outbounds":[{"tag":"proxy","streamSettings":{"network":"raw"}}]}`)); got != "tcp" {
		t.Fatalf("extractProxyNetwork raw = %q", got)
	}
}
