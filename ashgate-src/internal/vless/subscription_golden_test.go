package vless

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"ashgate/internal/golden"
)

func TestSubscriptionGoldenLink(t *testing.T) {
	const id = "00000000-0000-4000-8000-000000000001"
	const prefix = "vless://" + id + "@"
	const base = prefix + "vpn.example.test"
	key := []byte(strings.Repeat("\xff", 32))
	reality := base + "?pbk=" + base64.RawURLEncoding.EncodeToString(key)
	links := map[string]string{
		"defaults":         base,
		"compact_uuid":     "  VLESS://" + strings.ReplaceAll(id, "-", "") + "@192.0.2.1:1 \n",
		"ipv6":             prefix + "[2001:db8::1]:65535",
		"empty_port":       base + ":",
		"leading_zero":     base + ":00443",
		"escaped_name":     base + "#_.%F0%9F%8C%8D+%D0%A2%D0%B5%D1%81%D1%82%20%20A%2B1%2F%2F---B%23%26._-",
		"empty_name":       base + "#%23%21%2F",
		"unicode_limit":    base + "#" + strings.Repeat("Я", 64) + "X",
		"websocket":        base + "?type=WebSocket&security=TLS&fp=Chrome&host=example.com&path=%2Fa%3Fb%3D%2B%26c%3D2&flow=old&allowInsecure=True&alpn=h2%2Chttp%2F1.1",
		"upgrade":          base + "?type=httpupgrade&host=example.com&path=/up&insecure=1&extra=%5B%5D",
		"grpc_path":        base + "?type=gun&path=%2Fsvc%2F&authority=example.com&mode=multi",
		"grpc_alias":       base + "?type=grpc&service=alias",
		"grpc_precedence":  base + "?type=grpc&serviceName=first&service=second&path=/keep",
		"split":            base + "?type=splithttp&flow=xtls-rprx-vision&security=tls&fp=randomized",
		"raw":              base + "?type=RAW&encryption=NONE&flow=xtls-rprx-vision-udp443&headerType=http",
		"pins":             base + "?security=tls&fp=random&pcs=" + strings.Repeat("AB:", 31) + "AB,," + strings.Repeat("cd", 32),
		"pin_alias":        base + "?security=tls&pinnedPeerCertSha256=" + strings.Repeat("EF", 32),
		"inferred_reality": reality + "&sni=example.com&flow=xtls-rprx-vision",
		"reality_aliases":  base + "?security=REALITY&serverName=example.com&publicKey=" + url.QueryEscape(base64.StdEncoding.EncodeToString(key)) + "&shortId=0123456789ABCDEF&spiderX=%2Fa&fp=RandomizedNoALPN",
		"explicit_none":    base + "?security=none&pbk=invalid",
		"duplicate_query":  base + "?type=ws&type=tcp&path=first&path=second&host=%ZZ",
		"blank":            " \t",
		"scheme":           "https://example.com",
		"bad_escape":       base + "#%ZZ",
		"missing_uuid":     "vless://example.com",
		"short_uuid":       "vless://abc@example.com",
		"nonhex_uuid":      "vless://" + strings.Repeat("z", 32) + "@example.com",
		"missing_host":     prefix + ":443",
		"bad_port":         base + ":abc",
		"zero_port":        base + ":0",
		"overflow_port":    base + ":65536",
		"encryption":       base + "?encryption=bad",
		"transport":        base + "?type=quic",
		"security":         base + "?security=bad",
		"flow":             base + "?flow=old",
		"no_service":       base + "?type=grpc&path=/",
		"no_key":           base + "?security=reality",
		"bad_key":          base + "?pbk=!!!",
		"short_key":        base + "?pbk=YQ",
		"padded_url_key":   base + "?pbk=" + base64.URLEncoding.EncodeToString(key) + "&sni=example.com",
		"no_sni":           reality,
		"odd_sid":          reality + "&sid=1",
		"long_sid":         reality + "&sid=0123456789abcdef00",
		"nonhex_sid":       reality + "&sid=zz",
		"bad_pin":          base + "?pcs=bad",
	}
	checkSubscriptionLinks(t, "subscription_links", links)
}

func TestSubscriptionGoldenExtra(t *testing.T) {
	const base = "vless://00000000-0000-4000-8000-000000000001@vpn.example.test?type=xhttp"
	headers := make([]string, 33)
	for i := range headers {
		headers[i] = fmt.Sprintf(`"X-%d":"test"`, i)
	}
	// One invalid field per input keeps the error independent of map iteration.
	extras := map[string]string{
		"valid":         `{"mode":"auto","headers":{"X-Test":"a+b"},"xPaddingBytes":"65536-1","xPaddingObfsMode":true,"xPaddingKey":"k","xPaddingHeader":"X-Pad","xPaddingPlacement":"queryInHeader","xPaddingMethod":"tokenish","uplinkHTTPMethod":"POST","noGRPCHeader":false,"noSSEHeader":true,"scMaxEachPostBytes":10485760,"scMinPostsIntervalMs":"0","scMaxBufferedPosts":1024,"scStreamUpServerSecs":"0-3600","xmux":{"maxConcurrency":1024,"maxConnections":0,"cMaxReuseTimes":100000,"hMaxRequestTimes":100000,"hMaxReusableSecs":86400,"hKeepAlivePeriod":-1}}`,
		"null":          "null",
		"empty":         `{"downloadSettings":null,"extra":null,"xmux":null}`,
		"null_fields":   `{"mode":null,"xmux":{"maxConnections":null}}`,
		"invalid":       "{",
		"array":         "[]",
		"oversize":      "{" + strings.Repeat(" ", 4095) + "}",
		"escaped_size":  `{"headers":{"X":"` + strings.Repeat("&", 700) + `"}}`,
		"server_only":   `{"h2Params":{}}`,
		"nested":        `{"extra":{}}`,
		"download":      `{"downloadSettings":{}}`,
		"mode":          `{"mode":"bad"}`,
		"placement":     `{"xPaddingPlacement":1}`,
		"method":        `{"xPaddingMethod":"bad"}`,
		"token":         `{"xPaddingKey":"a b"}`,
		"long_token":    `{"xPaddingHeader":"` + strings.Repeat("a", 129) + `"}`,
		"get":           `{"uplinkHTTPMethod":"GET"}`,
		"verb":          `{"uplinkHTTPMethod":"DELETE"}`,
		"verb_type":     `{"uplinkHTTPMethod":1}`,
		"bool":          `{"noGRPCHeader":1}`,
		"buffer":        `{"scMaxBufferedPosts":1025}`,
		"padding":       `{"xPaddingBytes":0}`,
		"post":          `{"scMaxEachPostBytes":10485761}`,
		"interval":      `{"scMinPostsIntervalMs":60001}`,
		"stream":        `{"scStreamUpServerSecs":3601}`,
		"range_type":    `{"xPaddingBytes":[]}`,
		"empty_range":   `{"xPaddingBytes":""}`,
		"partial_range": `{"xPaddingBytes":"1-"}`,
		"bad_left":      `{"xPaddingBytes":"x-2"}`,
		"bad_right":     `{"xPaddingBytes":"1-x"}`,
		"headers_type":  `{"headers":[]}`,
		"header_count":  `{"headers":{` + strings.Join(headers, ",") + `}}`,
		"host":          `{"headers":{"hOSt":"example.com"}}`,
		"name":          `{"headers":{"X\n":"v"}}`,
		"value":         `{"headers":{"X":"a\rb"}}`,
		"null_value":    `{"headers":{"X":null}}`,
		"xmux_type":     `{"xmux":[]}`,
		"xmux_key":      `{"xmux":{"bad":1}}`,
		"xmux_limit":    `{"xmux":{"maxConnections":129}}`,
		"keepalive":     `{"xmux":{"hKeepAlivePeriod":3601}}`,
		"conflict":      `{"xmux":{"maxConnections":1,"maxConcurrency":"0-2"}}`,
	}
	links := map[string]string{"packet_get": base + "&mode=packet-up&extra=" + url.QueryEscape(extras["get"])}
	for name, extra := range extras {
		links[name] = base + "&extra=" + url.QueryEscape(extra)
	}
	checkSubscriptionLinks(t, "subscription_extra", links)
}

func checkSubscriptionLinks(t *testing.T, name string, links map[string]string) {
	t.Helper()
	type result struct {
		Parsed *Parsed `json:"parsed,omitempty"`
		Error  string  `json:"error,omitempty"`
	}
	got := make(map[string]result)
	for label, link := range links {
		p, err := ParseLink(link)
		if err != nil {
			got[label] = result{Error: err.Error()}
		} else {
			got[label] = result{Parsed: &p}
		}
	}
	golden.Check(t, name, got)
}
