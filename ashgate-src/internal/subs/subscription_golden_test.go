package subs

import (
	"encoding/base64"
	"strings"
	"testing"

	"ashgate/internal/golden"
)

func TestSubscriptionGoldenParse(t *testing.T) {
	const base = "vless://00000000-0000-4000-8000-000000000001@vpn.example.test"
	const ws = base + "?type=ws&path=%2Fa%3Fb%3D1%26c%3D2#%D0%A2%D0%B5%D1%81%D1%82+1"
	const xhttp = base + ":8443?type=xhttp&security=tls&extra=%7B%22noSSEHeader%22%3Atrue%7D#Two"
	const list = " \ufeff \r\n\t" + ws + " \r\n\r\n# comment\n" + base + "\nhttps://example.com\nvless://broken\n" + xhttp + "\n" + ws + "\n"
	bodies := map[string]string{
		"empty":                  "",
		"blank":                  " \ufeff \n\t\r\n",
		"single":                 base,
		"uppercase":              strings.ToUpper(base),
		"mixed_duplicates":       list,
		"all_invalid":            "vless://broken\n" + base + ":0\n" + base + "?type=bad\n",
		"json_array":             `["` + base + `"]`,
		"bad_base64":             "%%%broken\n==",
		"encoded_without_scheme": base64.StdEncoding.EncodeToString([]byte("one\ntwo")),
		"mixed_encoding":         base64.StdEncoding.EncodeToString([]byte(ws)) + "\n" + base,
		"encoded_other_scheme":   base64.StdEncoding.EncodeToString([]byte("https://example.com\nbroken")),
	}
	// Force both an alphabet-specific character and padding so all four
	// decoders are exercised, even if the links above change.
	payload := "\ufeff" + ws + "\r\n" + xhttp + "????"
	if len(payload)%3 == 0 {
		payload += "x"
	}
	for name, enc := range map[string]*base64.Encoding{
		"standard":     base64.StdEncoding,
		"raw_standard": base64.RawStdEncoding,
		"url":          base64.URLEncoding,
		"raw_url":      base64.RawURLEncoding,
	} {
		encoded := enc.EncodeToString([]byte(payload))
		if !strings.ContainsAny(encoded, "+/-_") {
			t.Fatal("ambiguous base64 fixture")
		}
		bodies[name] = " \ufeff " + encoded[:13] + " \r\n\t" + encoded[13:] + "\n"
	}
	type result struct {
		Entries []Entry `json:"entries"`
		Skipped int     `json:"skipped"`
	}
	got := make(map[string]result)
	for name, body := range bodies {
		entries, skipped := Parse([]byte(body))
		got[name] = result{entries, skipped}
	}
	golden.Check(t, "subscription_parse", got)
}
