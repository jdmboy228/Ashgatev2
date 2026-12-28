package subs

import (
	"encoding/base64"
	"strconv"
	"strings"
	"testing"
)

func BenchmarkParseSubscription(b *testing.B) {
	const count = 100
	var lines strings.Builder
	for i := range count {
		network := "tcp"
		if i%2 == 0 {
			network = "xhttp"
		}
		lines.WriteString(link(network, "node-"+strconv.Itoa(i)))
		lines.WriteByte('\n')
	}
	plain := []byte(lines.String())
	for _, tc := range []struct {
		name string
		body []byte
	}{
		{"Plain100", plain},
		{"Base64_100", base64.StdEncoding.AppendEncode(nil, plain)},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(tc.body)))
			for b.Loop() {
				entries, skipped := Parse(tc.body)
				if len(entries) != count || skipped != 0 {
					b.Fatalf("parsed %d entries, skipped %d", len(entries), skipped)
				}
			}
		})
	}
}
