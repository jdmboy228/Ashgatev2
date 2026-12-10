package mobilecfg

import (
	"net/url"
	"testing"
)

func BenchmarkProfileMask(b *testing.B) {
	extra := `{"downloadSettings":{"address":"198.51.100.20","xhttpSettings":{"path":"/dlsecret"},"realitySettings":{"publicKey":"BBECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","shortId":"cafebabe","password":"secret-password"}}}`
	p := Profile{
		Name: "aeza-xhttp",
		Kind: KindVLESS,
		Link: "vless://b7e2c1a0-4f3a-4c2b-9a11-111111111111@203.0.113.10:443?encryption=none&type=xhttp&security=reality&pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&sid=deadbeef&sni=example.com&path=%2Fsecretpath&fp=chrome&extra=" + url.QueryEscape(extra) + "#aeza",
	}
	const line = "dial tcp 203.0.113.10:443 failed on /secretpath for b7e2c1a0-4f3a-4c2b-9a11-111111111111"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = p.Mask(line)
	}
}
