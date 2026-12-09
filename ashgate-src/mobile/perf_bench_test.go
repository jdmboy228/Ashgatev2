//go:build !race

package mobile

import (
	"bytes"
	"testing"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"

	"ashgate/internal/mobilecfg"
)

func BenchmarkMobileXrayStartRU(b *testing.B) {
	p, err := mobilecfg.FromLink(fakeLink)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		raw, err := mobilecfg.XrayJSONCompact(p, "192.0.2.99", true)
		if err != nil {
			b.Fatal(err)
		}
		raw = bytes.ReplaceAll(raw, []byte(`,"geosite:category-ru"`), nil)
		cfg, err := serial.LoadJSONConfig(bytes.NewReader(raw))
		if err != nil {
			b.Fatal(err)
		}
		inst, err := core.New(cfg)
		if err != nil {
			b.Fatal(err)
		}
		_ = inst.Close()
	}
}
