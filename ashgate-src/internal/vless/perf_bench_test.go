//go:build !race

package vless_test

import (
	"context"
	"fmt"
	"net"
	"testing"

	"ashgate/internal/rubypass"
	"ashgate/internal/vless"
)

const benchUUID = "b7e2c1a0-4f3a-4c2b-9a11-111111111111"

func BenchmarkBridgeStartRUProtection(b *testing.B) {
	params := vless.Params{UUID: benchUUID, Network: "tcp", Security: "none"}
	routing := vless.Routing{
		Direct:       rubypass.BuiltinDomainsASCII(),
		RUProtection: true,
	}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		br, err := vless.ListenWith(ctx, "127.0.0.1:443", params, vless.Inbound{}, routing)
		if err != nil {
			b.Fatal(err)
		}
		br.Close()
	}
}

func BenchmarkBridgeStartPlain(b *testing.B) {
	params := vless.Params{UUID: benchUUID, Network: "tcp", Security: "none"}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		br, err := vless.ListenWith(ctx, "127.0.0.1:443", params, vless.Inbound{}, vless.Routing{})
		if err != nil {
			b.Fatal(err)
		}
		br.Close()
	}
}

func BenchmarkBridgeStartProbe(b *testing.B) {
	params := vless.Params{UUID: benchUUID, Network: "tcp", Security: "none"}
	ctx := vless.WithProbe(context.Background())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		br, err := vless.ListenWith(ctx, "127.0.0.1:443", params, vless.Inbound{}, vless.Routing{})
		if err != nil {
			b.Fatal(err)
		}
		br.Close()
	}
}

func BenchmarkManagerSync3Bridges(b *testing.B) {
	routing := vless.Routing{
		Direct:       rubypass.BuiltinDomainsASCII(),
		RUProtection: true,
	}
	eps := make([]vless.Endpoint, 3)
	for i := range eps {
		eps[i] = vless.Endpoint{
			Name:    fmt.Sprintf("p%d", i),
			Address: net.JoinHostPort("127.0.0.1", fmt.Sprintf("%d", 10443+i)),
			Params:  vless.Params{UUID: benchUUID, Network: "tcp", Security: "none"},
			Routing: routing,
		}
	}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m := vless.NewManager()
		if _, err := m.Sync(ctx, eps); err != nil {
			m.Close()
			b.Fatal(err)
		}
		m.Close()
	}
}
