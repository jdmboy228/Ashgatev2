package vless

import (
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
)

type trafficEndpoint struct {
	data                buf.MultiBuffer
	closed, interrupted bool
}

func (e *trafficEndpoint) Close() error                              { e.closed = true; return nil }
func (e *trafficEndpoint) Interrupt()                                { e.interrupted = true }
func (e *trafficEndpoint) ReadMultiBuffer() (buf.MultiBuffer, error) { return e.data, nil }
func (e *trafficEndpoint) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	return e.data, nil
}
func (e *trafficEndpoint) WriteMultiBuffer(buf.MultiBuffer) error { return nil }

func TestProxyBytes(t *testing.T) {
	r := &runInstance{ru: newRUGuard(nil)}
	r.ru.matchRUCIDRs = true
	tx, rx := buf.New(), buf.New()
	defer tx.Release()
	defer rx.Release()
	tx.Extend(7)
	rx.Extend(11)
	in, out := &trafficEndpoint{data: buf.MultiBuffer{tx}}, &trafficEndpoint{}
	response := buf.MultiBuffer{rx}
	for _, tc := range []struct {
		tag, ip string
		direct  bool
	}{
		{tagDNSIn, "203.0.113.8", false},
		{"tun", "87.250.250.242", true},
		{"tun", "203.0.113.8", false},
	} {
		ctx, _ := makeDispatchCtx(tc.tag, xnet.TCPDestination(xnet.ParseAddress(tc.ip), 443), "")
		proxy, direct := &udpCapture{}, &udpCapture{}
		wrapProxyOutbound(proxy, direct, nil, r.ru).Dispatch(ctx, &transport.Link{Reader: in, Writer: out})
		link := proxy.link
		if tc.direct {
			link = direct.link
		}
		if link == nil {
			t.Fatal("wrong outbound")
		}
		timed := link.Reader.(buf.TimeoutReader)
		transfer := func() {
			if _, err := link.Reader.ReadMultiBuffer(); err != nil {
				t.Fatal(err)
			}
			if _, err := timed.ReadMultiBufferTimeout(time.Second); err != nil {
				t.Fatal(err)
			}
			if err := link.Writer.WriteMultiBuffer(response); err != nil {
				t.Fatal(err)
			}
		}
		transfer()
		if tc.direct || tc.tag != "tun" {
			if r.ProxyTxBytes() != 0 || r.ProxyRxBytes() != 0 {
				t.Fatal("counted bypass or probe")
			}
			continue
		}
		if r.ProxyTxBytes() != 14 || r.ProxyRxBytes() != 11 {
			t.Fatalf("tx=%d rx=%d", r.ProxyTxBytes(), r.ProxyRxBytes())
		}
		if n := testing.AllocsPerRun(100, transfer); n != 0 {
			t.Fatalf("allocations per transfer = %v", n)
		}
		for _, endpoint := range []any{link.Reader, link.Writer} {
			if err := common.Interrupt(endpoint); err != nil {
				t.Fatal(err)
			}
			if err := common.Close(endpoint); err != nil {
				t.Fatal(err)
			}
		}
		if !in.closed || !in.interrupted || !out.closed || !out.interrupted {
			t.Fatal("lost close or interrupt")
		}
	}
}
