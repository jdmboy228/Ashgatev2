package vless

import (
	"context"
	"net"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// StartRaw boots an Xray instance from a JSON document. Tests use it as the VLESS server.
func StartRaw(raw []byte) (func(), error) {
	inst, err := loadAndStart(raw)
	if err != nil {
		return nil, err
	}
	return func() { _ = inst.Close() }, nil
}

// RedirectDialForTest redirects Xray's system dialer for the given "ip:port"
// keys to their target "127.0.0.1:port" values and returns a restore function.
func RedirectDialForTest(redirects map[string]string) func() {
	parsed := make(map[string]xnet.Destination, len(redirects))
	for fromAddr, toAddr := range redirects {
		host, portStr, _ := net.SplitHostPort(toAddr)
		var portNum int
		for i := 0; i < len(portStr); i++ {
			portNum = portNum*10 + int(portStr[i]-'0')
		}
		parsed[fromAddr] = xnet.TCPDestination(xnet.ParseAddress(host), xnet.Port(portNum))
	}
	base := gateDialer{base: &internet.DefaultSystemDialer{}}
	internet.UseAlternativeSystemDialer(redirectDialer{
		base:      base,
		redirects: parsed,
	})
	return func() {
		internet.UseAlternativeSystemDialer(base)
	}
}

type redirectDialer struct {
	base      internet.SystemDialer
	redirects map[string]xnet.Destination
}

func (d redirectDialer) Dial(ctx context.Context, src xnet.Address, dest xnet.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
	if dest.Network == xnet.Network_TCP {
		if target, ok := d.redirects[dest.NetAddr()]; ok {
			dest = target
		}
	}
	return d.base.Dial(ctx, src, dest, sockopt)
}

func (d redirectDialer) DestIpAddress() net.IP { return d.base.DestIpAddress() }

// SetXHTTPRotateHookForTest installs a callback receiving parsed vless.xhttp.rotate
// events and returns a restore function.
func SetXHTTPRotateHookForTest(fn func(msg string, fields map[string]any)) func() {
	setXHTTPRotateHook(fn)
	return func() { setXHTTPRotateHook(nil) }
}

// XHTTPActiveCountForTest returns the current active non-probe XHTTP count.
func XHTTPActiveCountForTest() int32 {
	return xhttpActiveCount.Load()
}
