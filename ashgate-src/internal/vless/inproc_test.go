package vless

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xraylog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/pipe"

	"ashgate/internal/logging"
)

// pipeDialer hands out in-memory connections and keeps their far ends,
// so the test can make the "server" answer on a given connection.
type pipeDialer struct {
	mu   sync.Mutex
	fail error
	far  map[net.Conn]net.Conn
}

func (d *pipeDialer) Dial(context.Context, xnet.Address, xnet.Destination, *internet.SocketConfig) (net.Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.fail != nil {
		return nil, d.fail
	}
	near, far := net.Pipe()
	if d.far == nil {
		d.far = map[net.Conn]net.Conn{}
	}
	d.far[near] = far
	return near, nil
}

func (*pipeDialer) DestIpAddress() net.IP { return nil }

// answer makes the server send its first bytes on c and reads them.
func (d *pipeDialer) answer(t *testing.T, c net.Conn) {
	t.Helper()
	d.mu.Lock()
	far := d.far[c.(*gatedConn).Conn]
	d.mu.Unlock()
	go func() { _, _ = far.Write([]byte{0x16}) }()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
}

// dialMany starts n dials and returns the channel the connections come on.
func dialMany(t *testing.T, d gateDialer, dest xnet.Destination, n int) chan net.Conn {
	out := make(chan net.Conn, n)
	for i := 0; i < n; i++ {
		go func() {
			c, err := d.Dial(context.Background(), nil, dest, nil)
			if err != nil {
				t.Error(err)
				return
			}
			out <- c
		}()
	}
	return out
}

func take(t *testing.T, ch chan net.Conn, n int) []net.Conn {
	t.Helper()
	var got []net.Conn
	for len(got) < n {
		select {
		case c := <-ch:
			got = append(got, c)
		case <-time.After(3 * time.Second):
			t.Fatalf("only %d of %d handshakes started", len(got), n)
		}
	}
	return got
}

func none(t *testing.T, ch chan net.Conn, why string) {
	t.Helper()
	select {
	case c := <-ch:
		_ = c.Close()
		t.Fatal(why)
	case <-time.After(200 * time.Millisecond):
	}
}

// While a VLESS server answers, eight new connections to it handshake at
// once; a slot frees when the server's first bytes arrive. After a failed
// dial, or a handshake that got nothing within gateHold, only two may,
// until a handshake completes again. Other destinations are not limited.
func TestHandshakeGate(t *testing.T) {
	const server = "203.0.113.10:443"
	gateAdd(server)
	t.Cleanup(func() { gateRemove(server) })
	oldHold := gateHold
	t.Cleanup(func() { gateHold = oldHold })
	pd := &pipeDialer{}
	d := gateDialer{base: pd}
	dest := xnet.TCPDestination(xnet.ParseAddress("203.0.113.10"), 443)
	closeAll := func(cs []net.Conn) {
		for _, c := range cs {
			_ = c.Close()
		}
	}

	ch := dialMany(t, d, dest, gateHigh+1)
	first := take(t, ch, gateHigh)
	none(t, ch, "a ninth handshake started while eight were in flight")
	if n := gateInUse(server); n != gateHigh {
		t.Fatalf("slots in use = %d, want %d", n, gateHigh)
	}
	pd.answer(t, first[0])
	closeAll(append(first, take(t, ch, 1)...))
	if n := gateInUse(server); n != 0 {
		t.Fatalf("slots in use after close = %d", n)
	}

	// A refused dial: two at a time.
	pd.mu.Lock()
	pd.fail = errors.New("connection refused")
	pd.mu.Unlock()
	if _, err := d.Dial(context.Background(), nil, dest, nil); err == nil {
		t.Fatal("dial did not fail")
	}
	pd.mu.Lock()
	pd.fail = nil
	pd.mu.Unlock()
	if l := gateLimit(server); l != gateLow {
		t.Fatalf("limit after a failed dial = %d, want %d", l, gateLow)
	}
	ch = dialMany(t, d, dest, 3)
	low := take(t, ch, gateLow)
	none(t, ch, "a third handshake started on a failing server")
	// One completes: back to eight, the waiting one goes.
	pd.answer(t, low[0])
	low = append(low, take(t, ch, 1)...)
	if l := gateLimit(server); l != gateHigh {
		t.Fatalf("limit after an answer = %d, want %d", l, gateHigh)
	}
	closeAll(low)

	// A handshake that hears nothing within gateHold frees its slot and
	// lowers the limit; its late answer lifts it again.
	gateHold = 100 * time.Millisecond
	slow := take(t, dialMany(t, d, dest, 1), 1)[0]
	deadline := time.Now().Add(3 * time.Second)
	for gateInUse(server) != 0 || gateLimit(server) != gateLow {
		if time.Now().After(deadline) {
			t.Fatalf("after gateHold: in use %d, limit %d", gateInUse(server), gateLimit(server))
		}
		time.Sleep(10 * time.Millisecond)
	}
	pd.answer(t, slow)
	if l := gateLimit(server); l != gateHigh {
		t.Fatalf("limit after a late answer = %d, want %d", l, gateHigh)
	}
	_ = slow.Close()
	if n := gateInUse(server); n != 0 {
		t.Fatalf("a timed-out slot was freed twice or not at all: %d", n)
	}

	// Another destination is not gated.
	other := xnet.TCPDestination(xnet.ParseAddress("203.0.113.1"), 443)
	for i := 0; i < gateHigh+2; i++ {
		c, err := d.Dial(context.Background(), nil, other, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
}

// A bridge's dispatch context is the one Xray's SOCKS inbound would give:
// the instance (sniffing needs it), the inbound tag, sniffing only with
// Direct domains, and the policy's timeouts.
func TestBridgeContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	p := Params{UUID: sampleUUID, Network: "tcp", Security: "none"}
	br, err := ListenWith(ctx, "127.0.0.1:9", p, Inbound{}, Routing{Direct: []string{"direct.test"}})
	if err != nil {
		t.Fatal(err)
	}
	defer br.Close()
	pm := br.inst.GetFeature(policy.ManagerType()).(policy.Manager)
	if idle := pm.ForLevel(0).Timeouts.ConnectionIdle; idle != 30*time.Minute {
		t.Fatalf("connIdle %v", idle)
	}
	if to := pm.ForLevel(0).Timeouts; to.UplinkOnly != 2*time.Second || to.DownlinkOnly != 5*time.Second {
		t.Fatalf("uplinkOnly %v downlinkOnly %v", to.UplinkOnly, to.DownlinkOnly)
	}
	if hs := pm.ForLevel(0).Timeouts.Handshake; hs != 60*time.Second {
		t.Fatalf("other timeouts changed: handshake %v", hs)
	}
	got := br.inboundContext(context.Background(), "tls")
	if core.FromContext(got) != br.inst {
		t.Fatal("the instance is not in the context")
	}
	if in := session.InboundFromContext(got); in == nil || in.Tag != tagAshgate {
		t.Fatalf("inbound %+v", in)
	}
	if c := session.ContentFromContext(got); c == nil || !c.SniffingRequest.Enabled || !c.SniffingRequest.RouteOnly {
		t.Fatalf("content %+v", c)
	}
	br.routing.Direct = nil
	if session.ContentFromContext(br.inboundContext(context.Background(), "tls")) != nil {
		t.Fatal("sniffing without Direct domains")
	}
}

func TestDNSServers(t *testing.T) {
	got := DNSServers([]string{"1.1.1.1:53", "8.8.8.8:53", "192.0.2.53:53", "dns.example:53", "1.1.1.1:5353"})
	want := []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query", "tcp://192.0.2.53:53", "tcp://1.1.1.1:5353"}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%v, want %v", got, want)
		}
	}
}

// stuckDispatcher gives every dispatch a link whose uplink pipe nobody
// reads and that holds one buffer, like Xray with a dead server.
type stuckDispatcher struct{ links chan *transport.Link }

func (stuckDispatcher) Type() interface{} { return routing.DispatcherType() }
func (stuckDispatcher) Start() error      { return nil }
func (stuckDispatcher) Close() error      { return nil }
func (d stuckDispatcher) Dispatch(_ context.Context, _ xnet.Destination) (*transport.Link, error) {
	_, upW := pipe.New(pipe.WithSizeLimit(1))
	downR, _ := pipe.New()
	l := &transport.Link{Reader: downR, Writer: upW}
	d.links <- l
	return l, nil
}
func (stuckDispatcher) DispatchLink(context.Context, xnet.Destination, *transport.Link) error {
	return nil
}

func TestUDPSendDoesNotBlockOnStuckServer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s := newUDPSession(ctx, cancel, stuckDispatcher{links: make(chan *transport.Link, 4)})
	dst := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}
	done := make(chan struct{})
	go func() {
		defer close(done)
		// The pipe takes one datagram, the writer holds a second, the
		// queue takes udpSendQueue more; the rest is dropped.
		for i := 0; i < udpSendQueue+50; i++ {
			if err := s.Send(context.Background(), dst, []byte("q")); err != nil {
				t.Error(err)
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Send blocked while the dispatcher is stuck")
	}
	if d := s.Dropped(); d == 0 || d > 50 {
		t.Fatalf("%d datagrams dropped", d)
	}
	closed := make(chan struct{})
	go func() {
		_ = s.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close hangs on a blocked writer")
	}
	if err := s.Send(context.Background(), dst, []byte("q")); err == nil {
		t.Fatal("Send after Close succeeded")
	}
	if n := len(s.out); n != 0 {
		t.Fatalf("%d datagrams left queued after Close", n)
	}
}

type dummyPacketConn struct {
	net.PacketConn
	closed bool
}

func (d *dummyPacketConn) Close() error {
	d.closed = true
	return nil
}

// Stopping a Run tracker immediately closes tracked TCP and UDP sockets
// (keeping *xnet.PacketConnWrapper's concrete type for freedom UDP) and
// aborts in-flight dials.
func TestRunTrackerClosesLiveSockets(t *testing.T) {
	tr := newRunTracker()
	setActiveTracker(tr)
	t.Cleanup(func() { clearActiveTracker(tr) })

	pd := &pipeDialer{}
	d := gateDialer{base: pd}
	dest := xnet.TCPDestination(xnet.ParseAddress("203.0.113.20"), 443)
	tcpConn, err := d.Dial(context.Background(), nil, dest, nil)
	if err != nil {
		t.Fatal(err)
	}

	pc := &dummyPacketConn{}
	udpWrap := &xnet.PacketConnWrapper{PacketConn: pc}
	trackedUDP, err := tr.track(udpWrap)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := trackedUDP.(*xnet.PacketConnWrapper); !ok {
		t.Fatalf("UDP wrapper lost concrete type: %T", trackedUDP)
	}

	// Normal close removes a socket from the tracker immediately.
	shortConn, err := d.Dial(context.Background(), nil, dest, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = shortConn.Close()
	tr.mu.Lock()
	activeBeforeStop := len(tr.conns)
	tr.mu.Unlock()
	if activeBeforeStop != 2 {
		t.Fatalf("active conns = %d, want 2", activeBeforeStop)
	}

	tr.closeAll()
	if !pc.closed {
		t.Fatal("tracked UDP PacketConn was not closed on stop")
	}
	if _, err := tcpConn.Write([]byte("x")); err == nil {
		t.Fatal("tracked TCP conn remained writable after stop")
	}
}

func TestLogHookMarksTunDead(t *testing.T) {
	r := &runInstance{inst: &instance{}, tr: newRunTracker()}
	setActiveRun(r)
	t.Cleanup(func() { clearActiveRun(r) })

	if r.tunDead.Load() {
		t.Fatal("tunDead must start false")
	}
	logHook{}.Handle(fakeMsg("[tun] failed to read a packet: bad file descriptor"))
	if !r.tunDead.Load() {
		t.Fatal("logHook did not mark tunDead on TUN read failure")
	}
	if err := Check(r); err == nil || err.Error() != "VLESS: локальный интерфейс TUN остановился" {
		t.Fatalf("Check with dead TUN = %v", err)
	}

	// Рутинный Info-лог на горячем пути соединений не должен попадать в кольцо диагностики.
	clearLog()
	since := time.Now().Add(-time.Second)
	logHook{}.Handle(&xraylog.GeneralMessage{Severity: xraylog.Severity_Info, Content: "proxy/tun: processing from 10.0.0.1:1234 to example.com:443"})
	if got := RecentLog(since); got != "" {
		t.Fatalf("routine TUN info line was stored in diagnostic ring: %q", got)
	}
}

// TestMaskedDestinationIPv6 keeps one pair of brackets around an IPv6 target
// and preserves the port.
func TestMaskedDestinationIPv6(t *testing.T) {
	cases := []struct {
		addr string
		port xnet.Port
		want string
	}{
		{"2001:db8::1", 443, "[2001:db8:*:*]:443"},
		{"203.0.113.10", 443, "203.0.*.*:443"},
		{"example.com", 443, "e***.com:443"},
	}
	for _, c := range cases {
		d := xnet.TCPDestination(xnet.ParseAddress(c.addr), c.port)
		if got := maskedDestination(d); got != c.want {
			t.Errorf("maskedDestination(%s) = %q, want %q", c.addr, got, c.want)
		}
	}
	if got := maskedDestination(nil); got != "" {
		t.Errorf("maskedDestination(nil) = %q, want empty", got)
	}
}

// TestObserveDNSMarksError checks a failed DNS log line: status is "error"
// (not Xray's "got answer:"), the event is dns.query.failed at WARN, and the
// server host, name and error text are masked.
func TestObserveDNSMarksError(t *testing.T) {
	// A fresh bucket, so a preceding test cannot suppress the event.
	logRates.mu.Lock()
	logRates.b = [rateBuckets]rateBucket{}
	logRates.mu.Unlock()

	var level, component, event string
	var fields map[string]any
	SetLogObserver(func(l, c, e, _ string, f map[string]any) {
		level, component, event, fields = l, c, e, f
	})
	t.Cleanup(func() { SetLogObserver(nil) })

	observeDNS(&xraylog.DNSLog{
		Server: "DOH//dns.example.com",
		Domain: "api.example.com.",
		Status: xraylog.DNSQueried,
		Error:  errors.New("dial tcp 203.0.113.10:443: i/o timeout"),
	})
	if level != "WARN" || component != "dns" || event != logging.EventDNSQueryFailed {
		t.Fatalf("level/component/event = %s/%s/%s", level, component, event)
	}
	if got := fields["status"]; got != "error" {
		t.Errorf("status = %v, want error (not got answer:)", got)
	}
	if got := fields["server"]; got != "d***.example.com" {
		t.Errorf("server = %v, want d***.example.com", got)
	}
	if got := fields["name"]; got != "a***.example.com" {
		t.Errorf("name = %v, want a***.example.com", got)
	}
	if got := fields["err"]; got != "dial tcp 203.0.*.*:443: i/o timeout" {
		t.Errorf("err = %v, want the masked dial error", got)
	}
}

// TestObserveDNSSkipsCancellation keeps a session shutdown out of the log:
// context cancellations are not failed lookups and must not become WARN.
func TestObserveDNSSkipsCancellation(t *testing.T) {
	logRates.mu.Lock()
	logRates.b = [rateBuckets]rateBucket{}
	logRates.mu.Unlock()

	var got int
	SetLogObserver(func(_, _, _, _ string, _ map[string]any) { got++ })
	t.Cleanup(func() { SetLogObserver(nil) })

	for _, err := range []error{
		context.Canceled,
		errors.New("lookup example.com: context canceled"),
		errors.New("operation was canceled"),
	} {
		got = 0
		observeDNS(&xraylog.DNSLog{
			Server: "DOH//dns.example.com",
			Domain: "api.example.com.",
			Status: xraylog.DNSQueried,
			Error:  err,
		})
		if got != 0 {
			t.Fatalf("observeDNS(%v) emitted %d events, want 0", err, got)
		}
	}

	// The same cancellation surfaces as an app/dns warning on some transports.
	got = 0
	observeGeneral(xraylog.Severity_Warning, "[Warning] app/dns: failed to lookup ip for domain example.com: context canceled")
	if got != 0 {
		t.Fatalf("observeGeneral(cancelled app/dns) emitted %d events, want 0", got)
	}
	// A cancellation must not consume the NET budget or count as suppressed,
	// or it would hide a real warning behind it.
	logRates.mu.Lock()
	bucket := logRates.b[rateNet]
	logRates.mu.Unlock()
	if bucket.n != 0 || bucket.sup != 0 {
		t.Fatalf("cancelled app/dns touched the NET bucket: n=%d sup=%d", bucket.n, bucket.sup)
	}
	got = 0
	observeGeneral(xraylog.Severity_Warning, "[Warning] app/dns: failed to lookup ip for domain example.com: i/o timeout")
	if got != 1 {
		t.Fatalf("app/dns warning after a cancellation = %d, want 1", got)
	}

	// A real failure still reaches the log.
	got = 0
	observeDNS(&xraylog.DNSLog{
		Server: "DOH//dns.example.com",
		Domain: "api.example.com.",
		Status: xraylog.DNSQueried,
		Error:  errors.New("dial tcp 203.0.113.10:443: i/o timeout"),
	})
	if got != 1 {
		t.Fatalf("observeDNS(timeout) emitted %d events, want 1", got)
	}
}

// TestObserveGeneralAppDNS pins the app/dns classification: Warning/Error
// become dns.query.failed at WARN, Info stays a masked vless.xray.log DEBUG,
// and a genuine transport error keeps ERROR vless.bridge.failed.
func TestObserveGeneralAppDNS(t *testing.T) {
	// Four events below would stay under logRateMax anyway; resetting the
	// bucket keeps a preceding test from suppressing one of them.
	logRates.mu.Lock()
	logRates.b = [rateBuckets]rateBucket{}
	logRates.mu.Unlock()

	type captured struct {
		level, component, event, message string
	}
	var got []captured
	SetLogObserver(func(l, c, e, m string, _ map[string]any) {
		got = append(got, captured{l, c, e, m})
	})
	t.Cleanup(func() { SetLogObserver(nil) })

	const msg = "[Error] app/dns: failed to lookup ip for domain example.com at server DOH//dns.example.com"
	const masked = "[Error] app/dns: failed to lookup ip for domain e***.com at server DOH//d***.example.com"

	observeGeneral(xraylog.Severity_Error, msg)
	if len(got) != 1 {
		t.Fatalf("got %d events, want 1", len(got))
	}
	if g := got[0]; g.level != "WARN" || g.component != "dns" || g.event != logging.EventDNSQueryFailed || g.message != masked {
		t.Fatalf("app/dns Error = %+v, want WARN dns dns.query.failed with masked text", g)
	}

	got = nil
	observeGeneral(xraylog.Severity_Warning, "[Warning] app/dns: failed to lookup ip for domain example.com at server DOH//dns.example.com")
	if len(got) != 1 {
		t.Fatalf("got %d events, want 1", len(got))
	}
	if g := got[0]; g.level != "WARN" || g.component != "dns" || g.event != logging.EventDNSQueryFailed {
		t.Fatalf("app/dns Warning = %+v, want WARN dns dns.query.failed", g)
	}

	got = nil
	observeGeneral(xraylog.Severity_Info, "[Info] app/dns: failed to lookup ip for domain example.com at server DOH//dns.example.com")
	if len(got) != 1 {
		t.Fatalf("got %d events, want 1", len(got))
	}
	if g := got[0]; g.level != "DEBUG" || g.component != "dns" || g.event != logging.EventVLESSXrayLog {
		t.Fatalf("app/dns Info = %+v, want DEBUG dns vless.xray.log", g)
	}

	got = nil
	observeGeneral(xraylog.Severity_Error, "[Error] proxy/vless/outbound: failed to dial")
	if len(got) != 1 || got[0].level != "ERROR" || got[0].event != logging.EventVLESSBridgeFailed {
		t.Fatalf("transport error = %+v, want ERROR vless.bridge.failed", got)
	}
}

func TestIsDiagnosticInfoSplitHTTP(t *testing.T) {
	cases := []struct {
		name string
		line string
		want bool
	}{
		{
			name: "routine xhttp dialing excluded",
			line: "[Info] [12345] transport/internet/splithttp: XHTTP is dialing to https://example.com/xh",
			want: false,
		},
		{
			name: "routine xhttp dialing with fail in host excluded",
			line: "[Info] [12345] transport/internet/splithttp: XHTTP is dialing to https://fail.example.com/xh",
			want: false,
		},
		{
			name: "splithttp failed to POST kept",
			line: "[Info] [12345] transport/internet/splithttp: failed to POST https://example.com/xh > dial tcp 203.0.113.10:443: i/o timeout",
			want: true,
		},
		{
			name: "splithttp unexpected status kept",
			line: "[Info] [12345] transport/internet/splithttp: unexpected status 404",
			want: true,
		},
		{
			name: "splithttp bad status kept",
			line: "[Info] transport/internet/splithttp: bad status code 502",
			want: true,
		},
		{
			name: "splithttp connection refused kept",
			line: "[Info] splithttp: connection refused",
			want: true,
		},
		{
			name: "splithttp network unreachable kept",
			line: "[Info] splithttp: network is unreachable",
			want: true,
		},
		{
			name: "splithttp EOF kept",
			line: "[Info] transport/internet/splithttp: EOF",
			want: true,
		},
		{
			name: "splithttp reset kept",
			line: "[Info] transport/internet/splithttp: read: connection reset by peer",
			want: true,
		},
		{
			name: "splithttp closed kept",
			line: "[Info] transport/internet/splithttp: upload stream closed",
			want: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := isDiagnosticInfo(c.line); got != c.want {
				t.Fatalf("isDiagnosticInfo(%q) = %v, want %v", c.line, got, c.want)
			}
		})
	}
}

func TestObserveDNSEventAccuracyAndNoDataSeverity(t *testing.T) {
	resetBucket := func() {
		logRates.mu.Lock()
		logRates.b = [rateBuckets]rateBucket{}
		logRates.mu.Unlock()
	}

	var level, component, event string
	var fields map[string]any
	SetLogObserver(func(l, c, e, _ string, f map[string]any) {
		level, component, event, fields = l, c, e, f
	})
	t.Cleanup(func() { SetLogObserver(nil) })

	// 1. Successful localhost query -> dns.query.direct at DEBUG.
	resetBucket()
	observeDNS(&xraylog.DNSLog{
		Server: "localhost",
		Domain: "mail.ru.",
		Status: xraylog.DNSQueried,
	})
	if level != "DEBUG" || component != "dns" || event != logging.EventDNSQueryDirect {
		t.Fatalf("localhost ok: got %s/%s/%s, want DEBUG/dns/%s", level, component, event, logging.EventDNSQueryDirect)
	}

	// 2. Successful remote DoH query -> dns.query.proxy at DEBUG.
	resetBucket()
	observeDNS(&xraylog.DNSLog{
		Server: "DOH//dns.example.com",
		Domain: "api.example.com.",
		Status: xraylog.DNSQueried,
	})
	if level != "DEBUG" || component != "dns" || event != logging.EventDNSQueryProxy {
		t.Fatalf("proxy ok: got %s/%s/%s, want DEBUG/dns/%s", level, component, event, logging.EventDNSQueryProxy)
	}

	// 3. Normal empty/no-record answers -> DEBUG with status="nodata", err populated, and direct/proxy event.
	for _, tc := range []struct {
		name      string
		server    string
		errText   string
		wantEvent string
	}{
		{"record not found proxy", "DOH//dns.example.com", "app/dns: record not found", logging.EventDNSQueryProxy},
		{"empty response proxy", "DOH//dns.example.com", "features/dns: empty response", logging.EventDNSQueryProxy},
		{"record not found local", "localhost", "app/dns: record not found", logging.EventDNSQueryDirect},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetBucket()
			level, component, event, fields = "", "", "", nil
			observeDNS(&xraylog.DNSLog{
				Server: tc.server,
				Domain: "api.example.com.",
				Status: xraylog.DNSQueried,
				Error:  errors.New(tc.errText),
			})
			if level != "DEBUG" || component != "dns" || event != tc.wantEvent {
				t.Fatalf("got %s/%s/%s, want DEBUG/dns/%s", level, component, event, tc.wantEvent)
			}
			if got := fields["status"]; got != "nodata" {
				t.Fatalf("status = %v, want nodata", got)
			}
			if got, _ := fields["err"].(string); !strings.Contains(got, tc.errText) {
				t.Fatalf("err = %q, want substring %q", got, tc.errText)
			}
		})
	}

	// 4. Real DNS transport error -> WARN dns.query.failed with status="error".
	resetBucket()
	level, component, event, fields = "", "", "", nil
	observeDNS(&xraylog.DNSLog{
		Server: "localhost",
		Domain: "api.example.com.",
		Status: xraylog.DNSQueried,
		Error:  errors.New("read udp 127.0.0.1:53: i/o timeout"),
	})
	if level != "WARN" || component != "dns" || event != logging.EventDNSQueryFailed {
		t.Fatalf("real transport error: got %s/%s/%s, want WARN/dns/%s", level, component, event, logging.EventDNSQueryFailed)
	}
	if got := fields["status"]; got != "error" {
		t.Fatalf("status = %v, want error", got)
	}
}

type fakeMsg string

func (m fakeMsg) String() string { return string(m) }

// TestBridgeCloseInterruptsBlockedXHTTPRead reproduces the ServerStall failure:
// an in-flight XHTTP DialTCP read stuck on a blackholed server must fail as
// soon as Bridge.Close runs on failover, instead of hanging until the client's
// HTTP timeout.
func TestBridgeCloseInterruptsBlockedXHTTPRead(t *testing.T) {
	bh, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer bh.Close()
	go func() {
		for {
			c, err := bh.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	p := Params{UUID: sampleUUID, Network: "xhttp", Security: "none", Path: "/"}
	br, err := Listen(ctx, bh.Addr().String(), p, Inbound{})
	if err != nil {
		t.Fatal(err)
	}
	defer br.Close()

	c, err := DialTCP(br.Addr, "198.51.100.10", 18080)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("GET / HTTP/1.1\r\nHost: test\r\n\r\n")); err != nil {
		t.Fatal(err)
	}

	readErr := make(chan error, 1)
	go func() {
		_, err := c.Read(make([]byte, 64))
		readErr <- err
	}()

	time.Sleep(150 * time.Millisecond)
	t0 := time.Now()
	br.Close()

	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("Read returned nil error after Bridge.Close")
		}
		if d := time.Since(t0); d > 2*time.Second {
			t.Fatalf("Read took %s after Bridge.Close, want <= 2s", d)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Read stayed blocked on blackholed XHTTP bridge after Bridge.Close")
	}
}

// TestTCPConnReadCloseRace verifies that concurrent Read (draining buffered
// MultiBuffer chunks from c.left) and Close (releasing c.left back to Xray's
// buffer pool) do not data-race or double-release buffers.
func TestTCPConnReadCloseRace(t *testing.T) {
	payload := make([]byte, 4096)
	for i := range payload {
		payload[i] = byte(i)
	}
	for iter := 0; iter < 200; iter++ {
		r, w := pipe.New(pipe.WithSizeLimit(64 * 1024))
		b := buf.New()
		_, _ = b.Write(payload)
		if err := w.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			t.Fatal(err)
		}
		_, cancel := context.WithCancel(context.Background())
		c := &tcpConn{r: r, w: w, cancel: cancel, ob: &session.Outbound{}}

		// Prime c.left with remaining bytes from the MultiBuffer.
		tmp := make([]byte, 16)
		if n, err := c.Read(tmp); err != nil || n != 16 {
			t.Fatalf("prime Read: n=%d err=%v", n, err)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			scratch := make([]byte, 16)
			for {
				if _, err := c.Read(scratch); err != nil {
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			_ = c.Close()
		}()
		close(start)
		wg.Wait()
	}
}

func TestInstanceTrackerPrecedesActive(t *testing.T) {
	global, local := newRunTracker(), newRunTracker()
	inst := &instance{}
	setActiveTracker(global)
	trackerMu.Lock()
	instanceTrackers[inst] = local
	trackerMu.Unlock()
	defer func() {
		trackerMu.Lock()
		delete(instanceTrackers, inst)
		trackerMu.Unlock()
		clearActiveTracker(global)
		global.closeAll()
		local.closeAll()
	}()
	ctx := context.WithValue(context.Background(), core.XrayKey(1), inst)
	if trackerForContext(ctx) != local || trackerForContext(context.Background()) != global {
		t.Fatal("wrong tracker selected")
	}
	local.closeAll()
	a, b := net.Pipe()
	defer b.Close()
	if _, err := trackerForContext(ctx).track(a); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("track returned %v", err)
	}
	_ = b.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := b.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("rejected socket not closed: %v", err)
	}
}

type partialDialer struct {
	pipeDialer
	conn net.Conn
}

func (d *partialDialer) Dial(context.Context, xnet.Address, xnet.Destination, *internet.SocketConfig) (net.Conn, error) {
	return d.conn, io.ErrUnexpectedEOF
}

func TestGateDialerClosesPartialConnection(t *testing.T) {
	dest := xnet.TCPDestination(xnet.ParseAddress("203.0.113.198"), 443)
	for _, gated := range []bool{false, true} {
		if gated {
			gateAdd(dest.NetAddr())
			defer gateRemove(dest.NetAddr())
		}
		a, b := net.Pipe()
		defer b.Close()
		d := gateDialer{base: &partialDialer{conn: a}}
		if _, err := d.Dial(context.Background(), nil, dest, nil); err != io.ErrUnexpectedEOF {
			t.Fatal(err)
		}
		_ = b.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := b.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("gated=%t: %v", gated, err)
		}
	}
}
