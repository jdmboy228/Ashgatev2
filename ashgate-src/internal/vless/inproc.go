package vless

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"ashgate/internal/logging"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xctx "github.com/xtls/xray-core/common/ctx"
	xnet "github.com/xtls/xray-core/common/net"
	pudp "github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport/internet"
	iudp "github.com/xtls/xray-core/transport/internet/udp"
	"github.com/xtls/xray-core/transport/pipe"
)

// ErrBridgeNotRunning reports that no local VLESS bridge is registered for the
// requested private address.
var ErrBridgeNotRunning = errors.New("VLESS: локальный мост не запущен")

const (
	// supersededTTL keeps an old private bridge address aliased to its
	// replacement so flows that captured the old Proxy.Local before Engine.Apply
	// still dial seamlessly through the new bridge.
	supersededTTL = 30 * time.Second
	maxSuperseded = 256
	// swapWaitTimeout caps how long a dial waits for a fixed-port bridge
	// restart to publish its replacement before failing.
	swapWaitTimeout = 3 * time.Second
)

type supersededEntry struct {
	nextAddr string
	expires  time.Time
}

// Running bridges by their private SOCKS5 address, for DialTCP and DialUDP.
var (
	bridgesMu  sync.Mutex
	bridges    = map[string]*Bridge{}
	superseded = map[string]supersededEntry{}
	swapping   = map[string]chan struct{}{}
)

func register(b *Bridge) {
	bridgesMu.Lock()
	bridges[b.Addr] = b
	delete(superseded, b.Addr)
	bridgesMu.Unlock()
	if b.inst != nil && b.tr != nil {
		trackerMu.Lock()
		instanceTrackers[b.inst] = b.tr
		trackerMu.Unlock()
	}
	if b.isXHTTP && !b.isProbe {
		xhttpActiveCount.Add(1)
	}
	gateAdd(b.server)
}

func unregister(b *Bridge) {
	bridgesMu.Lock()
	if bridges[b.Addr] == b {
		delete(bridges, b.Addr)
	}
	bridgesMu.Unlock()
	if b.inst != nil {
		trackerMu.Lock()
		delete(instanceTrackers, b.inst)
		trackerMu.Unlock()
	}
	if b.isXHTTP && !b.isProbe {
		xhttpActiveCount.Add(-1)
	}
	gateRemove(b.server)
}

// beginSwap marks oldAddr as being restarted (break-before-make for fixed
// published ports). Concurrent dials to oldAddr wait until the returned done
// function is called (after markSuperseded registers the replacement).
func beginSwap(oldAddr string) func() {
	if oldAddr == "" {
		return func() {}
	}
	ch := make(chan struct{})
	bridgesMu.Lock()
	swapping[oldAddr] = ch
	bridgesMu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			bridgesMu.Lock()
			if swapping[oldAddr] == ch {
				delete(swapping, oldAddr)
			}
			bridgesMu.Unlock()
			close(ch)
		})
	}
}

// markSuperseded aliases oldAddr to newAddr for supersededTTL so in-flight
// flows holding the previous Proxy.Local route straight to the new bridge.
func markSuperseded(oldAddr, newAddr string) {
	if oldAddr == "" || newAddr == "" || oldAddr == newAddr {
		return
	}
	now := time.Now()
	exp := now.Add(supersededTTL)
	bridgesMu.Lock()
	if _, exists := superseded[oldAddr]; !exists && len(superseded) >= maxSuperseded {
		for k, v := range superseded {
			if now.After(v.expires) {
				delete(superseded, k)
			}
		}
		if len(superseded) >= maxSuperseded {
			var oldestKey string
			var oldestExp time.Time
			first := true
			for k, v := range superseded {
				if first || v.expires.Before(oldestExp) {
					oldestKey, oldestExp, first = k, v.expires, false
				}
			}
			if !first {
				delete(superseded, oldestKey)
			}
		}
	}
	superseded[oldAddr] = supersededEntry{nextAddr: newAddr, expires: exp}
	// Path compression: repoint any active aliases that targeted oldAddr.
	for k, v := range superseded {
		if k != oldAddr && v.nextAddr == oldAddr {
			v.nextAddr = newAddr
			superseded[k] = v
		}
	}
	bridgesMu.Unlock()
}

func resolveBridgeLocked(addr string, now time.Time) (*Bridge, chan struct{}) {
	cur := addr
	for hops := 0; hops < 8; hops++ {
		ent, ok := superseded[cur]
		if !ok {
			break
		}
		if now.After(ent.expires) {
			delete(superseded, cur)
			break
		}
		cur = ent.nextAddr
	}
	if b := bridges[cur]; b != nil && b.inst != nil {
		return b, nil
	}
	if ch := swapping[cur]; ch != nil {
		return nil, ch
	}
	if cur != addr {
		if ch := swapping[addr]; ch != nil {
			return nil, ch
		}
	}
	return nil, nil
}

// dispatcherAt is the Xray dispatcher of the bridge whose private SOCKS5
// inbound is addr, following active replacement aliases and waiting briefly
// if a fixed-port bridge is mid-swap.
func dispatcherAt(ctx context.Context, addr string) (*Bridge, routing.Dispatcher, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		bridgesMu.Lock()
		b, waitCh := resolveBridgeLocked(addr, time.Now())
		bridgesMu.Unlock()
		if b != nil {
			d, ok := b.inst.GetFeature(routing.DispatcherType()).(routing.Dispatcher)
			if ok {
				return b, d, nil
			}
			return nil, nil, ErrBridgeNotRunning
		}
		if waitCh == nil {
			return nil, nil, ErrBridgeNotRunning
		}
		if timer == nil {
			timer = time.NewTimer(swapWaitTimeout)
		}
		select {
		case <-waitCh:
			continue
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-timer.C:
			return nil, nil, ErrBridgeNotRunning
		}
	}
}

// inboundContext is what Xray's SOCKS inbound gives a connection: the
// instance, a session id, Ashgate's inbound tag (the routing rules match
// it), its buffer policy, and sniffing for sniff when the bridge has Direct
// domains: route by the name the program asked for, keep the IP it chose.
func (b *Bridge) inboundContext(ctx context.Context, sniff ...string) context.Context {
	// core.Dial does the same: sniffing and the DNS outbound's dialerProxy
	// look the instance up in the context.
	ctx = context.WithValue(ctx, core.XrayKey(1), b.inst)
	ctx = xctx.ContextWithID(ctx, session.NewID())
	// CanSpliceCopy 3: there is no socket on this side to splice into.
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: tagAshgate, Name: "socks", CanSpliceCopy: 3})
	if len(b.routing.Direct) > 0 || b.routing.RUProtection || b.routing.OnRUTraffic != nil {
		ctx = session.ContextWithContent(ctx, &session.Content{SniffingRequest: session.SniffingRequest{
			Enabled: true, OverrideDestinationForProtocol: sniff, RouteOnly: true,
		}})
	}
	if pm, ok := b.inst.GetFeature(policy.ManagerType()).(policy.Manager); ok {
		ctx = policy.ContextWithBufferPolicy(ctx, pm.ForLevel(0).Buffer)
	}
	return ctx
}

// DialTCP connects to host:port through the bridge whose private SOCKS5
// inbound is addr, inside this process: no second loopback connection for
// capture to see and no SOCKS5 handshake. It is routed like that inbound.
// Like the inbound, it succeeds before Xray reaches the server: a server
// that cannot be reached shows as a read error with nothing read.
func DialTCP(addr, host string, port uint16) (net.Conn, error) {
	return DialTCPContext(context.Background(), addr, host, port)
}

// DialTCPContext is DialTCP with a caller context used while waiting for an
// in-flight fixed-port bridge swap.
func DialTCPContext(ctx context.Context, addr, host string, port uint16) (net.Conn, error) {
	b, d, err := dispatcherAt(ctx, addr)
	if err != nil {
		return nil, err
	}
	if host == "" || port == 0 {
		return nil, errors.New("VLESS: неверный адрес назначения")
	}
	// The connection's context lives until Close or until the bridge itself
	// closes (for example on failover), so replaced-server relays end at once.
	connCtx, cancel := context.WithCancel(b.parentCtx())
	c := &tcpConn{cancel: cancel, ob: &session.Outbound{}, bridge: b}
	connCtx = b.inboundContext(connCtx, "http", "tls", "quic")
	connCtx = session.ContextWithOutbounds(connCtx, []*session.Outbound{c.ob})
	connCtx = session.TrackedConnectionError(connCtx, c)
	link, err := d.Dispatch(connCtx, xnet.TCPDestination(xnet.ParseAddress(host), xnet.Port(port)))
	if err != nil {
		cancel()
		return nil, err
	}
	r, ok := link.Reader.(*pipe.Reader)
	if !ok {
		cancel()
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
		return nil, errors.New("VLESS: неожиданный канал Xray")
	}
	c.r, c.w = r, link.Writer
	c.remote = &net.TCPAddr{IP: net.ParseIP(host), Port: int(port)}
	// Interrupt the pipes directly when the bridge closes: transports like
	// XHTTP may stay blocked on a blackholed socket even after ctx cancels.
	c.mu.Lock()
	if !c.closed {
		c.stopAfter = context.AfterFunc(b.parentCtx(), func() {
			defer logging.Recover(context.Background(), "vless.conn_stop")
			_ = c.Close()
		})
	}
	c.mu.Unlock()
	return c, nil
}

// dialInstance opens an in-process TCP connection through inst with the given
// inbound tag (e.g. "tun"), routed by inst's routing table.
func dialInstance(parent context.Context, inst *instance, inboundTag, host string, port uint16) (net.Conn, error) {
	if inst == nil {
		return nil, errors.New("VLESS: локальный мост не запущен")
	}
	d, ok := inst.GetFeature(routing.DispatcherType()).(routing.Dispatcher)
	if !ok {
		return nil, errors.New("VLESS: локальный мост не запущен")
	}
	if host == "" || port == 0 {
		return nil, errors.New("VLESS: неверный адрес назначения")
	}
	ctx, cancel := context.WithCancel(parent)
	c := &tcpConn{cancel: cancel, ob: &session.Outbound{}}
	ctx = context.WithValue(ctx, core.XrayKey(1), inst)
	ctx = xctx.ContextWithID(ctx, session.NewID())
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: inboundTag, Name: inboundTag, CanSpliceCopy: 3})
	if pm, ok := inst.GetFeature(policy.ManagerType()).(policy.Manager); ok {
		ctx = policy.ContextWithBufferPolicy(ctx, pm.ForLevel(0).Buffer)
	}
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{c.ob})
	ctx = session.TrackedConnectionError(ctx, c)
	link, err := d.Dispatch(ctx, xnet.TCPDestination(xnet.ParseAddress(host), xnet.Port(port)))
	if err != nil {
		cancel()
		return nil, err
	}
	r, ok := link.Reader.(*pipe.Reader)
	if !ok {
		cancel()
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
		return nil, errors.New("VLESS: неожиданный канал Xray")
	}
	c.r, c.w = r, link.Writer
	c.remote = &net.TCPAddr{IP: net.ParseIP(host), Port: int(port)}
	return c, nil
}

// errWake makes a Read blocked in the pipe look at its deadline again.
var errWake = errors.New("vless: wake")

// tcpConn is one TCP connection dispatched into Xray. Reads drain the
// downlink pipe, writes fill the uplink pipe.
type tcpConn struct {
	r      *pipe.Reader
	w      buf.Writer
	ob     *session.Outbound
	bridge *Bridge
	cancel context.CancelFunc
	remote net.Addr

	direct atomic.Bool
	domain atomic.Pointer[string]

	mu        sync.Mutex
	left      buf.MultiBuffer
	routed    bool
	closed    bool
	stopAfter func() bool
	reading   bool
	rdl, wdl time.Time
	rtimer   *time.Timer
	writing  bool
	wlate    bool
	wtimer   *time.Timer
	failed   error
	once     sync.Once
}

// SubmitError takes the outbound's failure (session.TrackedConnectionError)
// so that Read returns it instead of a bare closed pipe.
func (c *tcpConn) SubmitError(err error) {
	c.mu.Lock()
	if c.failed == nil {
		c.failed = err
	}
	c.mu.Unlock()
}

func (c *tcpConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		c.mu.Lock()
		if !c.left.IsEmpty() {
			var n int
			c.left, n = buf.SplitBytes(c.left, p)
			c.mu.Unlock()
			return n, nil
		}
		if c.closed {
			c.mu.Unlock()
			return 0, net.ErrClosed
		}
		if passed(c.rdl) {
			c.mu.Unlock()
			return 0, timeout("read")
		}
		c.reading = true
		c.mu.Unlock()

		mb, err := c.r.ReadMultiBuffer()

		c.mu.Lock()
		c.reading = false
		closed, failed := c.closed, c.failed
		if err == errWake {
			c.mu.Unlock()
			buf.ReleaseMulti(mb)
			continue
		}
		if err != nil {
			if !closed && !c.routed {
				c.routed = true
				c.direct.Store(c.ob.Tag == tagDirect)
				if dom := outboundDomain(c.ob); dom != "" {
					c.domain.Store(&dom)
				}
			}
			c.mu.Unlock()
			buf.ReleaseMulti(mb)
			switch {
			case closed:
				return 0, net.ErrClosed
			case failed != nil && !errors.Is(err, io.EOF):
				return 0, failed
			}
			return 0, err
		}
		if closed {
			c.mu.Unlock()
			buf.ReleaseMulti(mb)
			return 0, net.ErrClosed
		}
		if !c.routed {
			// Xray set the outbound tag before the first bytes went into
			// the pipe, whose lock orders it before this read.
			c.routed = true
			c.direct.Store(c.ob.Tag == tagDirect)
			if dom := outboundDomain(c.ob); dom != "" {
				c.domain.Store(&dom)
			}
		}
		if mb.IsEmpty() {
			c.mu.Unlock()
			buf.ReleaseMulti(mb)
			continue
		}
		var n int
		c.left, n = buf.SplitBytes(mb, p)
		c.mu.Unlock()
		return n, nil
	}
}

// Direct reports that the connection left through the direct outbound (a
// Direct domain), so its answers say nothing about the VLESS server. It is
// known once something was read.
func (c *tcpConn) Direct() bool { return c.direct.Load() }

// BridgeClosed reports that the local VLESS bridge carrying this connection
// was explicitly closed by Ashgate (for example during a planned bridge swap
// or shutdown), so an unanswered close must not be blamed on the remote server.
func (c *tcpConn) BridgeClosed() bool { return c.bridge.isClosed() }

// Domain reports the sniffed or requested domain for the connection, if known
// once something was read.
func (c *tcpConn) Domain() string {
	if p := c.domain.Load(); p != nil {
		return *p
	}
	return ""
}

func outboundDomain(ob *session.Outbound) string {
	if ob == nil {
		return ""
	}
	if ob.RouteTarget.IsValid() && ob.RouteTarget.Address != nil && ob.RouteTarget.Address.Family().IsDomain() {
		return ob.RouteTarget.Address.Domain()
	}
	if ob.Target.IsValid() && ob.Target.Address != nil && ob.Target.Address.Family().IsDomain() {
		return ob.Target.Address.Domain()
	}
	if ob.OriginalTarget.IsValid() && ob.OriginalTarget.Address != nil && ob.OriginalTarget.Address.Family().IsDomain() {
		return ob.OriginalTarget.Address.Domain()
	}
	return ""
}

func (c *tcpConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		c.mu.Unlock()
		return 0, nil
	}
	if passed(c.wdl) {
		c.mu.Unlock()
		return 0, timeout("write")
	}
	// The pipe blocks a write only while Xray has a full buffer queued.
	// Nobody can tell how much of p went, so a deadline then breaks the
	// upload. The write timer acts only while writing is set, under mu, so
	// it cannot interrupt a Write that has finished.
	c.writing, c.wlate = true, false
	c.mu.Unlock()
	err := c.w.WriteMultiBuffer(buf.MergeBytes(nil, p))
	c.mu.Lock()
	c.writing = false
	closed, late := c.closed, c.wlate
	c.wlate = false
	c.mu.Unlock()
	if err != nil {
		switch {
		case closed:
			return 0, net.ErrClosed
		case late:
			return 0, timeout("write")
		}
		return 0, err
	}
	return len(p), nil
}

// CloseWrite ends the upload: the server gets EOF, the download goes on
// (engine/tcp.go relies on it for half-closed connections).
func (c *tcpConn) CloseWrite() error {
	return common.Close(c.w)
}

// Close ends the session in Xray.
func (c *tcpConn) Close() error {
	c.once.Do(func() {
		c.mu.Lock()
		c.closed = true
		stopAfter := c.stopAfter
		c.stopAfter = nil
		if c.rtimer != nil {
			c.rtimer.Stop()
		}
		if c.wtimer != nil {
			c.wtimer.Stop()
		}
		left := c.left
		c.left = nil
		c.mu.Unlock()
		if len(left) > 0 {
			buf.ReleaseMulti(left)
		}
		if stopAfter != nil {
			stopAfter()
		}
		c.cancel()
		common.Interrupt(c.r)
		common.Interrupt(c.w)
	})
	return nil
}

func (c *tcpConn) LocalAddr() net.Addr  { return &net.TCPAddr{IP: net.IPv4zero} }
func (c *tcpConn) RemoteAddr() net.Addr { return c.remote }

func (c *tcpConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *tcpConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	c.rdl = t
	if c.rtimer != nil {
		c.rtimer.Stop()
		c.rtimer = nil
	}
	switch {
	case t.IsZero():
	case passed(t):
		c.wakeLocked()
	default:
		c.rtimer = time.AfterFunc(time.Until(t), func() {
			defer logging.Recover(context.Background(), "vless.read_deadline")
			c.mu.Lock()
			c.wakeLocked()
			c.mu.Unlock()
		})
	}
	return nil
}

func (c *tcpConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	c.wdl = t
	if c.wtimer != nil {
		c.wtimer.Stop()
		c.wtimer = nil
	}
	switch {
	case t.IsZero():
	case passed(t):
		c.interruptWriteLocked()
	default:
		c.wtimer = time.AfterFunc(time.Until(t), func() {
			defer logging.Recover(context.Background(), "vless.write_deadline")
			c.mu.Lock()
			c.interruptWriteLocked()
			c.mu.Unlock()
		})
	}
	return nil
}

// interruptWriteLocked breaks a Write blocked in the pipe; with none in
// progress it does nothing.
func (c *tcpConn) interruptWriteLocked() {
	if c.writing && !c.closed && passed(c.wdl) {
		c.wlate = true
		common.Interrupt(c.w)
	}
}

// wakeLocked makes a Read blocked in the pipe return errWake. Only this
// connection sends on the pipe's one-slot error channel, and it empties
// the slot first, so the send never blocks.
func (c *tcpConn) wakeLocked() {
	if c.reading {
		_ = c.r.Recover()
		c.r.ReturnAnError(errWake)
	}
}

func passed(t time.Time) bool { return !t.IsZero() && !time.Now().Before(t) }

func timeout(op string) error {
	return &net.OpError{Op: op, Net: "vless", Err: os.ErrDeadlineExceeded}
}

// udpQueue is how many replies may wait for Recv. When it is full, Xray's
// reader waits as well, and the pipe behind it holds the server back,
// instead of dropping datagrams like core.DialUDP's 16-slot cache did.
// 128 slots of up to buf.Size (8 KiB) put one flow's two queues at ~2 MiB
// worst case, while still absorbing a QUIC or game burst losslessly.
const udpQueue = 128

// udpSendQueue is how many datagrams may wait for the writer. Dispatch
// blocks in Xray's size-limited pipe while the server is slow or gone, so
// Send queues instead and drops when the queue is full, as a UDP socket
// with a full send buffer would.
const udpSendQueue = 128

// UDPSession carries one capture flow's UDP through a bridge inside this
// process. The bridge's SOCKS5 inbound has no UDP ASSOCIATE, so no local
// UDP port exists that another program could send to.
type UDPSession struct {
	d      *iudp.Dispatcher
	ctx    context.Context
	cancel context.CancelFunc
	in     chan *pudp.Packet
	out    chan *buf.Buffer
	done      chan struct{}
	once      sync.Once
	afterMu   sync.Mutex
	closed    bool
	stopAfter func() bool
	// dropped counts datagrams that Send dropped on a full queue.
	dropped atomic.Uint64
}

// DialUDP opens a UDP session through the bridge whose private SOCKS5
// inbound is addr. It is routed like that inbound: port 53 to Xray's DNS,
// Direct domains (QUIC) to the direct outbound.
func DialUDP(addr string) (*UDPSession, error) {
	return DialUDPContext(context.Background(), addr)
}

// DialUDPContext is DialUDP with a caller context used while waiting for an
// in-flight fixed-port bridge swap.
func DialUDPContext(ctx context.Context, addr string) (*UDPSession, error) {
	b, d, err := dispatcherAt(ctx, addr)
	if err != nil {
		return nil, err
	}
	// The session lives until Close or until the bridge closes.
	sessCtx, cancel := context.WithCancel(b.parentCtx())
	s := newUDPSession(b.inboundContext(sessCtx, "quic"), cancel, d)
	s.afterMu.Lock()
	if !s.closed {
		s.stopAfter = context.AfterFunc(b.parentCtx(), func() {
			defer logging.Recover(context.Background(), "vless.udp_stop")
			_ = s.Close()
		})
	}
	s.afterMu.Unlock()
	return s, nil
}

// newUDPSession starts a session on d; cancel ends ctx.
func newUDPSession(ctx context.Context, cancel context.CancelFunc, d routing.Dispatcher) *UDPSession {
	s := &UDPSession{
		ctx:    ctx,
		cancel: cancel,
		in:     make(chan *pudp.Packet, udpQueue),
		out:    make(chan *buf.Buffer, udpSendQueue),
		done:   make(chan struct{}),
	}
	// The dispatcher keeps one link for every destination. A session is
	// one capture flow, so routing by its first destination is right.
	s.d = iudp.NewDispatcher(d, s.deliver)
	go s.writeLoop()
	return s
}

// writeLoop is the only caller of Dispatch, which may block on Xray's pipe.
// Close interrupts that write.
func (s *UDPSession) writeLoop() {
	defer logging.Recover(s.ctx, "vless.udp_write")
	for {
		select {
		case <-s.done:
			return
		case b := <-s.out:
			select {
			case <-s.done:
				b.Release()
				return
			default:
			}
			s.d.Dispatch(s.ctx, *b.UDP, b)
		}
	}
}

// drainOut releases the datagrams nobody will write.
func (s *UDPSession) drainOut() {
	for {
		select {
		case b := <-s.out:
			b.Release()
		default:
			return
		}
	}
}

// Dropped is how many datagrams Send dropped because the server did not
// take the earlier ones.
func (s *UDPSession) Dropped() uint64 { return s.dropped.Load() }

// deliver queues one reply. It runs in Xray's reader and waits while the
// queue is full.
func (s *UDPSession) deliver(_ context.Context, p *pudp.Packet) {
	select {
	case <-s.done:
		p.Payload.Release()
		return
	default:
	}
	select {
	case s.in <- p:
	case <-s.done:
		p.Payload.Release()
	}
}

// Send queues one datagram for dst and never waits for Xray. When the queue
// is full the datagram is dropped and counted; that is not an error, as for
// any UDP send.
func (s *UDPSession) Send(_ context.Context, dst *net.UDPAddr, payload []byte) error {
	select {
	case <-s.done:
		return net.ErrClosed
	default:
	}
	b := buf.New()
	n := copy(b.Extend(buf.Size), payload)
	b.Resize(0, int32(n))
	dest := xnet.DestinationFromAddr(dst)
	b.UDP = &dest
	select {
	case s.out <- b:
		select {
		case <-s.done:
			// Close drained the queue before this datagram joined it.
			s.drainOut()
		default:
		}
	default:
		b.Release()
		s.dropped.Add(1)
	}
	return nil
}

// Recv returns the next reply.
func (s *UDPSession) Recv(ctx context.Context) (*net.UDPAddr, []byte, error) {
	var p *pudp.Packet
	select {
	case <-s.done:
		return nil, nil, io.EOF
	default:
	}
	select {
	case p = <-s.in:
	case <-s.done:
		return nil, nil, io.EOF
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
	data := append([]byte(nil), p.Payload.Bytes()...)
	p.Payload.Release()
	from := &net.UDPAddr{Port: int(p.Source.Port)}
	if a := p.Source.Address; a != nil && a.Family().IsIP() {
		from.IP = a.IP()
	}
	return from, data, nil
}

// Close ends the session and drops the replies nobody read.
func (s *UDPSession) Close() error {
	s.once.Do(func() {
		s.afterMu.Lock()
		s.closed = true
		stopAfter := s.stopAfter
		s.stopAfter = nil
		s.afterMu.Unlock()
		if stopAfter != nil {
			stopAfter()
		}
		close(s.done)
		s.cancel()
		s.d.RemoveRay()
		s.drainOut()
		for {
			select {
			case p := <-s.in:
				p.Payload.Release()
			default:
				return
			}
		}
	})
	return nil
}

// The handshake gate keeps reconnect storms off the VLESS servers: only a
// few new connections to one server handshake at a time. A slot is held
// from the dial until the server's first bytes arrive (the end of the
// TLS/REALITY handshake), the connection closes, or gateHold passes.
// While the server answers, gateHigh may handshake at once: with
// RAW+Vision every app connection is a handshake of its own, and a page
// load opens dozens. After a failed dial, or a slot freed by gateHold with
// nothing read, only gateLow may, until a handshake completes again.
// Retries go through Xray unchanged, so fingerprint and SNI never vary.
const (
	gateHigh = 8
	gateLow  = 2
)

// gateHold is a variable for tests.
var gateHold = 10 * time.Second

var (
	gateMu sync.Mutex
	gates  = map[string]*gate{}
)

type gate struct {
	refs int // under gateMu

	mu    sync.Mutex
	busy  int
	limit int
	free  chan struct{} // closed and replaced when a slot frees or the limit rises
}

func init() {
	internet.UseAlternativeSystemDialer(gateDialer{base: &internet.DefaultSystemDialer{}})
}

func gateAdd(server string) {
	gateMu.Lock()
	defer gateMu.Unlock()
	g := gates[server]
	if g == nil {
		g = &gate{limit: gateHigh, free: make(chan struct{})}
		gates[server] = g
	}
	g.refs++
}

func gateRemove(server string) {
	gateMu.Lock()
	defer gateMu.Unlock()
	if g := gates[server]; g != nil {
		if g.refs--; g.refs <= 0 {
			delete(gates, server)
		}
	}
}

func gateFor(dest xnet.Destination) *gate {
	if dest.Network != xnet.Network_TCP {
		return nil
	}
	gateMu.Lock()
	defer gateMu.Unlock()
	return gates[dest.NetAddr()]
}

func (g *gate) acquire(ctx context.Context) error {
	for {
		g.mu.Lock()
		if g.busy < g.limit {
			g.busy++
			g.mu.Unlock()
			return nil
		}
		free := g.free
		g.mu.Unlock()
		select {
		case <-free:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (g *gate) wakeLocked() {
	close(g.free)
	g.free = make(chan struct{})
}

// release frees a slot; failed lowers the limit to gateLow.
func (g *gate) release(failed bool) {
	g.mu.Lock()
	g.busy--
	if failed {
		g.limit = gateLow
	}
	g.wakeLocked()
	g.mu.Unlock()
}

// answered records the server's first bytes on c: the limit goes back to
// gateHigh. c.got is set under g.mu, so a gateHold release racing with
// the read never lowers the limit after it.
func (g *gate) answered(c *gatedConn) {
	g.mu.Lock()
	if !c.got.Load() {
		c.got.Store(true)
		if g.limit != gateHigh {
			g.limit = gateHigh
			g.wakeLocked()
		}
	}
	g.mu.Unlock()
}

// expired frees c's slot when gateHold passed; nothing read yet means the
// handshake never completed.
func (g *gate) expired(c *gatedConn) {
	g.mu.Lock()
	g.busy--
	if !c.got.Load() {
		g.limit = gateLow
	}
	g.wakeLocked()
	g.mu.Unlock()
}

type gateDialer struct{ base internet.SystemDialer }

func (d gateDialer) Dial(ctx context.Context, src xnet.Address, dest xnet.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
	tr := trackerForContext(ctx)
	if tr != nil {
		var cancel context.CancelFunc
		ctx, cancel = tr.wrapContext(ctx)
		defer cancel()
	}
	g := gateFor(dest)
	if g == nil {
		conn, err := d.base.Dial(ctx, src, dest, sockopt)
		if err != nil {
			if tr != nil && ctx.Err() == nil {
				pushLog(err.Error())
			}
			return nil, err
		}
		if tr != nil {
			return tr.track(conn)
		}
		return conn, nil
	}
	if err := g.acquire(ctx); err != nil {
		return nil, err
	}
	conn, err := d.base.Dial(ctx, src, dest, sockopt)
	if err != nil {
		if tr != nil && ctx.Err() == nil {
			pushLog(err.Error())
		}
		g.release(ctx.Err() == nil)
		return nil, err
	}
	if tr != nil {
		conn, err = tr.track(conn)
		if err != nil {
			g.release(false)
			return nil, err
		}
	}
	gc := &gatedConn{Conn: conn, g: g}
	gc.timer = time.AfterFunc(gateHold, func() {
		defer logging.Recover(ctx, "vless.gate_timer")
		gc.once.Do(func() { g.expired(gc) })
	})
	return gc, nil
}

// runTracker tracks outbound sockets opened while a vless.Run instance is
// active so that stopping the instance immediately unblocks and closes
// live TCP and UDP flows instead of waiting for Xray's connIdle timer.
type runTracker struct {
	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	closed bool
	nextID uint64
	conns  map[uint64]io.Closer
}

var (
	trackerMu        sync.Mutex
	activeTracker    *runTracker
	instanceTrackers = map[*core.Instance]*runTracker{}
)

func newRunTracker() *runTracker {
	ctx, cancel := context.WithCancel(context.Background())
	return &runTracker{
		ctx:    ctx,
		cancel: cancel,
		conns:  make(map[uint64]io.Closer),
	}
}

func setActiveTracker(tr *runTracker) {
	trackerMu.Lock()
	old := activeTracker
	activeTracker = tr
	trackerMu.Unlock()
	if old != nil {
		old.closeAll()
	}
}

func clearActiveTracker(tr *runTracker) {
	trackerMu.Lock()
	if activeTracker == tr {
		activeTracker = nil
	}
	trackerMu.Unlock()
}

func currentTracker() *runTracker {
	trackerMu.Lock()
	tr := activeTracker
	trackerMu.Unlock()
	return tr
}

func trackerForContext(ctx context.Context) *runTracker {
	if tr := currentTracker(); tr != nil {
		return tr
	}
	inst := core.FromContext(ctx)
	if inst == nil {
		return nil
	}
	trackerMu.Lock()
	tr := instanceTrackers[inst]
	trackerMu.Unlock()
	return tr
}

func (tr *runTracker) wrapContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	out, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(tr.ctx, cancel)
	return out, func() {
		stop()
		cancel()
	}
}

func (tr *runTracker) track(conn net.Conn) (net.Conn, error) {
	tr.mu.Lock()
	if tr.closed {
		tr.mu.Unlock()
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	tr.nextID++
	id := tr.nextID
	if pw, ok := conn.(*xnet.PacketConnWrapper); ok {
		// Keep the outer *xnet.PacketConnWrapper type intact: Xray's
		// freedom outbound type-asserts it for UDP ReadFrom/WriteTo.
		pw.PacketConn = &trackedPacketConn{
			PacketConn: pw.PacketConn,
			tr:         tr,
			id:         id,
		}
		tr.conns[id] = pw
		tr.mu.Unlock()
		return pw, nil
	}
	tc := &trackedConn{Conn: conn, tr: tr, id: id}
	tr.conns[id] = tc
	tr.mu.Unlock()
	return tc, nil
}

func (tr *runTracker) untrack(id uint64) {
	tr.mu.Lock()
	delete(tr.conns, id)
	tr.mu.Unlock()
}

func (tr *runTracker) closeAll() {
	tr.cancel()
	tr.mu.Lock()
	tr.closed = true
	conns := make([]io.Closer, 0, len(tr.conns))
	for id, c := range tr.conns {
		conns = append(conns, c)
		delete(tr.conns, id)
	}
	tr.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

type trackedConn struct {
	net.Conn
	tr   *runTracker
	id   uint64
	once sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() { c.tr.untrack(c.id) })
	return c.Conn.Close()
}

type trackedPacketConn struct {
	net.PacketConn
	tr   *runTracker
	id   uint64
	once sync.Once
}

func (c *trackedPacketConn) Close() error {
	c.once.Do(func() { c.tr.untrack(c.id) })
	return c.PacketConn.Close()
}

func (d gateDialer) DestIpAddress() net.IP { return d.base.DestIpAddress() }

// gatedConn frees its gate slot on the first read or on Close.
type gatedConn struct {
	net.Conn
	g     *gate
	timer *time.Timer
	once  sync.Once
	got   atomic.Bool // the server's first bytes came; set under g.mu
}

func (c *gatedConn) release(failed bool) {
	c.once.Do(func() {
		c.timer.Stop()
		c.g.release(failed)
	})
}

func (c *gatedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && !c.got.Load() {
		c.g.answered(c)
	}
	c.release(err != nil && !c.got.Load())
	return n, err
}

func (c *gatedConn) Close() error {
	c.release(false)
	return c.Conn.Close()
}

// gateInUse reports the busy slots for server; tests use it.
func gateInUse(server string) int {
	gateMu.Lock()
	g := gates[server]
	gateMu.Unlock()
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.busy
}

// gateLimit reports how many handshakes server may run at once; tests use it.
func gateLimit(server string) int {
	gateMu.Lock()
	g := gates[server]
	gateMu.Unlock()
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.limit
}
