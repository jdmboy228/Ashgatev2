package engine

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ashgate/internal/config"
	"ashgate/internal/dialer"
	"ashgate/internal/packet"
	"ashgate/internal/process"
	"ashgate/internal/rules"
)

// pipeDial hands out the near ends of in-memory connections; each test
// relay plays the server on the far end.
type pipeDial struct {
	next chan net.Conn
	fail error
}

func (d *pipeDial) DialTCP(context.Context, config.Proxy, string, uint16) (net.Conn, error) {
	if d.fail != nil {
		return nil, d.fail
	}
	return <-d.next, nil
}

func (d *pipeDial) DialUDP(context.Context, config.Proxy) (dialer.Session, error) {
	return nil, dialer.ErrUDPUnsupported
}

// directConn is an upstream that left a VLESS bridge through its direct
// outbound.
type directConn struct{ net.Conn }

func (directConn) Direct() bool { return true }

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// Relays that upload and get nothing back are dead; one that gets an
// answer clears them. Idle relays and Direct domains say nothing.
func TestRelayHealth(t *testing.T) {
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	pd := &pipeDial{next: make(chan net.Conn, 1)}
	e, _ := newEngine(t, testConfig(), fixedRes{}, pd, nil)
	e.now = clk.now

	// relay runs one connection: app writes send (if any) and reads
	// until EOF; the server reads, answers with reply (if any) and closes.
	relay := func(send, reply string, wrap func(net.Conn) net.Conn) {
		t.Helper()
		near, far := net.Pipe()
		if wrap != nil {
			near = wrap(near)
		}
		pd.next <- near
		go func() {
			defer far.Close()
			if send != "" {
				b := make([]byte, len(send))
				if _, err := io.ReadFull(far, b); err != nil {
					return
				}
			}
			if reply != "" {
				_, _ = far.Write([]byte(reply))
			}
		}()
		appSide, relaySide := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			e.serveFlow(context.Background(), relaySide, &tcpFlow{proxy: config.Proxy{Name: "p"}, created: clk.now()})
		}()
		if send != "" {
			_, _ = appSide.Write([]byte(send))
		}
		_, _ = io.Copy(io.Discard, appSide)
		_ = appSide.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("relay did not finish")
		}
	}
	start := clk.now()
	var none time.Time
	for i := 1; i <= 3; i++ {
		relay("GET /", "", nil)
		if h := e.RelayHealth("p", none); h.Dead != i || !h.LastDead.Equal(clk.now()) || !h.LastAsk.Equal(clk.now()) || h.Waiting != 0 {
			t.Fatalf("after %d dead relays: %+v", i, h)
		}
		clk.add(time.Second)
	}
	// Relays that started before the cutoff are another server's.
	if h := e.RelayHealth("p", start.Add(time.Second)); h.Dead != 2 {
		t.Fatalf("dead relays from the cutoff on: %+v", h)
	}
	if h := e.RelayHealth("p", clk.now()); h.Dead != 0 || !h.LastDead.IsZero() {
		t.Fatalf("dead relays before the cutoff counted: %+v", h)
	}
	relay("", "", nil) // opened and closed: nothing to judge
	if h := e.RelayHealth("p", none); h.Dead != 3 {
		t.Fatalf("an idle relay counted: %+v", h)
	}
	relay("GET /", "200 OK", directConn{}.wrap)
	if h := e.RelayHealth("p", none); h.Dead != 3 || !h.LastGood.IsZero() {
		t.Fatalf("a Direct domain's answer counted for the server: %+v", h)
	}
	relay("GET /", "200 OK", nil)
	if h := e.RelayHealth("p", none); h.Dead != 0 || !h.LastGood.Equal(clk.now()) || h.Waiting != 0 {
		t.Fatalf("an answer did not clear the dead relays: %+v", h)
	}
	if h := e.RelayHealth("other", none); h != (RelayHealth{}) {
		t.Fatalf("another proxy: %+v", h)
	}

	// A failed dial is a dead relay; the window forgets it.
	pd.fail = errors.New("refused")
	appSide, relaySide := net.Pipe()
	defer appSide.Close()
	e.serveFlow(context.Background(), relaySide, &tcpFlow{proxy: config.Proxy{Name: "p"}, created: clk.now()})
	if h := e.RelayHealth("p", none); h.Dead != 1 {
		t.Fatalf("dial error: %+v", h)
	}
	clk.add(relayWindow + time.Second)
	if h := e.RelayHealth("p", none); h.Dead != 0 {
		t.Fatalf("outside the window: %+v", h)
	}
}

// An open relay whose app sent something and got nothing yet is waiting,
// from its first bytes until the first ones back. A relay that asked
// before the last answer waits for its own destination, and one where the
// server speaks first never waits.
func TestRelayWaiting(t *testing.T) {
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	pd := &pipeDial{next: make(chan net.Conn, 1)}
	e, _ := newEngine(t, testConfig(), fixedRes{}, pd, nil)
	e.now = clk.now
	var none time.Time

	// open starts a relay and returns the app's and the server's ends.
	open := func() (app, server net.Conn, done chan struct{}) {
		t.Helper()
		near, far := net.Pipe()
		pd.next <- near
		appSide, relaySide := net.Pipe()
		done = make(chan struct{})
		go func() {
			defer close(done)
			e.serveFlow(context.Background(), relaySide, &tcpFlow{proxy: config.Proxy{Name: "p"}, created: clk.now()})
		}()
		return appSide, far, done
	}
	// health polls until ok accepts it: the relay's goroutines count the
	// bytes a moment after the test wrote them.
	health := func(since time.Time, what string, ok func(RelayHealth) bool) RelayHealth {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			h := e.RelayHealth("p", since)
			if ok(h) {
				return h
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: %+v", what, h)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}
	send := func(c net.Conn, peer net.Conn, msg string) {
		t.Helper()
		go func() { _, _ = c.Write([]byte(msg)) }()
		if _, err := io.ReadFull(peer, make([]byte, len(msg))); err != nil {
			t.Fatal(err)
		}
	}
	finish := func(app, server net.Conn, done chan struct{}) {
		t.Helper()
		_ = server.Close()
		_ = app.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("relay did not finish")
		}
	}

	// Opened, nothing sent: not waiting.
	a1, s1, d1 := open()
	if h := e.RelayHealth("p", none); h.Waiting != 0 {
		t.Fatalf("a relay that sent nothing waits: %+v", h)
	}
	asked := clk.now()
	send(a1, s1, "hello")
	health(none, "a relay that sent does not wait", func(h RelayHealth) bool {
		return h.Waiting == 1 && h.WaitingSince.Equal(asked) && h.LastAsk.Equal(asked)
	})
	// A second one asks two seconds later: the first is still the oldest.
	clk.add(2 * time.Second)
	a2, s2, d2 := open()
	send(a2, s2, "hello")
	health(none, "two waiting relays", func(h RelayHealth) bool { return h.Waiting == 2 && h.WaitingSince.Equal(asked) })
	// The cutoff leaves out the relay that started before it.
	health(clk.now(), "relays from the cutoff on", func(h RelayHealth) bool {
		return h.Waiting == 1 && h.WaitingSince.Equal(clk.now())
	})
	// The second gets its answer: the server works, and the first, which
	// asked before that, waits for its own destination.
	clk.add(time.Second)
	send(s2, a2, "world")
	health(none, "an answered relay still waits", func(h RelayHealth) bool {
		return h.Waiting == 0 && h.LastGood.Equal(clk.now())
	})
	// A third asks after the answer and waits.
	clk.add(time.Second)
	a3, s3, d3 := open()
	send(a3, s3, "hello")
	health(none, "a relay that asked after the last answer", func(h RelayHealth) bool {
		return h.Waiting == 1 && h.WaitingSince.Equal(clk.now())
	})
	// It ends unanswered: no longer waiting, dead instead.
	finish(a3, s3, d3)
	if h := e.RelayHealth("p", none); h.Waiting != 0 || h.Dead != 1 {
		t.Fatalf("an ended relay: %+v", h)
	}
	finish(a1, s1, d1)
	finish(a2, s2, d2)

	// The server speaks first (SSH, SMTP): what the app sends after that
	// is not a question left unanswered.
	a4, s4, d4 := open()
	send(s4, a4, "220 ready")
	health(none, "the banner is not an answer", func(h RelayHealth) bool { return h.LastGood.Equal(clk.now()) })
	clk.add(time.Second)
	send(a4, s4, "EHLO")
	health(none, "the app's bytes were not seen", func(h RelayHealth) bool { return h.LastAsk.Equal(clk.now()) })
	if h := e.RelayHealth("p", none); h.Waiting != 0 {
		t.Fatalf("a relay whose server spoke first waits: %+v", h)
	}
	finish(a4, s4, d4)
}

func (directConn) wrap(c net.Conn) net.Conn { return directConn{c} }

func TestRelayBookKeepsTheNewest(t *testing.T) {
	var b relayBook
	at := time.Unix(1_700_000_000, 0)
	for i := 0; i < relayKeep+10; i++ {
		b.dead("p", at.Add(time.Duration(i)*time.Millisecond), at.Add(time.Duration(i)*time.Millisecond))
	}
	// The ten oldest were dropped: a cutoff at the eleventh's start still
	// counts all that are kept.
	h := b.health("p", at.Add(10*time.Millisecond), at.Add(time.Second))
	if h.Dead != relayKeep || !h.LastDead.Equal(at.Add(time.Duration(relayKeep+9)*time.Millisecond)) {
		t.Fatalf("%+v", h)
	}
	if h := b.health("p", time.Time{}, at.Add(time.Second)); h.Dead != relayKeep {
		t.Fatalf("%+v", h)
	}
}

// bigReader fills every read and offers WriteTo, which would copy with a
// buffer of its own.
type bigReader struct {
	net.Conn
	left int
}

func (r *bigReader) Read(p []byte) (int, error) {
	if r.left == 0 {
		return 0, io.EOF
	}
	n := min(len(p), r.left)
	r.left -= n
	return n, nil
}

func (r *bigReader) WriteTo(io.Writer) (int64, error) { panic("WriteTo bypassed the relay buffer") }
func (r *bigReader) Write(p []byte) (int, error)      { return len(p), nil }
func (r *bigReader) CloseWrite() error                { return nil }

// sizeWriter records the largest write and EOFs on reads.
type sizeWriter struct {
	net.Conn
	max, total int
}

func (w *sizeWriter) Write(p []byte) (int, error) {
	w.max = max(w.max, len(p))
	w.total += len(p)
	return len(p), nil
}

func (w *sizeWriter) Read([]byte) (int, error) { return 0, io.EOF }
func (w *sizeWriter) CloseWrite() error        { return nil }

// The relay copies with its own 64 KiB buffers, and counts every byte.
func TestSpliceUsesLargeBuffers(t *testing.T) {
	app := &sizeWriter{}
	up := &bigReader{left: 1 << 20}
	var a, b, c, d atomic.Int64
	if err := splice(app, up, counter{flow: &a, total: &b}, counter{flow: &c, total: &d}); err != nil {
		t.Fatal(err)
	}
	if app.max != relayBuf || app.total != 1<<20 || c.Load() != 1<<20 || d.Load() != 1<<20 {
		t.Fatalf("largest write %d, total %d, counted %d", app.max, app.total, c.Load())
	}
}

// silentUpstream never answers: reads block until Close, and CloseWrite
// only records the half-close like a VLESS session does.
type silentUpstream struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func (u *silentUpstream) Read([]byte) (int, error) {
	<-u.closed
	return 0, net.ErrClosed
}
func (u *silentUpstream) Write(p []byte) (int, error) { return len(p), nil }
func (u *silentUpstream) CloseWrite() error           { return nil }
func (u *silentUpstream) Close() error {
	u.once.Do(func() { close(u.closed) })
	return nil
}

// After the app ended its side, an upstream that has sent nothing is
// closed after noReplyGrace; one that answered keeps its half-close.
func TestSpliceClosesSilentUpstreamAfterAppEOF(t *testing.T) {
	old := noReplyGrace
	noReplyGrace = 200 * time.Millisecond
	defer func() { noReplyGrace = old }()

	run := func(answer bool) (took time.Duration, closedEarly bool) {
		near, far := net.Pipe()
		up := &silentUpstream{closed: make(chan struct{})}
		var a, b, c, d atomic.Int64
		if answer {
			c.Store(1) // the upstream's first bytes were counted
		}
		finished := make(chan error, 1)
		start := time.Now()
		go func() {
			finished <- splice(near, up, counter{flow: &a, total: &b}, counter{flow: &c, total: &d})
		}()
		_, _ = far.Write([]byte("GET /"))
		_ = far.Close() // the app gives up
		select {
		case err := <-finished:
			if err != nil {
				t.Errorf("splice: %v", err)
			}
			return time.Since(start), true
		case <-time.After(1500 * time.Millisecond):
			up.Close() // let the half-closed relay end
			<-finished
			return 0, false
		}
	}

	took, ok := run(false)
	if !ok || took < noReplyGrace {
		t.Fatalf("silent upstream: closed=%v after %v, want close after ~%v", ok, took, noReplyGrace)
	}
	if _, ok := run(true); ok {
		t.Fatal("an upstream that answered was closed after the app's EOF")
	}
}

type blockingDial struct {
	started chan struct{}
}

func (d *blockingDial) DialTCP(ctx context.Context, _ config.Proxy, _ string, _ uint16) (net.Conn, error) {
	close(d.started)
	<-ctx.Done()
	return nil, ctx.Err()
}

func (d *blockingDial) DialUDP(context.Context, config.Proxy) (dialer.Session, error) {
	return nil, dialer.ErrUDPUnsupported
}

func TestServeFlowCancelsDialAndSplice(t *testing.T) {
	// Cancelling ctx unblocks a stuck DialTCP.
	bd := &blockingDial{started: make(chan struct{})}
	e, _ := newEngine(t, testConfig(), fixedRes{}, bd, nil)
	appSide, relaySide := net.Pipe()
	defer appSide.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.serveFlow(ctx, relaySide, &tcpFlow{proxy: config.Proxy{Name: "p"}, created: time.Now()})
	}()
	<-bd.started
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serveFlow stuck in DialTCP after context cancel")
	}

	// Cancelling ctx also unblocks an active splice.
	pd := &pipeDial{next: make(chan net.Conn, 1)}
	up := &silentUpstream{closed: make(chan struct{})}
	pd.next <- up
	e2, _ := newEngine(t, testConfig(), fixedRes{}, pd, nil)
	app2, relay2 := net.Pipe()
	defer app2.Close()
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		e2.serveFlow(ctx2, relay2, &tcpFlow{proxy: config.Proxy{Name: "p"}, created: time.Now()})
	}()
	time.Sleep(30 * time.Millisecond)
	cancel2()
	select {
	case <-done2:
	case <-time.After(2 * time.Second):
		t.Fatal("serveFlow stuck in splice after context cancel")
	}
}

// halfCloseConn simulates a TCP connection where CloseWrite does NOT unblock
// Read (the peer stays in CLOSE_WAIT), while Close unblocks Read.
type halfCloseConn struct {
	net.Conn
	readCh    chan []byte
	closed    chan struct{}
	once      sync.Once
	wroteMu   sync.Mutex
	wrote     []byte
	closeWr   atomic.Bool
	fullClose atomic.Bool
}

func newHalfCloseConn() *halfCloseConn {
	return &halfCloseConn{
		readCh: make(chan []byte, 16),
		closed: make(chan struct{}),
	}
}

func (c *halfCloseConn) Read(p []byte) (int, error) {
	select {
	case data, ok := <-c.readCh:
		if !ok {
			return 0, io.EOF
		}
		return copy(p, data), nil
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *halfCloseConn) Write(p []byte) (int, error) {
	c.wroteMu.Lock()
	c.wrote = append(c.wrote, p...)
	c.wroteMu.Unlock()
	return len(p), nil
}

func (c *halfCloseConn) CloseWrite() error {
	c.closeWr.Store(true)
	return nil
}

func (c *halfCloseConn) Close() error {
	c.fullClose.Store(true)
	c.once.Do(func() { close(c.closed) })
	return nil
}

// errUpstream returns a configured error on Read and counts writes.
type errUpstream struct {
	net.Conn
	readErr error
	mu      sync.Mutex
	written []byte
}

func (u *errUpstream) Read([]byte) (int, error) {
	return 0, u.readErr
}

func (u *errUpstream) Write(p []byte) (int, error) {
	u.mu.Lock()
	u.written = append(u.written, p...)
	u.mu.Unlock()
	return len(p), nil
}

func (u *errUpstream) CloseWrite() error { return nil }
func (u *errUpstream) Close() error      { return nil }

func TestSpliceClosesAppImmediatelyOnUpstreamError(t *testing.T) {
	app := newHalfCloseConn()
	wantErr := errors.New("upstream reset")
	up := &errUpstream{readErr: wantErr}

	var a, b, c, d atomic.Int64
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		done <- splice(app, up, counter{flow: &a, total: &b}, counter{flow: &c, total: &d})
	}()
	select {
	case err := <-done:
		if !errors.Is(err, wantErr) {
			t.Fatalf("splice err = %v, want %v", err, wantErr)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("splice took %v on upstream error", elapsed)
		}
		if !app.fullClose.Load() {
			t.Fatal("app was not closed on upstream error")
		}
	case <-time.After(2 * time.Second):
		_ = app.Close()
		t.Fatal("splice hung waiting for idle app after upstream error")
	}
}

func TestSpliceReapsSilentCloseWaitAfterCleanEOF(t *testing.T) {
	old := appCloseGrace
	appCloseGrace = 80 * time.Millisecond
	defer func() { appCloseGrace = old }()

	app := newHalfCloseConn()
	up := &errUpstream{readErr: io.EOF}

	var a, b, c, d atomic.Int64
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		done <- splice(app, up, counter{flow: &a, total: &b}, counter{flow: &c, total: &d})
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("splice err = %v, want nil", err)
		}
		if took := time.Since(start); took < appCloseGrace/2 {
			t.Fatalf("closed too early: %v", took)
		}
		if !app.closeWr.Load() || !app.fullClose.Load() {
			t.Fatalf("expected half-close then full close, got closeWrite=%v close=%v", app.closeWr.Load(), app.fullClose.Load())
		}
	case <-time.After(2 * time.Second):
		_ = app.Close()
		t.Fatal("splice did not reap silent CLOSE_WAIT app after appCloseGrace")
	}
}

func TestSpliceKeepsActiveHalfClosedUploadAlive(t *testing.T) {
	old := appCloseGrace
	appCloseGrace = 80 * time.Millisecond
	defer func() { appCloseGrace = old }()

	app := newHalfCloseConn()
	up := &errUpstream{readErr: io.EOF}

	var a, b, c, d atomic.Int64
	done := make(chan error, 1)
	go func() {
		done <- splice(app, up, counter{flow: &a, total: &b}, counter{flow: &c, total: &d})
	}()

	// Stream chunks over 240 ms (3x appCloseGrace), then finish cleanly with EOF.
	for i := 0; i < 8; i++ {
		time.Sleep(30 * time.Millisecond)
		if app.fullClose.Load() {
			t.Fatalf("app closed prematurely at chunk %d during active upload", i)
		}
		app.readCh <- []byte("chunk")
	}
	close(app.readCh)

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("splice err = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		_ = app.Close()
		t.Fatal("splice did not finish after half-closed upload EOF")
	}
	up.mu.Lock()
	got := string(up.written)
	up.mu.Unlock()
	if got != "chunkchunkchunkchunkchunkchunkchunkchunk" {
		t.Fatalf("uploaded %q, want 8 chunks", got)
	}
	if app.fullClose.Load() {
		t.Fatal("active half-closed app was forcibly closed instead of finishing cleanly")
	}
}

// blockingUpstream holds downlink open until readCh closes, modeling a VLESS
// stream waiting on server uplinkOnly / client downlinkOnly after uplink EOF.
type blockingUpstream struct {
	net.Conn
	readCh    chan []byte
	closeWr   atomic.Bool
	fullClose atomic.Bool
	once      sync.Once
	closed    chan struct{}
}

func newBlockingUpstream() *blockingUpstream {
	return &blockingUpstream{
		readCh: make(chan []byte, 4),
		closed: make(chan struct{}),
	}
}

func (u *blockingUpstream) Read(p []byte) (int, error) {
	select {
	case b, ok := <-u.readCh:
		if !ok {
			return 0, io.EOF
		}
		return copy(p, b), nil
	case <-u.closed:
		return 0, net.ErrClosed
	}
}

func (u *blockingUpstream) Write(p []byte) (int, error) { return len(p), nil }
func (u *blockingUpstream) CloseWrite() error {
	u.closeWr.Store(true)
	return nil
}
func (u *blockingUpstream) Close() error {
	u.fullClose.Store(true)
	u.once.Do(func() { close(u.closed) })
	return nil
}

func TestSpliceHalfClosesAppWhenProcessAlreadyExited(t *testing.T) {
	app := newHalfCloseConn()
	up := newBlockingUpstream()
	up.readCh <- []byte("HTTP/1.1 200 OK")

	var a, b, c, d atomic.Int64
	done := make(chan error, 1)
	go func() {
		done <- spliceWithExit(app, up, counter{flow: &a, total: &b}, counter{flow: &c, total: &d}, func() bool { return true })
	}()

	// App finishes reading and sends FIN while process is already gone.
	close(app.readCh)

	deadline := time.Now().Add(time.Second)
	for !app.closeWr.Load() {
		if time.Now().After(deadline) {
			_ = up.Close()
			t.Fatal("app.CloseWrite was not called promptly after exited process sent FIN")
		}
		time.Sleep(2 * time.Millisecond)
	}
	if up.fullClose.Load() {
		t.Fatal("upstream was forcibly closed; buffered uploads must be allowed to finish")
	}

	close(up.readCh)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("spliceWithExit err = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("spliceWithExit did not finish after upstream EOF")
	}
}

func TestSpliceHalfClosesAppWhenProcessExitsShortlyAfterFIN(t *testing.T) {
	oldDelays := appExitCheckDelays
	appExitCheckDelays = []time.Duration{5 * time.Millisecond, 10 * time.Millisecond, 20 * time.Millisecond}
	defer func() { appExitCheckDelays = oldDelays }()

	app := newHalfCloseConn()
	up := newBlockingUpstream()
	up.readCh <- []byte("body")

	var exited atomic.Bool
	var a, b, c, d atomic.Int64
	done := make(chan error, 1)
	go func() {
		done <- spliceWithExit(app, up, counter{flow: &a, total: &b}, counter{flow: &c, total: &d}, exited.Load)
	}()

	close(app.readCh)
	// Process exits shortly after closing its socket (like a CLI printing output before exit).
	time.AfterFunc(12*time.Millisecond, func() { exited.Store(true) })

	deadline := time.Now().Add(time.Second)
	for !app.closeWr.Load() {
		if time.Now().After(deadline) {
			_ = up.Close()
			t.Fatal("app.CloseWrite was not called after delayed process exit")
		}
		time.Sleep(2 * time.Millisecond)
	}
	if up.fullClose.Load() {
		t.Fatal("upstream was forcibly closed on delayed process exit")
	}

	close(up.readCh)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("spliceWithExit err = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("spliceWithExit did not finish after upstream EOF")
	}
}

func TestSplicePreservesLiveHalfClosedConnection(t *testing.T) {
	oldDelays := appExitCheckDelays
	appExitCheckDelays = []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}
	defer func() { appExitCheckDelays = oldDelays }()

	app := newHalfCloseConn()
	up := newBlockingUpstream()

	var a, b, c, d atomic.Int64
	done := make(chan error, 1)
	go func() {
		done <- spliceWithExit(app, up, counter{flow: &a, total: &b}, counter{flow: &c, total: &d}, func() bool { return false })
	}()

	// Live process calls shutdown(SD_SEND) and waits for a delayed response.
	close(app.readCh)
	time.Sleep(40 * time.Millisecond)
	if app.closeWr.Load() || app.fullClose.Load() {
		_ = up.Close()
		t.Fatalf("live half-closed app was closed prematurely: closeWrite=%v fullClose=%v", app.closeWr.Load(), app.fullClose.Load())
	}

	up.readCh <- []byte("delayed-reply")
	close(up.readCh)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("spliceWithExit err = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("spliceWithExit did not finish")
	}
	app.wroteMu.Lock()
	got := string(app.wrote)
	app.wroteMu.Unlock()
	if got != "delayed-reply" {
		t.Fatalf("app received %q, want delayed-reply", got)
	}
}

func TestCloseActiveTCPKeepsNATMappings(t *testing.T) {
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	e, _ := newEngine(t, testConfig(), fixedRes{}, &pipeDial{}, nil)
	e.now = clk.now

	activeConn := newHalfCloseConn()
	k1 := tcpKey{Src: packet.V4(10, 0, 0, 1, 50001), Dst: packet.V4(198, 51, 100, 10, 18080)}
	k2 := tcpKey{Src: packet.V4(10, 0, 0, 1, 50002), Dst: packet.V4(198, 51, 100, 10, 18080)}
	k3 := tcpKey{Src: packet.V4(10, 0, 0, 1, 50003), Dst: packet.V4(198, 51, 100, 10, 18080)}
	e.mu.Lock()
	e.byClient[k1] = &tcpFlow{ver: 4, app: k1.Src, orig: k1.Dst, alloc: 40001, conn: activeConn}
	e.byAlloc[allocKey{ver: 4, port: 40001}] = e.byClient[k1]
	e.byClient[k2] = &tcpFlow{ver: 4, app: k2.Src, orig: k2.Dst, alloc: 40002, closedAt: clk.now().Add(-100 * time.Millisecond)}
	e.byAlloc[allocKey{ver: 4, port: 40002}] = e.byClient[k2]
	e.byClient[k3] = &tcpFlow{ver: 4, app: k3.Src, orig: k3.Dst, alloc: 40003, closedAt: clk.now().Add(-5 * time.Second)}
	e.byAlloc[allocKey{ver: 4, port: 40003}] = e.byClient[k3]
	e.mu.Unlock()

	if got := e.CloseActiveTCP(); got != 2 {
		t.Fatalf("CloseActiveTCP() = %d, want 2 (1 active + 1 recently closed)", got)
	}
	if !activeConn.fullClose.Load() {
		t.Fatal("active relay connection was not closed")
	}
	e.mu.Lock()
	keptClient := len(e.byClient)
	keptAlloc := len(e.byAlloc)
	e.mu.Unlock()
	if keptClient != 3 || keptAlloc != 3 {
		t.Fatalf("NAT mappings dropped prematurely: byClient=%d byAlloc=%d, want 3/3", keptClient, keptAlloc)
	}
}

func loopbackTCPPair(t *testing.T) (client, relay *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- c
	}()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial loopback: %v", err)
	}
	var r net.Conn
	select {
	case r = <-accepted:
	case err := <-acceptErr:
		_ = c.Close()
		t.Fatalf("accept loopback: %v", err)
	case <-time.After(2 * time.Second):
		_ = c.Close()
		t.Fatal("timed out accepting loopback socket")
	}
	return c.(*net.TCPConn), r.(*net.TCPConn)
}

func TestServeFlowLiveHalfCloseReceivesDelayedReplyAndEOF(t *testing.T) {
	oldDelays := appExitCheckDelays
	appExitCheckDelays = []time.Duration{5 * time.Millisecond, 10 * time.Millisecond, 20 * time.Millisecond}
	defer func() { appExitCheckDelays = oldDelays }()

	res := process.New()
	defer res.Close()
	var checks atomic.Int32
	res.SetExited(func(pid uint32) bool {
		checks.Add(1)
		return false
	})

	pd := &pipeDial{next: make(chan net.Conn, 1)}
	e, _ := newEngine(t, testConfig(), res, pd, nil)
	defer e.Close()

	appClient, relaySide := loopbackTCPPair(t)
	defer appClient.Close()
	upRelay, serverConn := loopbackTCPPair(t)
	defer serverConn.Close()
	pd.next <- upRelay

	done := make(chan struct{})
	go func() {
		defer close(done)
		e.serveFlow(context.Background(), relaySide, &tcpFlow{
			proxy:   config.Proxy{Name: "p"},
			proc:    rules.Process{PID: 1234, Name: "app.exe", Started: 1},
			created: time.Now(),
		})
	}()

	if _, err := appClient.Write([]byte("GET /slow")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	if err := appClient.CloseWrite(); err != nil {
		t.Fatalf("client CloseWrite: %v", err)
	}

	gotReq, err := io.ReadAll(serverConn)
	if err != nil {
		t.Fatalf("server ReadAll: %v", err)
	}
	if string(gotReq) != "GET /slow" {
		t.Fatalf("server got %q, want %q", gotReq, "GET /slow")
	}

	// Wait past all appExitCheckDelays while owner is alive; relay must not FIN.
	time.Sleep(60 * time.Millisecond)
	_ = appClient.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
	var probe [1]byte
	if _, err := appClient.Read(probe[:]); !errors.Is(err, context.DeadlineExceeded) {
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("expected read timeout while waiting for delayed reply, got err=%v", err)
		}
	}
	if checks.Load() == 0 {
		t.Fatal("expected exit checks to run while process stayed alive")
	}

	if _, err := serverConn.Write([]byte("delayed-reply")); err != nil {
		t.Fatalf("server write: %v", err)
	}
	if err := serverConn.Close(); err != nil {
		t.Fatalf("server close: %v", err)
	}

	_ = appClient.SetReadDeadline(time.Now().Add(2 * time.Second))
	gotResp, err := io.ReadAll(appClient)
	if err != nil {
		t.Fatalf("client ReadAll: %v", err)
	}
	if string(gotResp) != "delayed-reply" {
		t.Fatalf("client got %q, want %q", gotResp, "delayed-reply")
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serveFlow did not finish after delayed reply and EOF")
	}
}

func TestServeFlowConfirmedOwnerExitSendsFINToClient(t *testing.T) {
	oldDelays := appExitCheckDelays
	appExitCheckDelays = []time.Duration{5 * time.Millisecond, 10 * time.Millisecond, 20 * time.Millisecond}
	defer func() { appExitCheckDelays = oldDelays }()

	res := process.New()
	defer res.Close()
	var ownerExited atomic.Bool
	res.SetExited(func(pid uint32) bool {
		return pid == 4321 && ownerExited.Load()
	})

	up := newBlockingUpstream()
	pd := &pipeDial{next: make(chan net.Conn, 1)}
	pd.next <- up

	e, _ := newEngine(t, testConfig(), res, pd, nil)
	defer e.Close()

	appClient, relaySide := loopbackTCPPair(t)
	defer appClient.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		e.serveFlow(context.Background(), relaySide, &tcpFlow{
			proxy:   config.Proxy{Name: "p"},
			proc:    rules.Process{PID: 4321, Name: "cli.exe", Started: 99},
			created: time.Now(),
		})
	}()

	if _, err := appClient.Write([]byte("POST /upload")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	if err := appClient.CloseWrite(); err != nil {
		t.Fatalf("client CloseWrite: %v", err)
	}

	// While owner is still alive, relay must not send FIN.
	_ = appClient.SetReadDeadline(time.Now().Add(15 * time.Millisecond))
	var buf [16]byte
	if _, err := appClient.Read(buf[:]); err == nil {
		t.Fatal("unexpected data before upstream replied")
	} else {
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("expected timeout while owner alive, got err=%v", err)
		}
	}

	// Confirm owner exit; relay must promptly send FIN (EOF) to appClient
	// without closing upstream.
	ownerExited.Store(true)
	_ = appClient.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := appClient.Read(buf[:])
	if n != 0 || !errors.Is(err, io.EOF) {
		_ = up.Close()
		t.Fatalf("after owner exit: Read() = (%d, %v), want (0, io.EOF)", n, err)
	}
	if up.fullClose.Load() {
		t.Fatal("upstream was forcibly closed on owner exit")
	}

	close(up.readCh)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serveFlow did not finish after upstream EOF")
	}
}

func TestSpliceExitWatcherRaceWithClose(t *testing.T) {
	oldDelays := appExitCheckDelays
	oldCloseGrace := appCloseGrace
	oldNoReply := noReplyGrace
	appExitCheckDelays = []time.Duration{time.Millisecond, 2 * time.Millisecond, 5 * time.Millisecond}
	appCloseGrace = 3 * time.Millisecond
	noReplyGrace = 4 * time.Millisecond
	defer func() {
		appExitCheckDelays = oldDelays
		appCloseGrace = oldCloseGrace
		noReplyGrace = oldNoReply
	}()

	for i := 0; i < 20; i++ {
		app := newHalfCloseConn()
		up := newBlockingUpstream()
		var exited atomic.Bool
		var a, b, c, d atomic.Int64
		done := make(chan error, 1)
		go func() {
			done <- spliceWithExit(app, up, counter{flow: &a, total: &b}, counter{flow: &c, total: &d}, exited.Load)
		}()

		close(app.readCh)
		switch i % 3 {
		case 0:
			exited.Store(true)
			close(up.readCh)
		case 1:
			time.AfterFunc(2*time.Millisecond, func() { exited.Store(true) })
			time.AfterFunc(3*time.Millisecond, func() { _ = up.Close() })
		case 2:
			time.AfterFunc(2*time.Millisecond, func() { _ = app.Close() })
			time.AfterFunc(2*time.Millisecond, func() { close(up.readCh) })
		}

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			_ = app.Close()
			_ = up.Close()
			t.Fatalf("iteration %d hung", i)
		}
	}
}
