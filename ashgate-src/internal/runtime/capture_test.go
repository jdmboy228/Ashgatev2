package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"ashgate/internal/engine"
	"ashgate/internal/logging"
	"ashgate/internal/packet"
	"ashgate/internal/windivert"
)

// fakeEngine decides packets by their UDP source port.
type fakeEngine struct {
	decide func(port uint16, final bool) engine.Result
	calls  []string
}

func (f *fakeEngine) HandlePacket(pkt []byte, _ engine.Meta, final bool) engine.Result {
	var h packet.Header
	_ = packet.Parse(pkt, &h)
	f.calls = append(f.calls, fmt.Sprintf("%d/%v", h.Src.Port, final))
	return f.decide(h.Src.Port, final)
}

// fakeOut records what reaches the driver, one line per call.
type fakeOut struct {
	log []string
}

func (f *fakeOut) send(pkt []byte, _ *windivert.Address) error {
	f.log = append(f.log, "one "+portsOf(pkt))
	return nil
}

func (f *fakeOut) sendBatch(b *windivert.Batch) (int, error) {
	var ports []string
	for i, p := range windivert.SplitBatch(b.Buf, b.Len(), nil) {
		ports = append(ports, portsOf(p))
		if b.Addrs[i].Impostor() {
			ports[i] += "*"
		}
	}
	f.log = append(f.log, "batch "+strings.Join(ports, ","))
	return len(b.Buf), nil
}

func portsOf(pkt []byte) string {
	var h packet.Header
	if err := packet.Parse(pkt, &h); err != nil {
		return "bad"
	}
	return fmt.Sprint(h.Src.Port)
}

func pktFrom(t *testing.T, port uint16) []byte {
	t.Helper()
	pkt, err := packet.BuildUDP(packet.V4(10, 0, 0, 1, port), packet.V4(1, 2, 3, 4, 443), []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	return pkt
}

func batchOf(t *testing.T, ports ...uint16) netBatch {
	t.Helper()
	var b netBatch
	for _, p := range ports {
		b.pkts = append(b.pkts, pktFrom(t, p))
		var addr windivert.Address
		addr.SetOutbound(true)
		b.addrs = append(b.addrs, addr)
	}
	return b
}

func wantLog(t *testing.T, out *fakeOut, want ...string) {
	t.Helper()
	if strings.Join(out.log, "; ") != strings.Join(want, "; ") {
		t.Fatalf("sent %q, want %q", out.log, want)
	}
}

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

func newTestCapture(eng *fakeEngine, out reinjector, udp *udpQueue) (*capture, *fakeClock) {
	clock := &fakeClock{t: time.Unix(1000, 0)}
	c := newCapture(eng, out, udp)
	c.now = clock.now
	return c, clock
}

func TestCaptureSendsBatchInOrder(t *testing.T) {
	got := make(chan engine.UDPDatagram, 1)
	udp := newUDPQueue(1, 4, nil, func(d engine.UDPDatagram) { got <- d })
	eng := &fakeEngine{decide: func(port uint16, _ bool) engine.Result {
		switch port {
		case 2:
			return engine.Result{Action: engine.ActionModified, Inbound: true, IfIdx: 7, SubIfIdx: 8}
		case 3:
			return engine.Result{Action: engine.ActionDrop}
		case 4:
			return engine.Result{Action: engine.ActionUDP, UDP: &engine.UDPDatagram{ProxyName: "p"}}
		}
		return engine.Result{Action: engine.ActionPass}
	}}
	out := &fakeOut{}
	c, _ := newTestCapture(eng, out, udp)
	c.handle(batchOf(t, 1, 2, 3, 4, 5))
	wantLog(t, out, "batch 1,2*,5")
	if d := <-got; d.ProxyName != "p" {
		t.Fatalf("datagram %+v", d)
	}
	udp.close()

	// The rewritten packet's address is the one apply builds; the
	// passed ones keep what WinDivert returned.
	c.handle(batchOf(t, 2, 1))
	if a := c.batch.Addrs; len(a) != 0 {
		t.Fatal("batch not reset after flush")
	}
	var b windivert.Batch
	eng.decide = func(uint16, bool) engine.Result {
		return engine.Result{Action: engine.ActionModified, Inbound: true, IfIdx: 7, SubIfIdx: 8}
	}
	c.out = recordBatch{&b}
	c.handle(batchOf(t, 2))
	if a := b.Addrs[0]; !a.Impostor() || a.Outbound() || a.IfIdx() != 7 || a.SubIfIdx() != 8 {
		t.Fatalf("modified address %x", a[:24])
	}
}

// recordBatch keeps a copy of the last batch.
type recordBatch struct{ b *windivert.Batch }

func (r recordBatch) send([]byte, *windivert.Address) error { return nil }

func (r recordBatch) sendBatch(b *windivert.Batch) (int, error) {
	r.b.Buf = append([]byte(nil), b.Buf...)
	r.b.Addrs = append([]windivert.Address(nil), b.Addrs...)
	return len(b.Buf), nil
}

func TestCaptureHoldsUntilKnown(t *testing.T) {
	known := map[uint16]bool{}
	eng := &fakeEngine{decide: func(port uint16, final bool) engine.Result {
		if known[port] || final {
			return engine.Result{Action: engine.ActionPass}
		}
		return engine.Result{Action: engine.ActionUnknown}
	}}
	out := &fakeOut{}
	c, clock := newTestCapture(eng, out, nil)
	known[1] = true
	b := batchOf(t, 1, 2, 3)
	c.handle(b)
	wantLog(t, out, "batch 1")
	if len(c.pending) != 2 {
		t.Fatalf("%d held", len(c.pending))
	}
	if &c.pending[0].pkt[0] == &b.pkts[1][0] {
		t.Fatal("a held packet shares the received batch")
	}
	b.pkts[1][0] = 0 // the batch may be reused
	// Port 3's socket event arrives: it goes on the next tick, 2 waits.
	known[3] = true
	clock.t = clock.t.Add(holdTick)
	c.release(false)
	wantLog(t, out, "batch 1", "batch 3")
	// After holdFor, 2 is decided as final.
	clock.t = clock.t.Add(holdFor)
	eng.calls = nil
	c.release(false)
	wantLog(t, out, "batch 1", "batch 3", "batch 2")
	if strings.Join(eng.calls, " ") != "2/true" || len(c.pending) != 0 {
		t.Fatalf("calls %v, %d held", eng.calls, len(c.pending))
	}
	c.release(false) // nothing held: nothing sent
	wantLog(t, out, "batch 1", "batch 3", "batch 2")
}

func TestCaptureFullHoldDecidesOldest(t *testing.T) {
	eng := &fakeEngine{decide: func(_ uint16, final bool) engine.Result {
		if final {
			return engine.Result{Action: engine.ActionPass}
		}
		return engine.Result{Action: engine.ActionUnknown}
	}}
	out := &fakeOut{}
	c, _ := newTestCapture(eng, out, nil)
	c.limit = 3
	c.handle(batchOf(t, 1, 2, 3))
	wantLog(t, out)
	eng.calls = nil
	c.handle(batchOf(t, 4, 5))
	// Each new packet makes room by deciding only the oldest one.
	wantLog(t, out, "batch 1,2")
	if strings.Join(eng.calls, " ") != "4/false 1/true 5/false 2/true" {
		t.Fatalf("calls %v", eng.calls)
	}
	var ports []string
	for _, h := range c.pending {
		ports = append(ports, portsOf(h.pkt))
	}
	if strings.Join(ports, ",") != "3,4,5" {
		t.Fatalf("held %v", ports)
	}
	c.release(true)
	wantLog(t, out, "batch 1,2", "batch 3,4,5")
}

func TestCaptureMislabelledPacketGoesAlone(t *testing.T) {
	eng := &fakeEngine{decide: func(uint16, bool) engine.Result { return engine.Result{Action: engine.ActionPass} }}
	out := &fakeOut{}
	c, _ := newTestCapture(eng, out, nil)
	b := batchOf(t, 1, 2, 3)
	b.pkts[1] = append(b.pkts[1], 0) // one byte past its IP length
	c.handle(b)
	wantLog(t, out, "batch 1", "one 2", "batch 3")
}

func TestCaptureSplitsLongSendBatch(t *testing.T) {
	eng := &fakeEngine{decide: func(uint16, bool) engine.Result { return engine.Result{Action: engine.ActionPass} }}
	out := &fakeOut{}
	c, _ := newTestCapture(eng, out, nil)
	var ports []uint16
	for i := 0; i < windivert.BatchMax+2; i++ {
		ports = append(ports, uint16(1000+i))
	}
	c.handle(batchOf(t, ports...))
	if len(out.log) != 2 || !strings.HasSuffix(out.log[1], "1255,1256") {
		t.Fatalf("%d sends, last %q", len(out.log), out.log[len(out.log)-1])
	}
	if !strings.HasPrefix(out.log[0], "batch 1000,1001,") {
		t.Fatalf("first send %.40q", out.log[0])
	}
}

// failOut is a driver that stops at the packets whose source port is in bad.
type failOut struct {
	fakeOut
	bad map[string]bool
}

func (f *failOut) sendBatch(b *windivert.Batch) (int, error) {
	off := 0
	for _, p := range windivert.SplitBatch(b.Buf, b.Len(), nil) {
		if f.bad[portsOf(p)] {
			f.log = append(f.log, "fail "+portsOf(p)+" after "+fmt.Sprint(off))
			return off, fmt.Errorf("send failed")
		}
		f.log = append(f.log, "sent "+portsOf(p))
		off += len(p)
	}
	return off, nil
}

func TestCaptureFlushSkipsFailedPacket(t *testing.T) {
	eng := &fakeEngine{decide: func(uint16, bool) engine.Result { return engine.Result{Action: engine.ActionPass} }}
	out := &failOut{bad: map[string]bool{"2": true, "4": true, "5": true}}
	c, _ := newTestCapture(eng, out, nil)
	c.handle(batchOf(t, 1, 2, 3, 4, 5, 6))
	// Each failed packet is skipped once; the rest is sent as a new batch.
	want := "sent 1,fail 2 after " + fmt.Sprint(len(pktFrom(t, 1))) +
		",sent 3,fail 4 after " + fmt.Sprint(len(pktFrom(t, 1))) +
		",fail 5 after 0,sent 6"
	if got := strings.Join(out.log, ","); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if c.batch.Len() != 0 {
		t.Fatal("batch not reset")
	}
}

func TestCaptureFlushAllFailEnds(t *testing.T) {
	eng := &fakeEngine{decide: func(uint16, bool) engine.Result { return engine.Result{Action: engine.ActionPass} }}
	out := &failOut{bad: map[string]bool{"1": true, "2": true, "3": true}}
	c, _ := newTestCapture(eng, out, nil)
	c.handle(batchOf(t, 1, 2, 3))
	if len(out.log) != 3 {
		t.Fatalf("%d sends: %v", len(out.log), out.log)
	}
}

type errOut struct {
	err   error
	calls int
}

func (e *errOut) send([]byte, *windivert.Address) error { return e.err }
func (e *errOut) sendBatch(*windivert.Batch) (int, error) {
	e.calls++
	return 0, e.err
}

func TestCaptureFlushStopsOnClosedHandle(t *testing.T) {
	eng := &fakeEngine{decide: func(uint16, bool) engine.Result { return engine.Result{Action: engine.ActionPass} }}
	for _, code := range []syscall.Errno{232, 6} {
		out := &errOut{err: code}
		c, _ := newTestCapture(eng, out, nil)
		c.handle(batchOf(t, 1, 2, 3))
		if out.calls != 1 {
			t.Fatalf("errno %d: flush retried %d times, want 1", code, out.calls)
		}
	}
}

func TestCaptureLogsSendErrorsRateLimited(t *testing.T) {
	dir := t.TempDir()
	if err := logging.Init(logging.Options{Dir: dir, Level: slog.LevelDebug}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logging.Close() })

	eng := &fakeEngine{decide: func(uint16, bool) engine.Result { return engine.Result{Action: engine.ActionPass} }}
	// Batch failures on ports 2, 4, 5 share the same (err, proto, dst_port=443)
	// key so only the first is logged within the rate-limit window, while all
	// other packets still go through.
	out := &failOut{bad: map[string]bool{"2": true, "4": true, "5": true}}
	c, _ := newTestCapture(eng, out, nil)
	c.handle(batchOf(t, 1, 2, 3, 4, 5, 6))

	// Single-send failure (mislabelled packet that bypasses Batch.Add) with a
	// different error logs once as batch=false; closed-handle errors are silent.
	c.out = &errOut{err: syscall.Errno(1232)}
	mis := batchOf(t, 7)
	mis.pkts[0] = append(mis.pkts[0], 0)
	c.handle(mis)
	c.handle(mis) // suppressed by rate limiter

	c.out = &errOut{err: syscall.Errno(232)}
	c.handle(mis)
	c.out = &errOut{err: syscall.Errno(6)}
	c.handle(mis)

	if err := logging.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "ashgate.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var recs []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("bad log json %q: %v", line, err)
		}
		if m["event"] == logging.EventDriverError {
			recs = append(recs, m)
		}
	}
	if len(recs) != 2 {
		t.Fatalf("got %d driver.error records, want 2 (1 batch + 1 single): %+v", len(recs), recs)
	}
	if recs[0]["level"] != "WARN" || recs[0]["component"] != "windivert" || recs[0]["proto"] != "UDP" || recs[0]["dst_port"] != float64(443) || recs[0]["batch"] != true {
		t.Fatalf("unexpected batch send error record: %+v", recs[0])
	}
	if recs[1]["level"] != "WARN" || recs[1]["component"] != "windivert" || recs[1]["proto"] != "UDP" || recs[1]["dst_port"] != float64(443) || recs[1]["batch"] != false {
		t.Fatalf("unexpected single send error record: %+v", recs[1])
	}
}

// TestConsumeDropsOversizedBuf keeps one rare LSO burst from pinning a
// multi-megabyte buffer in every recycled slot for the session's lifetime.
func TestConsumeDropsOversizedBuf(t *testing.T) {
	eng := &fakeEngine{decide: func(uint16, bool) engine.Result { return engine.Result{Action: engine.ActionPass} }}
	out := &fakeOut{}
	c, _ := newTestCapture(eng, out, nil)

	run := func(bufCap int) netBatch {
		in := make(chan netBatch, 1)
		recycle := make(chan netBatch, 1)
		b := batchOf(t, 1, 2)
		b.buf = make([]byte, 0, bufCap)
		in <- b
		close(in)
		consume(context.Background(), c, in, recycle)
		select {
		case rb := <-recycle:
			return rb
		default:
			t.Fatal("batch was not recycled")
			return netBatch{}
		}
	}

	if rb := run(maxRecycleBufCap + 1); cap(rb.buf) != 0 {
		t.Fatalf("oversized buf kept: cap=%d", cap(rb.buf))
	}
	if rb := run(maxRecycleBufCap); cap(rb.buf) != maxRecycleBufCap {
		t.Fatalf("buf within cap dropped: cap=%d", cap(rb.buf))
	}
}

// TestFlushReleasesOversizedBatch checks the send batch's own buffer is not
// pinned after a burst grew it past the recycle cap.
func TestFlushReleasesOversizedBatch(t *testing.T) {
	eng := &fakeEngine{decide: func(uint16, bool) engine.Result { return engine.Result{Action: engine.ActionPass} }}
	out := &fakeOut{}
	c, _ := newTestCapture(eng, out, nil)

	c.batch.Buf = make([]byte, 0, maxRecycleBufCap+1)
	c.flush()
	if c.batch.Buf != nil {
		t.Fatalf("oversized send buf kept: cap=%d", cap(c.batch.Buf))
	}

	c.batch.Buf = make([]byte, 0, maxRecycleBufCap)
	c.flush()
	if cap(c.batch.Buf) != maxRecycleBufCap {
		t.Fatalf("send buf within cap dropped: cap=%d", cap(c.batch.Buf))
	}
}

func TestConsumeRecyclesBatch(t *testing.T) {
	eng := &fakeEngine{decide: func(uint16, bool) engine.Result { return engine.Result{Action: engine.ActionPass} }}
	out := &fakeOut{}
	c, _ := newTestCapture(eng, out, nil)
	in := make(chan netBatch, 1)
	recycle := make(chan netBatch, 1)
	b := batchOf(t, 1, 2)
	b.buf = make([]byte, 128)
	in <- b
	close(in)
	consume(context.Background(), c, in, recycle)
	select {
	case rb := <-recycle:
		if cap(rb.buf) != 128 || len(rb.pkts) != 0 || len(rb.addrs) != 0 {
			t.Fatalf("unexpected recycled batch: bufCap=%d pkts=%d addrs=%d", cap(rb.buf), len(rb.pkts), len(rb.addrs))
		}
	default:
		t.Fatal("batch was not recycled")
	}
}

type benchPassEngine struct{}

func (benchPassEngine) HandlePacket([]byte, engine.Meta, bool) engine.Result {
	return engine.Result{Action: engine.ActionPass}
}

type benchBatchOut struct{ bytes int64 }

func (*benchBatchOut) send([]byte, *windivert.Address) error {
	panic("unexpected single send")
}

func (out *benchBatchOut) sendBatch(batch *windivert.Batch) (int, error) {
	out.bytes += int64(len(batch.Buf))
	return len(batch.Buf), nil
}

// One operation processes a full receive batch without driver I/O.
func BenchmarkCaptureHandlePass(b *testing.B) {
	var in netBatch
	payload := make([]byte, 1200)
	for i := range recvBatch {
		pkt, err := packet.BuildUDP(packet.V4(10, 0, 0, 1, uint16(41000+i)), packet.V4(192, 0, 2, 1, 443), payload)
		if err != nil {
			b.Fatal(err)
		}
		var addr windivert.Address
		addr.SetOutbound(true)
		in.pkts = append(in.pkts, pkt)
		in.addrs = append(in.addrs, addr)
	}
	out := &benchBatchOut{}
	c := newCapture(benchPassEngine{}, out, nil)
	c.handle(in)
	out.bytes = 0
	size := int64(len(in.pkts[0]) * len(in.pkts))
	b.SetBytes(size)
	b.ReportAllocs()
	for b.Loop() {
		c.handle(in)
	}
	if want := int64(b.N) * size; out.bytes != want {
		b.Fatalf("batched %d bytes, want %d", out.bytes, want)
	}
}
