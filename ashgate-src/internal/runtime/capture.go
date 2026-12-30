package runtime

import (
	"context"
	"strconv"
	"sync/atomic"
	"time"

	"ashgate/internal/engine"
	"ashgate/internal/logging"
	"ashgate/internal/packet"
	"ashgate/internal/windivert"
)

const (
	holdFor    = 50 * time.Millisecond
	holdTick   = 15 * time.Millisecond
	maxPending = 2048
	// recvBatch is the most packets one WinDivertRecvEx returns.
	recvBatch = 64
	// maxRecycleBufCap bounds the buffer a recycled netBatch keeps. A batch
	// is at most 64 * MTUMax (about 4 MiB), but routinely a few dozen KiB;
	// a rare LSO burst can return a multi-megabyte read. Keeping that in
	// every one of the recycled slots would pin those bytes for the
	// session's lifetime, so a bigger buffer is dropped and the reader
	// allocates a fresh one.
	maxRecycleBufCap = 512 << 10
	// sendErrLogWindow and sendErrLogKeys bound WinDivert reinjection error
	// logging so a sustained send failure never floods the log.
	sendErrLogWindow = 30 * time.Second
	sendErrLogKeys   = 64
)

// classifier is the engine as the capture loop uses it.
type classifier interface {
	HandlePacket(pkt []byte, meta engine.Meta, final bool) engine.Result
}

// reinjector hands packets back to WinDivert.
type reinjector interface {
	send(pkt []byte, addr *windivert.Address) error
	// sendBatch returns the bytes sent before an error, which is the
	// offset of the packet that failed.
	sendBatch(b *windivert.Batch) (int, error)
}

// netBatch is the packets of one WinDivertRecvEx and their addresses.
type netBatch struct {
	buf   []byte
	pkts  [][]byte
	addrs []windivert.Address
}

// held is a packet waiting for its socket's event.
type held struct {
	pkt  []byte
	addr windivert.Address
	at   time.Time
}

// capture decides captured packets and reinjects them with one SendBatch
// per received batch and per hold tick. Only the consume goroutine uses it.
type capture struct {
	eng       classifier
	out       reinjector
	udp       *udpQueue
	limit     int
	now       func() time.Time
	pending   []held
	batch     windivert.Batch
	sendErrRL *logging.RateLimiter
	holdTicks atomic.Int64
}

func newCapture(eng classifier, out reinjector, udp *udpQueue) *capture {
	return &capture{eng: eng, out: out, udp: udp, limit: maxPending, now: time.Now}
}

// consume decides the packets from in until it closes or ctx ends. Held
// packets are retried every holdTick while the hold queue is non-empty; when
// idle, no timer runs. When recycle is non-nil, processed batches are returned
// to recvNet for buffer reuse.
func consume(ctx context.Context, c *capture, in <-chan netBatch, recycle chan<- netBatch) {
	var tick *time.Timer
	var tickCh <-chan time.Time
	defer func() {
		if tick != nil {
			tick.Stop()
		}
	}()
	arm := func() {
		if len(c.pending) == 0 || tickCh != nil {
			return
		}
		if tick == nil {
			tick = time.NewTimer(holdTick)
		} else {
			tick.Reset(holdTick)
		}
		tickCh = tick.C
	}
	for {
		select {
		case <-ctx.Done():
			c.release(true)
			return
		case b, ok := <-in:
			if !ok {
				c.release(true)
				return
			}
			c.handle(b)
			arm()
			if recycle != nil {
				clear(b.pkts)
				b.pkts = b.pkts[:0]
				b.addrs = b.addrs[:0]
				// Do not let one oversized read pin its buffer in a recycled
				// slot for the whole session; recvNet allocates a new one.
				if cap(b.buf) > maxRecycleBufCap {
					b.buf = nil
				}
				select {
				case recycle <- b:
				default:
				}
			}
		case <-tickCh:
			tickCh = nil
			c.holdTicks.Add(1)
			c.release(false)
			arm()
		}
	}
}

// handle decides a received batch in order and reinjects what goes on.
func (c *capture) handle(b netBatch) {
	for i, pkt := range b.pkts {
		c.queue(pkt, b.addrs[i])
	}
	c.flush()
}

// queue decides a new packet, or holds it while its program is unknown. A
// full hold queue makes room by deciding its oldest packet as final.
func (c *capture) queue(pkt []byte, addr windivert.Address) {
	res := c.eng.HandlePacket(pkt, metaOf(&addr), false)
	if res.Action != engine.ActionUnknown {
		c.apply(pkt, addr, res)
		return
	}
	if len(c.pending) > 0 && len(c.pending) >= c.limit {
		old := c.pending[0]
		c.pending[0] = held{}
		c.pending = c.pending[1:]
		c.decideFinal(old.pkt, old.addr)
	}
	// A copy: a slice of the batch would keep all of it in memory.
	c.pending = append(c.pending, held{pkt: append([]byte(nil), pkt...), addr: addr, at: c.now()})
}

// release retries the held packets in order. Those held for holdFor, or
// all of them when force is set, are decided as final.
func (c *capture) release(force bool) {
	if len(c.pending) == 0 {
		return
	}
	now := c.now()
	keep := c.pending[:0]
	for _, h := range c.pending {
		if force || now.Sub(h.at) >= holdFor {
			c.decideFinal(h.pkt, h.addr)
			continue
		}
		// The owning socket's event has often arrived by now. Decide
		// on this tick instead of always waiting the full holdFor.
		res := c.eng.HandlePacket(h.pkt, metaOf(&h.addr), false)
		if res.Action == engine.ActionUnknown {
			keep = append(keep, h)
			continue
		}
		c.apply(h.pkt, h.addr, res)
	}
	clear(c.pending[len(keep):])
	c.pending = keep
	c.flush()
}

func (c *capture) decideFinal(pkt []byte, addr windivert.Address) {
	res := c.eng.HandlePacket(pkt, metaOf(&addr), true)
	if res.Action == engine.ActionUnknown {
		res.Action = engine.ActionPass
	}
	c.apply(pkt, addr, res)
}

// apply carries out the engine's decision. A packet to reinject joins the
// send batch; flush sends it.
func (c *capture) apply(pkt []byte, addr windivert.Address, res engine.Result) {
	switch res.Action {
	case engine.ActionDrop:
		return
	case engine.ActionUDP:
		if res.UDP != nil && c.udp != nil {
			c.udp.push(*res.UDP)
		}
		return
	case engine.ActionModified:
		// Impostor stops this handle from taking the packet again.
		// WinDivert decrements TTL on impostor packets; that is acceptable
		// because the packet was rewritten. Unmodified packets keep the
		// address WinDivertRecv returned, so their TTL and checksum offload
		// flags stay as they were.
		addr.SetImpostor(true)
		if res.Inbound {
			addr.SetOutbound(false)
			addr.SetIfIdx(res.IfIdx)
			addr.SetSubIfIdx(res.SubIfIdx)
		}
		windivert.MarkValidChecksums(&addr, pkt)
	}
	c.send(pkt, &addr)
}

func (c *capture) send(pkt []byte, addr *windivert.Address) {
	if c.batch.Add(pkt, addr) {
		return
	}
	c.flush()
	if !c.batch.Add(pkt, addr) {
		// Its IP length is not its size, so the driver could not cut it
		// out of a batch. It goes alone, after the packets before it.
		// Only the single send needs an address that can escape.
		single := *addr
		if err := c.out.send(pkt, &single); err != nil && !windivert.IsNoData(err) && !windivert.IsInvalidHandle(err) {
			c.logSendError(pkt, err, false)
		}
	}
}

// flush sends the batch. When the driver stops at a packet, that packet is
// lost as a failed single send is, and the rest goes as a new batch: one
// bad packet must not take the others with it. Every error drops at least
// one packet, so the loop ends after at most one retry per packet, and
// nothing is sent twice.
func (c *capture) flush() {
	for c.batch.Len() > 0 {
		sent, err := c.out.sendBatch(&c.batch)
		if err == nil {
			break
		}
		if windivert.IsNoData(err) || windivert.IsInvalidHandle(err) {
			break
		}
		c.logSendError(c.batch.PacketAt(sent), err, true)
		c.batch.Skip(sent)
	}
	c.batch.Reset()
	// A send batch is normally one MTU-bound chunk, but a burst can grow it.
	// Hand an oversized buffer back to the GC instead of pinning it for the
	// session.
	if cap(c.batch.Buf) > maxRecycleBufCap {
		c.batch.Buf = nil
	}
}

// logSendError records a WinDivert reinjection failure with rate limiting.
// It does nothing when structured logging is disabled.
func (c *capture) logSendError(pkt []byte, err error, batch bool) {
	if logging.Default() == nil || err == nil {
		return
	}
	if c.sendErrRL == nil {
		c.sendErrRL = logging.NewRateLimiter(sendErrLogWindow, sendErrLogKeys)
	}
	proto := "IP"
	var dstPort uint16
	dest := ""
	var h packet.Header
	if len(pkt) > 0 && packet.Parse(pkt, &h) == nil {
		switch h.Proto {
		case packet.ProtoTCP:
			proto = "TCP"
		case packet.ProtoUDP:
			proto = "UDP"
		}
		dstPort = h.Dst.Port
		dest = h.Dst.String()
	}
	key := err.Error() + "|" + proto + "|" + strconv.FormatUint(uint64(dstPort), 10)
	if !c.sendErrRL.Record(key) {
		return
	}
	logging.Warn(context.Background(), "windivert", logging.EventDriverError,
		"WinDivert packet reinjection failed",
		"err", err, "proto", proto, "dst_port", dstPort, "dest", dest, "batch", batch)
}

func metaOf(a *windivert.Address) engine.Meta {
	return engine.Meta{IfIdx: a.IfIdx(), SubIfIdx: a.SubIfIdx()}
}
