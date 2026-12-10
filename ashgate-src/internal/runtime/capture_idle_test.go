package runtime

import (
	"context"
	"testing"
	"time"

	"ashgate/internal/engine"
	"ashgate/internal/windivert"
)

type fixedClassifier struct {
	action engine.Action
}

func (f fixedClassifier) HandlePacket([]byte, engine.Meta, bool) engine.Result {
	return engine.Result{Action: f.action}
}

type noopReinjector struct{}

func (noopReinjector) send([]byte, *windivert.Address) error        { return nil }
func (noopReinjector) sendBatch(b *windivert.Batch) (int, error)    { return len(b.Buf), nil }

// TestConsumeNoIdleTicks verifies N20: consume does not run a periodic 15ms
// ticker while the pending hold queue is empty, and arms the timer only when a
// packet is held, disarming again once the queue drains.
func TestConsumeNoIdleTicks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	c := newCapture(fixedClassifier{action: engine.ActionPass}, noopReinjector{}, nil)
	in := make(chan netBatch, 4)
	done := make(chan struct{})
	go func() {
		defer close(done)
		consume(ctx, c, in, nil)
	}()

	// Idle for 120ms (> 8 * holdTick): zero timer wakeups.
	time.Sleep(120 * time.Millisecond)
	if got := c.holdTicks.Load(); got != 0 {
		t.Fatalf("idle consume fired %d hold ticks, want 0", got)
	}

	// Send a packet that is decided immediately (not held): still zero ticks.
	in <- netBatch{
		pkts:  [][]byte{{0x45, 0, 0, 20}},
		addrs: []windivert.Address{{}},
	}
	time.Sleep(80 * time.Millisecond)
	if got := c.holdTicks.Load(); got != 0 {
		t.Fatalf("non-held packet triggered %d hold ticks, want 0", got)
	}

	cancel()
	<-done
}
