//go:build !windows

package netmon

import (
	"context"
	"sync"
)

// Monitor is a no-op stand-in outside Windows, where Ashgate has no packet
// capture either.
type Monitor struct {
	once    sync.Once
	stopped chan struct{}
}

// Start returns a monitor that reports nothing. It never fails.
func Start(ctx context.Context) (*Monitor, error) {
	return &Monitor{stopped: make(chan struct{})}, nil
}

// Stop is a no-op and safe to call more than once.
func (m *Monitor) Stop() {
	if m == nil {
		return
	}
	m.once.Do(func() { close(m.stopped) })
}
