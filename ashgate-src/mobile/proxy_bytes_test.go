package mobile

import "testing"

type trafficCore struct{ fakeCore }

func (trafficCore) ProxyTxBytes() int64 { return 7 }
func (trafficCore) ProxyRxBytes() int64 { return 11 }

func TestProxyBytesSession(t *testing.T) {
	mu.Lock()
	prev := running
	running = trafficCore{}
	mu.Unlock()
	defer func() { mu.Lock(); running = prev; mu.Unlock() }()
	if ProxyTxBytes() != 7 || ProxyRxBytes() != 11 {
		t.Fatal("missing session bytes")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 1000; i++ {
			mu.Lock()
			if i%2 == 0 {
				running = trafficCore{}
			} else {
				running = nil
			}
			mu.Unlock()
		}
	}()
	for i := 0; i < 1000; i++ {
		ProxyTxBytes()
		ProxyRxBytes()
	}
	<-done
	if ProxyTxBytes() != 0 || ProxyRxBytes() != 0 {
		t.Fatal("stale bytes after stop")
	}
}
