package mobile

import (
	"encoding/json"
	"io"
	"testing"
	"time"

	"ashgate/internal/mobilecfg"
)

type sessionStub struct {
	closeFn func()
	dead    bool
}

func (s *sessionStub) Close() error {
	if s.closeFn != nil {
		s.closeFn()
	}
	return nil
}
func (s *sessionStub) TunDead() bool { return s.dead }

func generationProfile(t *testing.T) string {
	t.Helper()
	Stop()
	resetLogger(t)
	oldStart, oldVerify := startCore, verifyCore
	mu.Lock()
	oldLimit := maxStoppedClientGen
	maxStoppedClientGen = 0
	mu.Unlock()
	t.Cleanup(func() {
		Stop()
		startCore, verifyCore = oldStart, oldVerify
		mu.Lock()
		maxStoppedClientGen = oldLimit
		mu.Unlock()
	})
	verifyCore = func(io.Closer) error { return nil }
	p, err := mobilecfg.Proxy("socks5", "test", "203.0.113.8", 1080, "", "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestStopUpToGeneration(t *testing.T) {
	raw := generationProfile(t)
	closed := make(chan struct{})
	startCore = func([]byte) (io.Closer, error) {
		return &sessionStub{dead: true, closeFn: func() { close(closed) }}, nil
	}
	if IsTunDead() {
		t.Fatal("no session")
	}
	if err := StartGen(raw, 42, "", "test", 1, 12); err != nil {
		t.Fatal(err)
	}
	StopUpTo(11)
	if !IsTunDead() {
		t.Fatal("stale stop removed the newer session")
	}
	select {
	case <-closed:
		t.Fatal("stale stop closed core")
	default:
	}
	StopUpTo(12)
	if IsTunDead() {
		t.Fatal("dead state survived stop")
	}
	select {
	case <-closed:
	default:
		t.Fatal("same generation not closed")
	}
	if err := StartGen("invalid", 42, "", "test", 1, 12); err == nil || err.Error() != "Подключение отменено" {
		t.Fatalf("stopped generation: %v", err)
	}
}

func TestStopUpToDuringVerify(t *testing.T) {
	raw := generationProfile(t)
	verifying, closed := make(chan struct{}), make(chan struct{})
	startCore = func([]byte) (io.Closer, error) { return &sessionStub{closeFn: func() { close(closed) }}, nil }
	verifyCore = func(io.Closer) error { close(verifying); <-closed; return nil }
	result := make(chan error, 1)
	go func() { result <- StartGen(raw, 42, "", "test", 1, 8) }()
	select {
	case <-verifying:
	case err := <-result:
		t.Fatalf("early return: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("verify timeout")
	}
	StopUpTo(7)
	select {
	case <-closed:
		t.Fatal("older generation closed in-flight core")
	default:
	}
	StopUpTo(8)
	select {
	case err := <-result:
		if err == nil || err.Error() != "Подключение отменено" {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancel timeout")
	}
}

func TestStartWaitsForConcurrentClose(t *testing.T) {
	raw := generationProfile(t)
	closing, release, stopped := make(chan struct{}), make(chan struct{}), make(chan struct{})
	mu.Lock()
	running = &sessionStub{closeFn: func() { close(closing); <-release }}
	mu.Unlock()
	started := make(chan struct{})
	startCore = func([]byte) (io.Closer, error) { close(started); return fakeCore{}, nil }
	go func() { Stop(); close(stopped) }()
	<-closing
	result := make(chan error, 1)
	go func() { result <- Start(raw, 42, "", "test", 1) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		booting := cancelBoot != nil
		mu.Unlock()
		if booting {
			break
		}
		if time.Now().After(deadline) {
			t.Error("Start never waited at the teardown barrier")
			break
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case <-started:
		t.Error("startCore overlapped Close")
	case <-time.After(40 * time.Millisecond):
	}
	close(release)
	<-stopped
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("start did not resume")
	}
}

func TestStopScavengeCancelledByRestart(t *testing.T) {
	raw := generationProfile(t)
	startCore = func([]byte) (io.Closer, error) { return &sessionStub{}, nil }
	calls := make(chan struct{}, 3)
	mu.Lock()
	cancelFreeLocked()
	delay, free := freeOSMemoryDelay, freeOSMemory
	freeOSMemoryDelay = time.Hour
	freeOSMemory = func() { calls <- struct{}{} }
	mu.Unlock()
	t.Cleanup(func() {
		mu.Lock()
		cancelFreeLocked()
		freeOSMemoryDelay, freeOSMemory = delay, free
		mu.Unlock()
	})
	start := func() {
		t.Helper()
		if err := Start(raw, 42, "", "test", 1); err != nil {
			t.Fatal(err)
		}
	}
	start()
	Stop()
	mu.Lock()
	pending := freeTimer
	mu.Unlock()
	if pending == nil {
		t.Fatal("Stop did not schedule scavenging")
	}
	start()
	mu.Lock()
	cancelled := freeTimer == nil && !pending.Stop()
	freeOSMemoryDelay = 10 * time.Millisecond
	mu.Unlock()
	if !cancelled {
		t.Fatal("restart did not cancel scavenging")
	}
	Stop()
	Stop()
	select {
	case <-calls:
	case <-time.After(time.Second):
		t.Fatal("no scavenge after sustained Stop")
	}
	select {
	case <-calls:
		t.Fatal("duplicate scavenge")
	case <-time.After(30 * time.Millisecond):
	}
}

func TestParseSubscriptionSizeLimit(t *testing.T) {
	if got, err := ParseSubscription(make([]byte, (1<<20)+1)); err == nil || got != "" {
		t.Fatal("oversized subscription accepted")
	}
}
