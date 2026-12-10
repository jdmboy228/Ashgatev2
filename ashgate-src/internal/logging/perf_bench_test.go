package logging

import (
	"context"
	"log/slog"
	"testing"
	"time"
)

func BenchmarkSanitizeTextClean(b *testing.B) {
	RegisterRuntimeSecret("super-secret-subscription-token-12345")
	RegisterRuntimeSecret("b7e2c1a0-4f3a-4c2b-9a11-111111111111")
	b.Cleanup(ClearRuntimeSecrets)
	const sample = "connection routed direct to target host without any credentials"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = SanitizeText(sample)
	}
}

func BenchmarkSanitizeTextWithSecret(b *testing.B) {
	RegisterRuntimeSecret("super-secret-subscription-token-12345")
	b.Cleanup(ClearRuntimeSecrets)
	const sample = "vless://b7e2c1a0-4f3a-4c2b-9a11-111111111111@203.0.113.10:443?pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&sid=abcd1234"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = SanitizeText(sample)
	}
}

func BenchmarkFormatRecord(b *testing.B) {
	l, err := New(Options{Dir: b.TempDir(), Level: slog.LevelDebug})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = l.Close() })
	ctx := context.Background()
	now := time.Now()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := slog.NewRecord(now, slog.LevelDebug, "routing decision", 0)
		rec.AddAttrs(
			slog.String("component", "routing"),
			slog.String("event", EventRoutingDecision),
			slog.String("process", "chrome.exe"),
			slog.Int("process_pid", 4242),
			slog.String("proto", "TCP"),
			slog.String("dest", "93.184.216.34:443"),
			slog.String("action", "proxy"),
			slog.String("proxy", "aeza"),
			slog.String("rule_key", "chrome.exe"),
			slog.String("reason", "rule proxy"),
		)
		_ = l.h.formatRecord(ctx, rec)
	}
}

func BenchmarkHandlerHandle(b *testing.B) {
	l, err := New(Options{Dir: b.TempDir(), Level: slog.LevelDebug})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = l.Close() })
	ctx := context.Background()
	now := time.Now()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := slog.NewRecord(now, slog.LevelDebug, "routing decision", 0)
		rec.AddAttrs(
			slog.String("component", "routing"),
			slog.String("event", EventRoutingDecision),
			slog.String("process", "chrome.exe"),
			slog.Int("process_pid", 4242),
			slog.String("proto", "TCP"),
			slog.String("dest", "93.184.216.34:443"),
			slog.String("action", "proxy"),
			slog.String("proxy", "aeza"),
			slog.String("rule_key", "chrome.exe"),
			slog.String("reason", "rule proxy"),
		)
		if err := l.h.Handle(ctx, rec); err != nil {
			b.Fatal(err)
		}
	}
}

func TestAsyncWriterNoIdleTicks(t *testing.T) {
	w, err := newAsyncWriter(writerOptions{
		dir:           t.TempDir(),
		flushInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	w.start()
	defer func() { _ = w.Close() }()

	// Idle right after startup: zero timer wakeups.
	time.Sleep(100 * time.Millisecond)
	if got := w.flushTicks.Load(); got != 0 {
		t.Fatalf("idle asyncWriter fired %d flush ticks before any write, want 0", got)
	}

	// One write arms the timer once, flushes, and disarms.
	w.write(logRecord{line: []byte(`{"msg":"hi"}`), level: slog.LevelInfo})
	time.Sleep(80 * time.Millisecond)
	ticksAfterWrite := w.flushTicks.Load()
	if ticksAfterWrite != 1 {
		t.Fatalf("expected 1 flush tick after single write, got %d", ticksAfterWrite)
	}

	// Idle again: must stay at 1 tick (no periodic wakeups).
	time.Sleep(100 * time.Millisecond)
	if got := w.flushTicks.Load(); got != ticksAfterWrite {
		t.Fatalf("idle asyncWriter kept ticking: %d -> %d", ticksAfterWrite, got)
	}
}
