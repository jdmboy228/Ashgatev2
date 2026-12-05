package vless

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"testing"
	"time"

	"ashgate/internal/logging"
)

func TestExplainRussianFailures(t *testing.T) {
	clearLog()
	if got := Explain(context.DeadlineExceeded); got.Error() != "VLESS: нет ответа от сервера (таймаут)" {
		t.Fatal(got)
	}
	if got := Explain(fmt.Errorf("read tcp 127.0.0.1:1: i/o timeout")); got.Error() != "VLESS: нет ответа от сервера (таймаут)" {
		t.Fatal(got)
	}
	if got := Explain(errors.New("socks5: connection refused")); got.Error() != "VLESS: сервер отклонил соединение" {
		t.Fatal(got)
	}
	if got := Explain(errors.New("socks5: general failure")); got.Error() != "VLESS: сервер отклонил соединение" {
		t.Fatal(got)
	}
	pushLog("REALITY: processed invalid connection from 127.0.0.1")
	got := Explain(errors.New("socks5: general failure"))
	if got.Error() != "REALITY: рукопожатие не удалось. Проверьте публичный ключ, short id и SNI" {
		t.Fatal(got)
	}
	// The REALITY line above must not leak into a later, unrelated refusal
	// once it falls out of the window. Stamp it as old.
	logMu.Lock()
	for i := range logLines {
		logLines[i].at = time.Now().Add(-time.Minute)
	}
	logMu.Unlock()
	if got := Explain(errors.New("socks5: connection refused")); got.Error() != "VLESS: сервер отклонил соединение" {
		t.Fatal(got)
	}
	if got := Explain(errors.New("x509: certificate signed by unknown authority")); got.Error() != certFailed {
		t.Fatal(got)
	}
	plain := errors.New("Не удалось разобрать ссылку VLESS: неверный UUID")
	if Explain(plain) != plain {
		t.Fatal(Explain(plain))
	}
	clearLog()
	pushLog("[Info] transport/internet/splithttp: unexpected status 404")
	if got := Explain(errors.New("io: read/write on closed pipe")); got.Error() != "VLESS: сервер отклонил запрос XHTTP. Проверьте path и host" {
		t.Fatal(got)
	}
	clearLog()
	if got := Explain(errors.New("dial tcp: lookup bad.invalid: no such host")); got.Error() != "VLESS: не удалось найти адрес сервера" {
		t.Fatal(got)
	}
}

func TestExplainNetworkErrors(t *testing.T) {
	clearLog()
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"econnrefused", fmt.Errorf("dial tcp 203.0.113.10:443: %w", syscall.ECONNREFUSED), "VLESS: сервер отклонил соединение"},
		{"enetunreach", fmt.Errorf("dial tcp 203.0.113.10:443: %w", syscall.ENETUNREACH), noNetwork},
		{"ehostunreach", fmt.Errorf("dial tcp 203.0.113.10:443: %w", syscall.EHOSTUNREACH), noNetwork},
		{"text network is unreachable", errors.New("connect: network is unreachable"), noNetwork},
		{"text network unreachable", errors.New("network unreachable"), noNetwork},
		{"wsa unreachable network", errors.New("A socket operation was attempted to an unreachable network."), noNetwork},
		{"wsa unreachable host", errors.New("A socket operation was attempted to an unreachable host."), noNetwork},
		{"text no route to host", errors.New("connect: no route to host"), noNetwork},
		{"text host unreachable", errors.New("host unreachable"), noNetwork},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Explain(c.err)
			if got.Error() != c.want {
				t.Fatalf("Explain(%v) = %q, want %q", c.err, got.Error(), c.want)
			}
			if !errors.Is(got, c.err) {
				t.Fatalf("Explain(%v) lost the original cause", c.err)
			}
		})
	}
}

// An XHTTP dial to a dead server fails inside the transport: the VLESS
// outbound then reads a closed pipe. The refusal is only in Xray's log, so
// explainSince must classify it from there.
func TestExplainXHTTPDeadServerRefusal(t *testing.T) {
	clearLog()
	pushLog("[Info] splithttp: failed to GET https://example.com/xh > dial tcp 203.0.113.10:443: connect: connection refused")
	err := errors.New("connection ends > failed to decode response header > io: read/write on closed pipe")
	got := Explain(err)
	if got.Error() != "VLESS: сервер отклонил соединение" {
		t.Fatalf("Explain(xhttp dead server) = %q", got.Error())
	}
	if !errors.Is(got, err) {
		t.Fatal("Explain(xhttp dead server) lost the original cause")
	}
}

// Without a refusal in the log the same closed pipe means the server gave no
// answer (a wrong UUID does the same), so it must stay generic rather than
// borrow the refused text.
func TestExplainClosedPipeWithoutRefusalIsUnknown(t *testing.T) {
	clearLog()
	err := errors.New("connection ends > failed to decode response header > io: read/write on closed pipe")
	if got := Explain(err); got != err {
		t.Fatalf("Explain(closed pipe, no log) = %q, want the original error", got)
	}
	got := TunnelError(time.Now(), err)
	if got.Error() != notAnswered {
		t.Fatalf("TunnelError(closed pipe, no log) = %q, want %q", got.Error(), notAnswered)
	}
	if !errors.Is(got, err) {
		t.Fatal("TunnelError(closed pipe, no log) lost the original cause")
	}
}

func TestExplainUnknownAndTunnelErrorPreserveCause(t *testing.T) {
	clearLog()
	unknown := errors.New("some unexpected failure")
	if got := Explain(unknown); got != unknown {
		t.Fatalf("Explain(unknown) = %v, want the original error", got)
	}

	got := TunnelError(time.Now(), unknown)
	if got.Error() != notAnswered {
		t.Fatalf("TunnelError(unknown) = %q, want %q", got.Error(), notAnswered)
	}
	if !errors.Is(got, unknown) {
		t.Fatal("TunnelError(unknown) lost the original cause")
	}
	var ex *logging.ExplainedError
	if !errors.As(got, &ex) || ex.Unwrap() != unknown {
		t.Fatalf("TunnelError(unknown) = %#v, want an ExplainedError around the cause", got)
	}

	// TunnelError must classify the original error, not its %v text: the
	// flattened text still matches the "deadline" substring, but only the
	// original error keeps context.DeadlineExceeded reachable with errors.Is.
	deadline := fmt.Errorf("proxy handshake: %w", context.DeadlineExceeded)
	got = TunnelError(time.Now(), deadline)
	if got.Error() != "VLESS: нет ответа от сервера (таймаут)" {
		t.Fatalf("TunnelError(deadline) = %q", got.Error())
	}
	if !errors.Is(got, context.DeadlineExceeded) {
		t.Fatal("TunnelError(deadline) lost context.DeadlineExceeded")
	}

	// A null-cause explanation still reports its own message.
	fallback := logging.NewExplainedError(nil, "VLESS: fallback")
	if fallback.Error() != "VLESS: fallback" {
		t.Fatalf("fallback = %q", fallback.Error())
	}
}

func TestExplainXHTTPDialLogsAndCodes(t *testing.T) {
	closedPipe := errors.New("connection ends > failed to decode response header > io: read/write on closed pipe")
	cases := []struct {
		name     string
		logLine  string
		wantMsg  string
		wantCode string
	}{
		{
			name:     "network is unreachable",
			logLine:  "[Info] transport/internet/splithttp: failed to GET https://example.com/xh > dial tcp 203.0.113.10:443: connect: network is unreachable",
			wantMsg:  noNetwork,
			wantCode: "net:unreachable",
		},
		{
			name:     "no route to host",
			logLine:  "[Info] splithttp: failed to GET https://example.com/xh > dial tcp 203.0.113.10:443: connect: no route to host",
			wantMsg:  noNetwork,
			wantCode: "net:unreachable",
		},
		{
			name:     "host unreachable",
			logLine:  "[Info] splithttp: failed to POST https://example.com/xh > dial tcp 203.0.113.10:443: connect: host unreachable",
			wantMsg:  noNetwork,
			wantCode: "net:unreachable",
		},
		{
			name:     "no such host",
			logLine:  "[Info] transport/internet/splithttp: failed to GET https://bad.invalid/xh > dial tcp: lookup bad.invalid: no such host",
			wantMsg:  "VLESS: не удалось найти адрес сервера",
			wantCode: "net:dns",
		},
		{
			name:     "name resolution",
			logLine:  "[Info] splithttp: failed to GET https://bad.invalid/xh > temporary failure in name resolution",
			wantMsg:  "VLESS: не удалось найти адрес сервера",
			wantCode: "net:dns",
		},
		{
			name:     "io timeout",
			logLine:  "[Info] transport/internet/splithttp: failed to GET https://example.com/xh > dial tcp 203.0.113.10:443: i/o timeout",
			wantMsg:  "VLESS: нет ответа от сервера (таймаут)",
			wantCode: "net:timeout",
		},
		{
			name:     "context deadline exceeded",
			logLine:  "[Info] transport/internet/splithttp: failed to GET https://example.com/xh > context deadline exceeded",
			wantMsg:  "VLESS: нет ответа от сервера (таймаут)",
			wantCode: "net:timeout",
		},
		{
			name:     "connection refused",
			logLine:  "[Info] splithttp: failed to GET https://example.com/xh > dial tcp 203.0.113.10:443: connect: connection refused",
			wantMsg:  "VLESS: сервер отклонил соединение",
			wantCode: "net:refused",
		},
		{
			name:     "xhttp status",
			logLine:  "[Info] transport/internet/splithttp: unexpected status 404",
			wantMsg:  "VLESS: сервер отклонил запрос XHTTP. Проверьте path и host",
			wantCode: "vless:xhttp_status",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			clearLog()
			start := time.Now().Add(-10 * time.Millisecond)
			pushLog(c.logLine)
			for _, got := range []error{Explain(closedPipe), TunnelError(start, closedPipe)} {
				if got.Error() != c.wantMsg {
					t.Fatalf("got %q, want %q", got.Error(), c.wantMsg)
				}
				if !errors.Is(got, closedPipe) {
					t.Fatal("lost original closedPipe cause")
				}
				if code := logging.ExplainedCode(got); code != c.wantCode {
					t.Fatalf("ExplainedCode = %q, want %q", code, c.wantCode)
				}
			}
		})
	}
}

func TestExplainIgnoresFreedomAndDNSLogs(t *testing.T) {
	clearLog()
	start := time.Now().Add(-10 * time.Millisecond)
	closedPipe := errors.New("connection ends > failed to decode response header > io: read/write on closed pipe")

	// Background proxy/freedom IPv6 failure or app/dns lookup failure must not
	// turn an unrelated VLESS closed pipe into noNetwork or DNS failure.
	pushLog("[Info] app/proxyman/outbound: failed to process outbound traffic > proxy/freedom: failed to open connection to tcp:[2001:db8::1]:443 > dial tcp [2001:db8::1]:443: connect: network is unreachable")
	pushLog("[Warning] app/dns: failed to lookup ip for domain missing.example: no such host")
	pushLog("[Info] proxy/freedom: failed to open connection to tcp:198.51.100.1:443 > dial tcp 198.51.100.1:443: i/o timeout")

	if got := Explain(closedPipe); got != closedPipe {
		t.Fatalf("Explain(closedPipe with freedom/dns logs) = %q, want original error", got)
	}
	got := TunnelError(start, closedPipe)
	if got.Error() != notAnswered {
		t.Fatalf("TunnelError(closedPipe with freedom/dns logs) = %q, want %q", got.Error(), notAnswered)
	}
	if code := logging.ExplainedCode(got); code != "" {
		t.Fatalf("ExplainedCode(notAnswered) = %q, want empty", code)
	}

	// When a real splithttp error occurs alongside a background freedom IPv6
	// error, the splithttp error wins.
	pushLog("[Info] transport/internet/splithttp: failed to GET https://example.com/xh > dial tcp 203.0.113.10:443: connect: connection refused")
	got = TunnelError(start, closedPipe)
	if got.Error() != "VLESS: сервер отклонил соединение" {
		t.Fatalf("TunnelError(mixed logs) = %q, want connection refused", got.Error())
	}
	if code := logging.ExplainedCode(got); code != "net:refused" {
		t.Fatalf("ExplainedCode(mixed logs) = %q, want net:refused", code)
	}
}

func TestExplainErrorPrecedenceAndIdempotency(t *testing.T) {
	clearLog()
	// An older timeout in the log must not override a concrete refusal in err.
	pushLog("[Info] transport/internet/splithttp: failed to GET https://example.com/xh > dial tcp 203.0.113.10:443: i/o timeout")
	refused := errors.New("dial tcp 203.0.113.10:443: connect: connection refused")
	if got := Explain(refused); got.Error() != "VLESS: сервер отклонил соединение" {
		t.Fatalf("Explain(refused with log timeout) = %q", got.Error())
	}

	// SOCKS5 general failure is an opaque fallback, so a specific splithttp log
	// cause still wins over it.
	clearLog()
	pushLog("[Info] transport/internet/splithttp: failed to GET https://example.com/xh > dial tcp 203.0.113.10:443: connect: network is unreachable")
	if got := Explain(errors.New("socks5: general failure")); got.Error() != noNetwork {
		t.Fatalf("Explain(general failure + xhttp unreachable) = %q, want %q", got.Error(), noNetwork)
	}

	// context.Canceled must never be reclassified by log lines.
	if got := Explain(context.Canceled); !errors.Is(got, context.Canceled) || got != context.Canceled {
		t.Fatalf("Explain(context.Canceled) = %v, want context.Canceled unchanged", got)
	}

	// Already-explained errors are not double-wrapped.
	first := Explain(refused)
	if second := Explain(first); second != first {
		t.Fatalf("Explain(Explain(err)) wrapped twice: %#v != %#v", second, first)
	}
}
