package vless

import (
	"context"
	"errors"
	"strings"
	"sync"
	"syscall"
	"time"

	"ashgate/internal/logging"
)

type logLine struct {
	at time.Time
	s  string
}

var (
	logMu    sync.Mutex
	logLines []logLine
)

func pushLog(s string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return
	}
	logMu.Lock()
	defer logMu.Unlock()
	logLines = append(logLines, logLine{at: time.Now(), s: s})
	if len(logLines) > 64 {
		logLines = logLines[len(logLines)-64:]
	}
}

func clearLog() {
	logMu.Lock()
	logLines = nil
	logMu.Unlock()
}

// RecentLog is the Xray log text recorded since t. Tests use it when a
// handshake fails without a useful SOCKS reply.
func RecentLog(since time.Time) string {
	logMu.Lock()
	defer logMu.Unlock()
	var b strings.Builder
	for _, line := range logLines {
		if !line.at.Before(since) {
			b.WriteString(line.s)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

const (
	notAnswered = "VLESS: сервер не ответил. Проверьте адрес и порт сервера, UUID и ключи"
	noNetwork   = "VLESS: нет подключения к сети"
)

// TunnelError explains why a tunnel opened at start gave no answer. The
// bridge's SOCKS inbound replies before Xray reaches the server, so the
// cause is only in Xray's log. Unknown causes get a generic message rather
// than the raw log.
func TunnelError(start time.Time, err error) error {
	if got := explainSince(err, start); got != nil {
		return got
	}
	return logging.NewExplainedError(err, notAnswered)
}

const certFailed = "VLESS: сервер не прошёл проверку подлинности. Для REALITY проверьте публичный ключ, short id и SNI, для TLS — сертификат сервера (pcs)"

// Explain turns a dial or handshake failure into a short Russian log line.
// Errors that are already specific are returned unchanged.
func Explain(err error) error {
	if err == nil {
		return nil
	}
	if got := explainSince(err, time.Now().Add(-12*time.Second)); got != nil {
		return got
	}
	return err
}

// explainSince classifies err using the Xray log recorded since `since`. It
// returns nil when no known cause matches, so callers keep the original error
// or add their own explanation with NewExplainedError. Every match wraps err,
// so errors.Is/As still reach the dial or syscall error behind it.
func explainSince(err error, since time.Time) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return logging.NewExplainedError(err, "VLESS: нет ответа от сервера (таймаут)")
	}
	msg := err.Error()
	low := strings.ToLower(msg)
	blob := low + "\n" + strings.ToLower(RecentLog(since))
	switch {
	case strings.Contains(msg, "Не удалось разобрать ссылку VLESS"):
		return nil
	case strings.Contains(msg, "локальный мост не запущен"):
		return nil
	case strings.Contains(msg, "отклонена авторизация прокси"):
		return logging.NewExplainedError(err, "VLESS: отклонена авторизация прокси")
	case strings.Contains(blob, "reality") || (strings.Contains(blob, "handshake") && (strings.Contains(blob, "fail") || strings.Contains(blob, "не уда"))):
		return logging.NewExplainedError(err, "REALITY: рукопожатие не удалось. Проверьте публичный ключ, short id и SNI")
	case strings.Contains(blob, "x509:") || strings.Contains(blob, "certificate signed by unknown authority") || strings.Contains(blob, "peer cert") || strings.Contains(blob, "bad certificate"):
		// REALITY with a wrong key ends up checking the decoy site's
		// certificate; TLS fails here on an untrusted certificate.
		return logging.NewExplainedError(err, certFailed)
	case strings.Contains(blob, "splithttp") && (strings.Contains(blob, "unexpected status") || strings.Contains(blob, "bad status code") || strings.Contains(blob, "non-200 error response")):
		return logging.NewExplainedError(err, "VLESS: сервер отклонил запрос XHTTP. Проверьте path и host")
	case strings.Contains(low, "no such host") || strings.Contains(low, "name resolution"):
		return logging.NewExplainedError(err, "VLESS: не удалось найти адрес сервера")
	case strings.Contains(low, "timeout") || strings.Contains(low, "deadline") || strings.Contains(low, "i/o timeout"):
		return logging.NewExplainedError(err, "VLESS: нет ответа от сервера (таймаут)")
	case errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(blob, "connection refused") || strings.Contains(blob, "general failure") || strings.Contains(blob, "actively refused"):
		// XHTTP dials inside the transport, so the outbound only sees a closed
		// pipe; a refused server shows up in the Xray log (blob), not in err.
		return logging.NewExplainedError(err, "VLESS: сервер отклонил соединение")
	case errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) ||
		strings.Contains(low, "network is unreachable") || strings.Contains(low, "network unreachable") ||
		strings.Contains(low, "unreachable network") || strings.Contains(low, "host unreachable") ||
		strings.Contains(low, "unreachable host") || strings.Contains(low, "no route to host"):
		return logging.NewExplainedError(err, noNetwork)
	default:
		return nil
	}
}
