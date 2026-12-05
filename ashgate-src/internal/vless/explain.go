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
	if len(logLines) >= 64 {
		copy(logLines, logLines[1:])
		logLines[len(logLines)-1] = logLine{at: time.Now(), s: s}
		return
	}
	logLines = append(logLines, logLine{at: time.Now(), s: s})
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
	if err == nil || errors.Is(err, context.Canceled) {
		return nil
	}
	var already *logging.ExplainedError
	if errors.As(err, &already) {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return logging.NewExplainedError(err, "VLESS: нет ответа от сервера (таймаут)")
	}
	msg := err.Error()
	low := strings.ToLower(msg)
	logLow := strings.ToLower(proxyLogSince(since))
	blob := low + "\n" + logLow
	switch {
	case strings.Contains(msg, "Не удалось разобрать ссылку VLESS"):
		return nil
	case strings.Contains(msg, "локальный мост не запущен"):
		return nil
	case strings.Contains(msg, "отклонена авторизация прокси"):
		return logging.NewExplainedErrorWithCode(err, "auth:failed", "VLESS: отклонена авторизация прокси")
	case errors.Is(err, syscall.ECONNREFUSED):
		return logging.NewExplainedErrorWithCode(err, "net:refused", "VLESS: сервер отклонил соединение")
	case errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH):
		return logging.NewExplainedErrorWithCode(err, "net:unreachable", noNetwork)
	case strings.Contains(blob, "reality") || (strings.Contains(blob, "handshake") && (strings.Contains(blob, "fail") || strings.Contains(blob, "не уда"))):
		return logging.NewExplainedErrorWithCode(err, "vless:reality", "REALITY: рукопожатие не удалось. Проверьте публичный ключ, short id и SNI")
	case strings.Contains(blob, "x509:") || strings.Contains(blob, "certificate signed by unknown authority") || strings.Contains(blob, "peer cert") || strings.Contains(blob, "bad certificate"):
		// REALITY with a wrong key ends up checking the decoy site's
		// certificate; TLS fails here on an untrusted certificate.
		return logging.NewExplainedErrorWithCode(err, "net:tls", certFailed)
	case strings.Contains(blob, "splithttp") && (strings.Contains(blob, "unexpected status") || strings.Contains(blob, "bad status code") || strings.Contains(blob, "non-200 error response")):
		return logging.NewExplainedErrorWithCode(err, "vless:xhttp_status", "VLESS: сервер отклонил запрос XHTTP. Проверьте path и host")
	}
	// Check err's own text before falling back to Xray's log, so a concrete
	// dial error is not overridden by an older log entry; "general failure"
	// stays last because SOCKS5 uses it as an opaque fallback (like closed pipe).
	if ex := explainDialText(err, low); ex != nil {
		return ex
	}
	if ex := explainDialText(err, logLow); ex != nil {
		return ex
	}
	if strings.Contains(low, "general failure") {
		return logging.NewExplainedErrorWithCode(err, "net:refused", "VLESS: сервер отклонил соединение")
	}
	return nil
}

// explainDialText maps dial-level error text (from err itself or from Xray's
// proxy/transport log for XHTTP's closed-pipe failures) to a user explanation
// and fallback err_code.
func explainDialText(err error, text string) error {
	if text == "" {
		return nil
	}
	switch {
	case strings.Contains(text, "no such host") || strings.Contains(text, "name resolution"):
		return logging.NewExplainedErrorWithCode(err, "net:dns", "VLESS: не удалось найти адрес сервера")
	case strings.Contains(text, "timeout") || strings.Contains(text, "timed out") || strings.Contains(text, "deadline") || strings.Contains(text, "i/o timeout"):
		return logging.NewExplainedErrorWithCode(err, "net:timeout", "VLESS: нет ответа от сервера (таймаут)")
	case strings.Contains(text, "connection refused") || strings.Contains(text, "actively refused"):
		// XHTTP dials inside the transport, so the outbound only sees a closed
		// pipe; a refused server shows up in the Xray log, not in err.
		return logging.NewExplainedErrorWithCode(err, "net:refused", "VLESS: сервер отклонил соединение")
	case strings.Contains(text, "network is unreachable") || strings.Contains(text, "network unreachable") ||
		strings.Contains(text, "unreachable network") || strings.Contains(text, "host unreachable") ||
		strings.Contains(text, "unreachable host") || strings.Contains(text, "no route to host"):
		return logging.NewExplainedErrorWithCode(err, "net:unreachable", noNetwork)
	default:
		return nil
	}
}

// proxyLogSince returns Xray log lines recorded since `since` that belong to
// proxy/transport activity, excluding direct (proxy/freedom), blackhole, DNS
// resolver (app/dns), and TUN lines so background IPv6 or DNS failures on
// other routes cannot hijack VLESS error classification.
func proxyLogSince(since time.Time) string {
	raw := RecentLog(since)
	if raw == "" {
		return ""
	}
	var b strings.Builder
	for _, line := range strings.Split(raw, "\n") {
		if line == "" || isNonProxyLogLine(strings.ToLower(line)) {
			continue
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

func isNonProxyLogLine(low string) bool {
	return strings.Contains(low, "proxy/freedom") ||
		strings.Contains(low, "proxy/blackhole") ||
		strings.Contains(low, "app/dns") ||
		strings.Contains(low, "[tun]") ||
		strings.Contains(low, "proxy/tun") ||
		strings.Contains(low, "failed to resolve ip for target")
}
