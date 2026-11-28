package mobile

import (
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync/atomic"

	"ashgate/internal/mobilecfg"
	"ashgate/internal/vless"
)

// LogSink receives the core's structured log events. The app implements it on
// the Kotlin side; gomobile binds it as an interface, so every parameter is a
// plain string and ctxJSON is a flat JSON object of string fields.
type LogSink interface {
	OnLog(level string, category string, message string, ctxJSON string)
}

// Levels, lowest first. Events below the current one never reach the sink.
const (
	levelVerbose = iota
	levelDebug
	levelInfo
	levelWarn
	levelError
)

var (
	// logSink is read on every event, so it lives in an atomic pointer.
	logSink  atomic.Pointer[LogSink]
	logLevel atomic.Int32
)

func init() { logLevel.Store(levelInfo) }

// SetLogger installs sink as the receiver of the core's log events. Passing
// nil removes it and stops the observer inside the core, so no event is even
// assembled. Safe to call at any time.
func SetLogger(sink LogSink) {
	if sink == nil {
		logSink.Store(nil)
		vless.SetLogObserver(nil)
		return
	}
	logSink.Store(&sink)
	vless.SetLogObserver(func(level, category, message string, fields map[string]string) {
		emitLog(level, category, message, anyFields(fields))
	})
}

// SetLogLevel sets the lowest level that reaches the sink: VERBOSE, DEBUG,
// INFO, WARN or ERROR, case-insensitive. Anything else means INFO.
func SetLogLevel(level string) {
	switch strings.ToUpper(strings.TrimSpace(level)) {
	case "VERBOSE":
		logLevel.Store(levelVerbose)
	case "DEBUG":
		logLevel.Store(levelDebug)
	case "INFO":
		logLevel.Store(levelInfo)
	case "WARN", "WARNING":
		logLevel.Store(levelWarn)
	case "ERROR":
		logLevel.Store(levelError)
	default:
		logLevel.Store(levelInfo)
	}
}

// levelRank maps a level name to its place in the order above. An unknown name
// counts as INFO, so a typo never hides errors and never floods the app.
func levelRank(level string) int32 {
	switch strings.ToUpper(strings.TrimSpace(level)) {
	case "VERBOSE":
		return levelVerbose
	case "DEBUG":
		return levelDebug
	case "WARN", "WARNING":
		return levelWarn
	case "ERROR":
		return levelError
	}
	return levelInfo
}

// emitLog delivers one event to the sink. It returns before masking,
// marshalling or crossing into Java unless a sink is set and the level passes.
// Message and field values are masked with the active (or starting) profile's
// secrets; a panic in the app's callback never reaches the core.
func emitLog(level, category, message string, fields map[string]any) {
	sink := loadSink()
	if sink == nil || levelRank(level) < logLevel.Load() {
		return
	}
	message = sanitizeWithActiveProfile(message)
	ctx := ""
	if len(fields) > 0 {
		out := make(map[string]string, len(fields))
		for k, v := range fields {
			s, ok := v.(string)
			if !ok {
				s = fmt.Sprint(v)
			}
			out[k] = sanitizeWithActiveProfile(s)
		}
		if raw, err := json.Marshal(out); err == nil {
			ctx = string(raw)
		}
	}
	if ctx == "" {
		ctx = "{}"
	}
	safeOnLog(sink, strings.ToUpper(level), category, message, ctx)
}

func loadSink() LogSink {
	if p := logSink.Load(); p != nil {
		return *p
	}
	return nil
}

// safeOnLog keeps a panic in the Kotlin callback out of the network goroutine.
func safeOnLog(sink LogSink, level, category, message, ctx string) {
	defer func() { _ = recover() }()
	sink.OnLog(level, category, message, ctx)
}

func anyFields(fields map[string]string) map[string]any {
	if len(fields) == 0 {
		return nil
	}
	out := make(map[string]any, len(fields))
	for k, v := range fields {
		out[k] = v
	}
	return out
}

var (
	uuidRx   = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	uuid32Rx = regexp.MustCompile(`(?i)\b[0-9a-f]{32}\b`)
	linkRx   = regexp.MustCompile(`(?i)vless://\S+`)
)

// sanitizeWithActiveProfile hides every secret of the active profile in msg,
// plus bare UUIDs and VLESS links the profile does not cover yet (for example
// while a Start is still resolving the address).
func sanitizeWithActiveProfile(msg string) string {
	if msg == "" {
		return ""
	}
	if p := maskingProfile(); p != (mobilecfg.Profile{}) {
		msg = p.Mask(msg)
	}
	msg = uuidRx.ReplaceAllString(msg, "***")
	msg = uuid32Rx.ReplaceAllString(msg, "***")
	msg = linkRx.ReplaceAllString(msg, "vless://***")
	return msg
}

// maskingProfile is the profile whose secrets logs are masked with: the
// running one, or the profile of the Start that has not finished yet (the
// address is resolved before the core is up).
func maskingProfile() mobilecfg.Profile {
	mu.Lock()
	p := activeProfile
	if p == (mobilecfg.Profile{}) {
		p = logProfile
	}
	mu.Unlock()
	return p
}

// maskHost hides the identifying part of a host or host:port: 1.2.3.4 ->
// 1.2.***.4, 2001:db8::1 -> 2001:***, example.com -> ex***.com.
func maskHost(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if strings.Contains(host, "***") {
		return host // already masked
	}
	if h, port, err := net.SplitHostPort(host); err == nil {
		return net.JoinHostPort(maskHostOnly(h), port)
	}
	return maskHostOnly(host)
}

func maskHostOnly(host string) string {
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() == nil {
			if i := strings.IndexByte(host, ':'); i > 0 {
				head := host[:i]
				if len(head) > 4 {
					head = head[:4]
				}
				return head + ":***"
			}
			return "***"
		}
		parts := strings.Split(host, ".")
		if len(parts) == 4 {
			return parts[0] + "." + parts[1] + ".***." + parts[3]
		}
		return "***"
	}
	labels := strings.Split(host, ".")
	first := labels[0]
	if len(first) > 2 {
		first = first[:2]
	}
	if len(labels) > 1 {
		return first + "***." + labels[len(labels)-1]
	}
	return first + "***"
}
