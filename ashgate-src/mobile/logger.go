package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"ashgate/internal/logging"
	"ashgate/internal/mobilecfg"
	"ashgate/internal/vless"
)

// LogSink receives the core's structured log events following logging Schema
// v1. The app implements it on the Kotlin side; gomobile binds it as an
// interface, so every parameter is a plain string and ctxJSON is a flat JSON
// object of typed fields (numbers stay numbers, slices stay arrays).
type LogSink interface {
	OnLog(level string, component string, event string, message string, ctxJSON string)
}

// Levels, lowest first. VERBOSE is accepted as an alias of DEBUG.
const (
	levelDebug = iota
	levelInfo
	levelWarn
	levelError
)

var (
	// logSink is read on every event, so it lives in an atomic pointer.
	logSink  atomic.Pointer[LogSink]
	logLevel atomic.Int32
	levelMu  sync.Mutex // Serialize changes to both the mobile and Xray thresholds.

	// logConnID is the Kotlin connection id every core event belongs to; empty
	// when no session runs. Stop takes it before closing Xray, so a DNS record
	// emitted during shutdown carries no id instead of a later session's.
	logConnID atomic.Pointer[string]
)

func init() { SetLogLevel("INFO") }

// SetLogger installs sink as the receiver of the core's log events. Passing
// nil removes it and stops the observer inside the core, so no event is even
// assembled. Safe to call at any time.
func SetLogger(sink LogSink) {
	if sink == nil {
		// Shutdown: stop accepting new aggregated events, flush buffered
		// summaries while the sink is still installed, then stop the noise
		// ticker and the performance sampler.
		noise.uninstall()
		noise.stopAndFlush()
		perf.stopSampler()
		logSink.Store(nil)
		vless.SetLogObserver(nil)
		return
	}
	noise.install()
	logSink.Store(&sink)
	vless.SetLogObserver(func(level, component, event, message string, fields map[string]any) {
		emitLog(level, component, event, message, fields)
	})
}

// SetConnID records the Kotlin session id the core's events belong to. Kotlin
// calls it when it opens a connection and Stop clears it before closing Xray.
// An empty id means no session: events are emitted with an empty conn_id
// rather than inheriting the next session's id on the Kotlin side.
//
// The write is serialized by mu with Stop, which takes running and the id
// together; that is what keeps a Stop for an old session from clearing the id
// a newer Start has already installed.
func SetConnID(id string) {
	mu.Lock()
	logConnID.Store(&id)
	mu.Unlock()
}

// currentLogConnID is the id stamped on an event emitted right now.
func currentLogConnID() string {
	if p := logConnID.Load(); p != nil {
		return *p
	}
	return ""
}

// takeLogConnID returns the current id and clears it atomically.
func takeLogConnID() string {
	if p := logConnID.Swap(nil); p != nil {
		return *p
	}
	return ""
}

// SetLogLevel sets the lowest level that reaches the sink: VERBOSE, DEBUG,
// INFO, WARN (or WARNING) or ERROR, case-insensitive. VERBOSE is an alias of
// DEBUG; anything else means INFO.
func SetLogLevel(level string) {
	rank := levelRank(level)
	levelMu.Lock()
	defer levelMu.Unlock()
	logLevel.Store(rank)
	vless.SetDebugLogging(rank == levelDebug)
}

// normalizeLevel maps any accepted spelling to one of the four schema levels.
// An unknown name counts as INFO, so a typo never hides errors and never
// floods the app.
func normalizeLevel(level string) string {
	switch strings.ToUpper(strings.TrimSpace(level)) {
	case "VERBOSE", "DEBUG":
		return "DEBUG"
	case "WARN", "WARNING":
		return "WARN"
	case "ERROR":
		return "ERROR"
	default:
		return "INFO"
	}
}

// levelRank maps a level name to its place in the order above. Unknown names
// count as INFO.
func levelRank(level string) int32 {
	switch normalizeLevel(level) {
	case "DEBUG":
		return levelDebug
	case "WARN":
		return levelWarn
	case "ERROR":
		return levelError
	default:
		return levelInfo
	}
}

// emitLog delivers one Schema v1 event with the current session's conn_id.
func emitLog(level, component, event, message string, fields map[string]any) {
	emitLogWithConn(level, component, event, message, fields, currentLogConnID())
}

// emitLogWithConn delivers one Schema v1 event with an explicit conn_id. It
// returns before masking, marshalling or crossing into Java unless a sink is
// set and the level passes. The message and every field value are masked with
// the active (or starting) profile's secrets, and fields are sanitized with
// logging.SanitizeValue; a panic in the app's callback never reaches the core.
//
// DEBUG vless.xray.log and routing.decision are folded into per-window
// summaries by the aggregator; everything else (including every WARN and ERROR)
// passes through immediately and unchanged.
//
// conn_id is always emitted, even when empty: the Kotlin side must be able to
// tell "this event belongs to no session" from "an old core sent no id".
func emitLogWithConn(level, component, event, message string, fields map[string]any, connID string) {
	sink := loadSink()
	if sink == nil || levelRank(level) < logLevel.Load() {
		return
	}
	lvl := normalizeLevel(level)
	message = sanitizeWithActiveProfile(message)
	if lvl == "DEBUG" && noise.record(lvl, component, event, message, fields, connID) {
		return
	}
	deliver(sink, lvl, component, event, message, fields, connID)
}

// deliver masks the fields, adds conn_id and crosses into the app. It is the
// single emission path for both immediate records and aggregated summaries.
func deliver(sink LogSink, lvl, component, event, message string, fields map[string]any, connID string) {
	all := make(map[string]any, len(fields)+1)
	for k, v := range fields {
		all[k] = v
	}
	all["conn_id"] = connID
	ctx := "{}"
	if raw, err := json.Marshal(sanitizeFields(all)); err == nil {
		ctx = string(raw)
	} else if raw, err := json.Marshal(map[string]any{"conn_id": connID}); err == nil {
		// A field that cannot be marshalled must not hide the conn_id: the
		// Kotlin side would then fall back to the next session's id.
		ctx = string(raw)
	}
	safeOnLog(sink, lvl, component, event, message, ctx)
}

func loadSink() LogSink {
	if p := logSink.Load(); p != nil {
		return *p
	}
	return nil
}

// safeOnLog keeps a panic in the Kotlin callback out of the network goroutine.
func safeOnLog(sink LogSink, level, component, event, message, ctx string) {
	defer func() { _ = recover() }()
	sink.OnLog(level, component, event, message, ctx)
}

// sanitizeFields sanitizes every structured field, preserving JSON types:
// numbers stay numbers, booleans stay booleans and string slices stay arrays.
func sanitizeFields(fields map[string]any) map[string]any {
	m := maskingMasker()
	out := make(map[string]any, len(fields))
	for k, v := range fields {
		out[k] = sanitizeFieldValue(k, v, m)
	}
	return out
}

// sanitizeFieldValue runs one value through the shared sanitizer and then
// through the active profile's secret mask. Values that logging already
// masked (they carry its "*" markers) are not masked a second time, which
// would corrupt an address such as 203.0.*.* into 2***.0.*.*.
func sanitizeFieldValue(key string, val any, m *mobilecfg.Masker) any {
	addrKey := isAddressKey(key)
	switch v := val.(type) {
	case string:
		if addrKey && alreadyMasked(v) {
			return m.Mask(logging.SanitizeText(v))
		}
		s, _ := logging.SanitizeValue(key, v).(string)
		return m.Mask(s)
	case []string:
		out := make([]string, len(v))
		for i, s := range v {
			if addrKey && alreadyMasked(s) {
				out[i] = m.Mask(logging.SanitizeText(s))
				continue
			}
			san, _ := logging.SanitizeValue(key, s).(string)
			out[i] = m.Mask(san)
		}
		return out
	default:
		return logging.SanitizeValue(key, val)
	}
}

// isAddressKey matches the address keys logging.SanitizeValue masks with
// MaskServerAddr, so already-masked addresses are not double-masked while
// secret keys (even if a password contains "***") are still redacted.
func isAddressKey(key string) bool {
	switch key {
	case "server", "serveraddr", "proxyaddr", "proxyaddress", "remoteserver",
		"upstreamaddr", "endpoint", "address",
		"server_addr", "proxy_addr", "proxy_address", "remote_server", "upstream_addr":
		return true
	}
	needsNorm := false
	for i := 0; i < len(key); i++ {
		c := key[i]
		if (c >= 'A' && c <= 'Z') || c == '_' || c == '-' || c == ' ' {
			needsNorm = true
			break
		}
	}
	if !needsNorm {
		return false
	}
	var b strings.Builder
	b.Grow(len(key))
	for _, r := range key {
		switch {
		case r >= 'A' && r <= 'Z':
			b.WriteByte(byte(r - 'A' + 'a'))
		case r == '_' || r == '-' || r == ' ':
		default:
			b.WriteRune(r)
		}
	}
	switch b.String() {
	case "server", "serveraddr", "proxyaddr", "proxyaddress", "remoteserver",
		"upstreamaddr", "endpoint", "address":
		return true
	}
	return false
}

type cachedProfileMasker struct {
	profile mobilecfg.Profile
	masker  *mobilecfg.Masker
}

var activeMasker atomic.Pointer[cachedProfileMasker]

func maskingMasker() *mobilecfg.Masker {
	p := maskingProfile()
	if p == (mobilecfg.Profile{}) {
		return nil
	}
	if cur := activeMasker.Load(); cur != nil && cur.profile == p {
		return cur.masker
	}
	m := p.NewMasker()
	activeMasker.Store(&cachedProfileMasker{profile: p, masker: m})
	return m
}

// alreadyMasked reports whether s already carries a MaskServerAddr marker.
func alreadyMasked(s string) bool {
	return strings.Contains(s, "***") || strings.Contains(s, "*.*") || strings.Contains(s, ":*:*")
}

// sanitizeWithActiveProfile hides every secret of the active profile in msg
// and then runs the shared sanitizer, which covers bare UUIDs, proxy links and
// key=value secrets the profile does not know yet (for example while a Start
// is still resolving the address).
func sanitizeWithActiveProfile(msg string) string {
	if msg == "" {
		return ""
	}
	if m := maskingMasker(); m != nil {
		msg = m.Mask(msg)
	}
	return logging.SanitizeText(msg)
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

// maskHost hides the identifying part of a host or host:port with the shared
// masking rules: 203.0.113.10 -> 203.0.*.*, vpn-node1.example.com -> v***.example.com.
func maskHost(host string) string {
	return logging.MaskServerAddr(host)
}

// errorFields builds the Schema v1 error fields for err: the masked message,
// the concrete type, a stable machine code and the unwrapped chain.
func errorFields(err error) map[string]any {
	if err == nil {
		return nil
	}
	// Wrapped errors keep raw dial addresses in their text, and block B put
	// the unwrapped causes (with their addresses) into err_chain. Mask hosts
	// after the profile's secrets and the shared sanitizer, so neither err
	// nor any err_chain entry carries an IP or domain.
	f := map[string]any{"err": logging.MaskHostsInText(sanitizeWithActiveProfile(err.Error()))}
	if typ := errorTypeName(err); typ != "" {
		f["err_type"] = typ
	}
	if code := errorCode(err); code != "" {
		f["err_code"] = code
	}
	if chain := errorChain(err); len(chain) > 0 {
		masked := make([]string, len(chain))
		for i, s := range chain {
			masked[i] = logging.MaskHostsInText(sanitizeWithActiveProfile(s))
		}
		f["err_chain"] = masked
	}
	return f
}

// addErrorFields merges errorFields(err) into fields and returns it. A nil
// error leaves fields untouched.
func addErrorFields(fields map[string]any, err error) map[string]any {
	if fields == nil {
		fields = make(map[string]any, 4)
	}
	for k, v := range errorFields(err) {
		fields[k] = v
	}
	return fields
}

// errorTypeName reports the concrete Go type of err, skipping the generic
// wrappers produced by fmt.Errorf("%w") and errors.Join so callers see the
// meaningful cause type.
func errorTypeName(err error) string {
	t := reflect.TypeOf(err)
	if t == nil {
		return ""
	}
	switch t.String() {
	case "*fmt.wrapError", "*fmt.wrapErrors", "*errors.joinError":
		for _, next := range unwrapped(err) {
			if name := errorTypeName(next); name != "" {
				return name
			}
		}
	case "*logging.ExplainedError":
		// The explanation replaces the cause's message, so report the
		// cause's type; an explanation without a cause has no type.
		for _, next := range unwrapped(err) {
			return errorTypeName(next)
		}
		return ""
	}
	return t.String()
}

// errorCode derives a stable machine code for common error classes. Android
// and Linux report syscall errors as errno:N.
func errorCode(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, context.Canceled):
		return "ctx:canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "ctx:deadline"
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return fmt.Sprintf("errno:%d", uint64(errno))
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "net:timeout"
	}
	return logging.ExplainedCode(err)
}

// errorChain collects every error in err's unwrap tree in pre-order, removing
// duplicates while keeping the first occurrence.
func errorChain(err error) []string {
	var out []string
	seen := make(map[string]struct{}, 8)
	var walk func(error, int)
	walk = func(e error, depth int) {
		if e == nil || depth > 32 {
			return
		}
		s := e.Error()
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
		for _, next := range unwrapped(e) {
			walk(next, depth+1)
		}
	}
	walk(err, 0)
	return out
}

// unwrapped returns the direct children of err, handling both Unwrap() error
// and Unwrap() []error.
func unwrapped(err error) []error {
	switch e := err.(type) {
	case interface{ Unwrap() error }:
		if next := e.Unwrap(); next != nil {
			return []error{next}
		}
	case interface{ Unwrap() []error }:
		return e.Unwrap()
	}
	return nil
}
