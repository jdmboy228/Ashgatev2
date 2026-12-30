package vless

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ashgate/internal/logging"
)

// Default XMUX pooling and rotation bounds applied to XHTTP outbounds when
// the share link's extra.xmux does not specify them explicitly.
const (
	DefaultXmuxMaxConcurrency   = "8-16"
	DefaultXmuxHMaxRequestTimes = "400-800"
	DefaultXmuxCMaxReuseTimes   = "256-512"
	DefaultXmuxHMaxReusableSecs = "300-600"
)

type probeContextKey struct{}

// WithProbe marks ctx as belonging to a short-lived failover or health probe
// bridge so XMUX rotation events from that bridge are suppressed.
func WithProbe(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, probeContextKey{}, true)
}

func isProbeContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(probeContextKey{}).(bool)
	return v
}

// xhttpActiveCount tracks running non-probe XHTTP bridges and Android instances
// so Xray emits XMUX Debug messages only when an XHTTP tunnel is active.
var xhttpActiveCount atomic.Int32

var xhttpRotateHook atomic.Pointer[func(msg string, fields map[string]any)]

// xmuxLogWindow bounds repeated vless.xhttp.rotate log records per
// (reason, trigger) key so an offline XHTTP dial storm cannot flood the log.
const xmuxLogWindow = 10 * time.Second

type xmuxLogSlot struct {
	lastEmit   time.Time
	suppressed int64
}

type xmuxLogLimiter struct {
	mu     sync.Mutex
	window time.Duration
	now    func() time.Time
	slots  map[string]*xmuxLogSlot
}

func newXmuxLogLimiter(window time.Duration) *xmuxLogLimiter {
	return &xmuxLogLimiter{
		window: window,
		now:    time.Now,
		slots:  make(map[string]*xmuxLogSlot, 8),
	}
}

// allow reports whether a log entry for key should be emitted now, along with
// the count of entries suppressed since the previous emission.
func (l *xmuxLogLimiter) allow(key string) (emit bool, suppressed int64) {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.slots[key]
	if s == nil {
		if len(l.slots) >= 32 {
			clear(l.slots)
		}
		l.slots[key] = &xmuxLogSlot{lastEmit: now}
		return true, 0
	}
	if now.Sub(s.lastEmit) < l.window {
		s.suppressed++
		return false, 0
	}
	sup := s.suppressed
	s.lastEmit = now
	s.suppressed = 0
	return true, sup
}

func (l *xmuxLogLimiter) reset() {
	l.mu.Lock()
	clear(l.slots)
	l.mu.Unlock()
}

var xmuxRotateRL = newXmuxLogLimiter(xmuxLogWindow)

func setXHTTPRotateHook(fn func(msg string, fields map[string]any)) {
	if fn == nil {
		xhttpRotateHook.Store(nil)
		return
	}
	xhttpRotateHook.Store(&fn)
}

// DefaultXPaddingBytes returns a deterministic per-profile xPaddingBytes range
// strictly inside [100, 1000] so unmodified Xray/3x-ui servers accept it while
// avoiding a fixed global fingerprint across installations.
func DefaultXPaddingBytes(server string, _ int, p Params) string {
	hostKey := first(p.SNI, p.Host, server)
	sum := sha256.Sum256([]byte("ashgate-xpadding-v1\x00" + p.UUID + "\x00" + hostKey + "\x00" + p.Path))
	lo := 100 + int(binary.BigEndian.Uint16(sum[0:2])%351)
	span := 250 + int(binary.BigEndian.Uint16(sum[2:4])%251)
	hi := min(1000, lo+span)
	return fmt.Sprintf("%d-%d", lo, hi)
}

func isJSONNull(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))
}

// effectiveXHTTPExtra returns the effective XHTTP extra JSON for an outbound
// without mutating p.Extra, filling per-profile xPaddingBytes and smart xmux
// defaults for any absent or null keys.
func effectiveXHTTPExtra(server string, port int, p Params) (json.RawMessage, error) {
	if p.Network != "xhttp" {
		return p.Extra, nil
	}
	obj := map[string]json.RawMessage{}
	if !isJSONNull(p.Extra) {
		if err := json.Unmarshal(p.Extra, &obj); err != nil {
			return nil, err
		}
		if obj == nil {
			obj = map[string]json.RawMessage{}
		}
	}
	if rawPad, ok := obj["xPaddingBytes"]; !ok || isJSONNull(rawPad) {
		b, err := json.Marshal(DefaultXPaddingBytes(server, port, p))
		if err != nil {
			return nil, err
		}
		obj["xPaddingBytes"] = b
	}
	xmux := map[string]json.RawMessage{}
	if rawXmux, ok := obj["xmux"]; ok && !isJSONNull(rawXmux) {
		if err := json.Unmarshal(rawXmux, &xmux); err != nil {
			return nil, err
		}
		if xmux == nil {
			xmux = map[string]json.RawMessage{}
		}
	}
	hasMaxConn := false
	if rawMC, ok := xmux["maxConnections"]; ok && !isJSONNull(rawMC) {
		if _, hi, err := parseExtraRange(rawMC); err == nil && hi > 0 {
			hasMaxConn = true
		}
	}
	setXmuxDefault := func(key, val string) error {
		if cur, ok := xmux[key]; !ok || isJSONNull(cur) {
			b, err := json.Marshal(val)
			if err != nil {
				return err
			}
			xmux[key] = b
		}
		return nil
	}
	if !hasMaxConn {
		if err := setXmuxDefault("maxConcurrency", DefaultXmuxMaxConcurrency); err != nil {
			return nil, err
		}
	}
	for _, kv := range [][2]string{
		{"hMaxRequestTimes", DefaultXmuxHMaxRequestTimes},
		{"cMaxReuseTimes", DefaultXmuxCMaxReuseTimes},
		{"hMaxReusableSecs", DefaultXmuxHMaxReusableSecs},
	} {
		if err := setXmuxDefault(kv[0], kv[1]); err != nil {
			return nil, err
		}
	}
	xmuxRaw, err := json.Marshal(xmux)
	if err != nil {
		return nil, err
	}
	obj["xmux"] = xmuxRaw
	out, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(out), nil
}

// parseXmuxDebug classifies Xray splithttp XMUX debug lines into safe
// structured fields for vless.xhttp.rotate. Never returns IP, UUID, SNI, path,
// or keys.
func parseXmuxDebug(s string) (msg string, fields map[string]any, ok bool) {
	if !strings.Contains(s, "XMUX: ") {
		return "", nil, false
	}
	if strings.Contains(s, "XMUX: removing xmuxClient") {
		fields = map[string]any{
			"reason": "rotate",
		}
		if running, found := parseLabeledInt(s, "Running = "); found {
			fields["running"] = running
		}
		trigger := "limit"
		switch {
		case strings.Contains(s, "IsClosed() = true"):
			trigger = "closed"
		case isLabeledZero(s, "leftUsage = "):
			trigger = "reuse_limit"
		case isLabeledNonPositive(s, "LeftRequests = "):
			trigger = "request_limit"
		default:
			if rest, found := afterLabel(s, "UnreusableAt = "); found && !strings.HasPrefix(rest, "0001-01-01") {
				trigger = "max_age"
			}
		}
		fields["trigger"] = trigger
		return "XHTTP connection rotated", fields, true
	}
	if strings.Contains(s, "XMUX: creating xmuxClient because maxConcurrency was hit") {
		fields = map[string]any{
			"reason": "scale",
		}
		if n, found := parseLabeledInt(s, "xmuxClients = "); found && n >= 0 {
			fields["pool_size"] = n + 1
		}
		return "XHTTP connection scaled", fields, true
	}
	return "", nil, false
}

func observeXmuxDebug(s string) {
	msg, fields, ok := parseXmuxDebug(s)
	if !ok {
		return
	}
	if h := xhttpRotateHook.Load(); h != nil && *h != nil {
		cp := make(map[string]any, len(fields))
		for k, v := range fields {
			cp[k] = v
		}
		(*h)(msg, cp)
	}
	reasonStr, _ := fields["reason"].(string)
	triggerStr, _ := fields["trigger"].(string)
	emit, suppressed := xmuxRotateRL.allow(reasonStr + "|" + triggerStr)
	if !emit {
		return
	}
	if suppressed > 0 {
		fields["suppressed"] = suppressed
	}
	if obs := getLogObserver(); obs != nil {
		callObserver(obs, "DEBUG", "vless", logging.EventVLESSXHTTPRotate, msg, fields)
		return
	}
	attrs := make([]any, 0, len(fields)*2)
	if v, exists := fields["reason"]; exists {
		attrs = append(attrs, "reason", v)
	}
	if v, exists := fields["trigger"]; exists {
		attrs = append(attrs, "trigger", v)
	}
	if v, exists := fields["running"]; exists {
		attrs = append(attrs, "running", v)
	}
	if v, exists := fields["pool_size"]; exists {
		attrs = append(attrs, "pool_size", v)
	}
	if v, exists := fields["suppressed"]; exists {
		attrs = append(attrs, "suppressed", v)
	}
	logging.Debug(context.Background(), "vless", logging.EventVLESSXHTTPRotate, msg, attrs...)
}

func afterLabel(s, label string) (string, bool) {
	idx := strings.Index(s, label)
	if idx < 0 {
		return "", false
	}
	return strings.TrimSpace(s[idx+len(label):]), true
}

func parseLabeledInt(s, label string) (int, bool) {
	rest, ok := afterLabel(s, label)
	if !ok || rest == "" {
		return 0, false
	}
	end := 0
	if rest[0] == '-' || rest[0] == '+' {
		end = 1
	}
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	if end == 0 || (end == 1 && (rest[0] == '-' || rest[0] == '+')) {
		return 0, false
	}
	n, err := strconv.Atoi(rest[:end])
	if err != nil {
		return 0, false
	}
	return n, true
}

func isLabeledZero(s, label string) bool {
	n, ok := parseLabeledInt(s, label)
	return ok && n == 0
}

func isLabeledNonPositive(s, label string) bool {
	n, ok := parseLabeledInt(s, label)
	return ok && n <= 0
}

func extractProxyNetwork(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var doc struct {
		Outbounds []struct {
			Tag            string `json:"tag"`
			StreamSettings struct {
				Network string `json:"network"`
			} `json:"streamSettings"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Outbounds) == 0 {
		return ""
	}
	idx := 0
	for i, ob := range doc.Outbounds {
		if ob.Tag == tagProxy {
			idx = i
			break
		}
	}
	netName := strings.TrimSpace(doc.Outbounds[idx].StreamSettings.Network)
	if netName == "" {
		return ""
	}
	return canonicalNetwork(netName)
}
