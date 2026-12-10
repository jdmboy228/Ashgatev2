package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	timeFormatUTC   = "2006-01-02T15:04:05.000Z"
	timeFormatLocal = "2006-01-02T15:04:05.000Z07:00"

	defaultEvent     = "log.message"
	defaultComponent = "app"
)

// SanitizeTextHook, when non-nil, is applied to msg, err and every err_chain
// entry before the record is written. Defaults to SanitizeText.
var SanitizeTextHook func(string) string = SanitizeText

// SanitizeValueHook, when non-nil, is applied to every extra attribute value.
// Defaults to SanitizeValue.
var SanitizeValueHook func(key string, val any) any = SanitizeValue

// schemaHandler is the slog.Handler that writes schema v1 JSON lines.
type schemaHandler struct {
	w      *asyncWriter
	lc     *LevelController
	runID  string
	pid    int
	attrs  []slog.Attr
	groups []string
}

func (h *schemaHandler) Enabled(_ context.Context, level slog.Level) bool {
	if h == nil || h.lc == nil {
		return true
	}
	// The component is carried as a record attribute, so the exact check
	// happens in Handle. This cheap bound only filters records every
	// component would drop.
	return level >= h.lc.minimum()
}

func (h *schemaHandler) Handle(ctx context.Context, r slog.Record) error {
	if h == nil {
		return nil
	}
	event, component := h.resolveMeta(r)
	if h.lc != nil && !h.lc.Enabled(component, r.Level) {
		return nil
	}
	h.handleResolved(ctx, r, event, component)
	return nil
}

// handleUnchecked writes the record without consulting the level controller.
// Configuration events such as log.level.change use it so raising the level
// cannot hide the record that says so.
func (h *schemaHandler) handleUnchecked(ctx context.Context, r slog.Record) {
	if h == nil {
		return
	}
	event, component := h.resolveMeta(r)
	h.handleResolved(ctx, r, event, component)
}

func (h *schemaHandler) handleResolved(ctx context.Context, r slog.Record, event, component string) {
	line := h.formatRecordResolved(ctx, r, event, component)
	if len(line) == 0 {
		return
	}
	h.w.write(logRecord{line: line, level: r.Level})
}

func (h *schemaHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	next := *h
	next.attrs = append(append([]slog.Attr(nil), h.attrs...), attrs...)
	return &next
}

func (h *schemaHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	next := *h
	next.groups = append(append([]string(nil), h.groups...), name)
	return &next
}

// resolveMeta returns the event code and component without allocating a JSON
// record; Handle needs the component for level filtering.
func (h *schemaHandler) resolveMeta(r slog.Record) (event, component string) {
	h.eachAttr(r, func(key string, v slog.Value, top bool) {
		if !top {
			return
		}
		switch key {
		case "event":
			// First occurrence wins; later ones are kept as extra attributes.
			if event == "" {
				if s := stringValue(v); s != "" {
					event = s
				}
			}
		case "component":
			if component == "" {
				if s := stringValue(v); s != "" {
					component = s
				}
			}
		}
	})
	if event == "" {
		event = defaultEvent
	}
	if component == "" {
		component = defaultComponent
	}
	return event, component
}

// eachAttr walks the handler's preset attributes and the record attributes,
// flattening slog groups into dotted keys. top is true for keys that came from
// the record or the handler root (not from inside a group), where reserved
// schema names are recognised.
func (h *schemaHandler) eachAttr(r slog.Record, fn func(key string, v slog.Value, top bool)) {
	prefix := ""
	if len(h.groups) > 0 {
		prefix = strings.Join(h.groups, ".") + "."
	}
	for _, a := range h.attrs {
		walkAttr(prefix, a, fn)
	}
	r.Attrs(func(a slog.Attr) bool {
		walkAttr(prefix, a, fn)
		return true
	})
}

func walkAttr(prefix string, a slog.Attr, fn func(key string, v slog.Value, top bool)) {
	v := a.Value.Resolve()
	if v.Kind() == slog.KindGroup {
		next := prefix + a.Key + "."
		for _, sub := range v.Group() {
			walkAttr(next, sub, fn)
		}
		return
	}
	fn(prefix+a.Key, v, prefix == "")
}

func stringValue(v slog.Value) string {
	if v.Kind() == slog.KindString {
		return v.String()
	}
	if v.Kind() == slog.KindAny {
		if s, ok := v.Any().(string); ok {
			return s
		}
	}
	return ""
}

// formatRecord renders one schema v1 JSON object without a trailing newline.
func (h *schemaHandler) formatRecord(ctx context.Context, r slog.Record) []byte {
	event, component := h.resolveMeta(r)
	return h.formatRecordResolved(ctx, r, event, component)
}

func (h *schemaHandler) formatRecordResolved(ctx context.Context, r slog.Record, event, component string) []byte {
	ctx = ensureCtx(ctx)
	now := r.Time
	if now.IsZero() {
		now = time.Now()
	}

	fields := make(map[string]any, 24)
	fields["ts"] = now.UTC().Format(timeFormatUTC)
	fields["ts_local"] = now.Format(timeFormatLocal)
	fields["level"] = FormatLevel(r.Level)
	fields["event"] = event
	fields["component"] = component
	fields["run_id"] = h.runID
	fields["pid"] = h.pid

	var (
		opID, connID, parentID, goroutine, source string
		durationMS                                int64
		haveDuration                              bool
		result, errStr, errType, errCode          string
		errChain                                  []string
		stack                                     string
		recovered                                 any
	)
	msg := r.Message

	extras := make([][2]any, 0, 8)
	var eventSeen, componentSeen bool

	h.eachAttr(r, func(key string, v slog.Value, top bool) {
		if !top {
			extras = append(extras, [2]any{key, v.Any()})
			return
		}
		switch key {
		case "event":
			// The first occurrence is the canonical event resolved above.
			if eventSeen {
				extras = append(extras, [2]any{key, v.Any()})
			}
			eventSeen = true
		case "component":
			if componentSeen {
				extras = append(extras, [2]any{key, v.Any()})
			}
			componentSeen = true
		case "op_id":
			opID = stringValue(v)
		case "conn_id":
			connID = stringValue(v)
		case "parent_id":
			parentID = stringValue(v)
		case "goroutine":
			goroutine = stringValue(v)
		case "source":
			source = stringValue(v)
		case "duration_ms":
			durationMS, haveDuration = int64Value(v), true
		case "result":
			result = stringValue(v)
		case "err":
			switch {
			case v.Kind() == slog.KindAny:
				if err, ok := v.Any().(error); ok && err != nil {
					errStr, errType, errCode, errChain = describeError(err)
				} else if s, ok := v.Any().(string); ok {
					errStr = s
				}
			case v.Kind() == slog.KindString:
				errStr = v.String()
			default:
				errStr = fmt.Sprint(v.Any())
			}
		case "err_type":
			errType = stringValue(v)
		case "err_code":
			errCode = stringValue(v)
		case "err_chain":
			errChain = stringSlice(v)
		case "stack":
			stack = stringValue(v)
		case "recovered":
			recovered = v.Any()
		case "msg":
			// The record message wins; keep the colliding attribute under a
			// prefixed key instead of silently dropping it.
			extras = append(extras, [2]any{"attr_msg", v.Any()})
		default:
			extras = append(extras, [2]any{key, v.Any()})
		}
	})

	if opID == "" {
		opID = OpIDFrom(ctx)
	}
	if connID == "" {
		connID = ConnIDFrom(ctx)
	}
	if parentID == "" {
		parentID = ParentIDFrom(ctx)
	}
	if goroutine == "" {
		goroutine = GoroutineFrom(ctx)
	}
	if source == "" && r.PC != 0 {
		source = sourceFromPC(r.PC)
	}

	msg = sanitizeText(msg)
	if errStr != "" {
		errStr = sanitizeText(errStr)
	}
	for i := range errChain {
		errChain[i] = sanitizeText(errChain[i])
	}

	fields["msg"] = msg
	if opID != "" {
		fields["op_id"] = opID
	}
	if connID != "" {
		fields["conn_id"] = connID
	}
	if parentID != "" {
		fields["parent_id"] = parentID
	}
	if goroutine != "" {
		fields["goroutine"] = goroutine
	}
	if source != "" {
		fields["source"] = source
	}
	if haveDuration {
		fields["duration_ms"] = durationMS
	}
	if result != "" {
		fields["result"] = result
	}
	if errStr != "" {
		fields["err"] = errStr
	}
	if errType != "" {
		fields["err_type"] = errType
	}
	if errCode != "" {
		fields["err_code"] = errCode
	}
	if len(errChain) > 0 {
		fields["err_chain"] = errChain
	}
	if stack != "" {
		fields["stack"] = stack
	}
	if recovered != nil {
		fields["recovered"] = jsonSafe(sanitizeValue("recovered", recovered))
	}

	for _, kv := range extras {
		key := kv[0].(string)
		val := sanitizeValue(key, kv[1])
		key = freeKey(fields, key)
		fields[key] = jsonSafe(val)
	}

	line, err := marshalLine(fields)
	if err != nil {
		// Never fail to produce a record: keep the schema fields and report
		// the marshalling problem as the message.
		fallback := map[string]any{
			"ts":        fields["ts"],
			"ts_local":  fields["ts_local"],
			"level":     fields["level"],
			"event":     fields["event"],
			"component": fields["component"],
			"run_id":    h.runID,
			"pid":       h.pid,
			"msg":       "failed to encode log record: " + err.Error(),
		}
		if b, ferr := marshalLine(fallback); ferr == nil {
			return b
		}
		return nil
	}
	return line
}

// freeKey returns key if fields does not use it, otherwise a deterministic
// alternate that cannot overwrite a reserved schema key.
func freeKey(fields map[string]any, key string) string {
	if key == "" {
		key = "attr_empty"
	}
	if _, ok := fields[key]; !ok {
		return key
	}
	root := key
	if !strings.HasPrefix(root, "attr_") {
		root = "attr_" + root
	}
	if _, ok := fields[root]; !ok {
		return root
	}
	for i := 2; ; i++ {
		candidate := fmt.Sprintf("%s_%d", root, i)
		if _, ok := fields[candidate]; !ok {
			return candidate
		}
	}
}

var lineBufPool = sync.Pool{
	New: func() any {
		b := new(bytes.Buffer)
		b.Grow(512)
		return b
	},
}

func marshalLine(fields map[string]any) ([]byte, error) {
	buf := lineBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	err := enc.Encode(fields)
	if err != nil {
		if buf.Cap() <= 64<<10 {
			lineBufPool.Put(buf)
		}
		return nil, err
	}
	raw := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	out := make([]byte, len(raw))
	copy(out, raw)
	if buf.Cap() <= 64<<10 {
		lineBufPool.Put(buf)
	}
	return out, nil
}

var sourcePCCache sync.Map

// sourceFromPC formats the frame at pc as a path relative to the module root.
func sourceFromPC(pc uintptr) string {
	if cached, ok := sourcePCCache.Load(pc); ok {
		return cached.(string)
	}
	frames := runtime.CallersFrames([]uintptr{pc})
	frame, _ := frames.Next()
	res := shortenSource(frame.File, frame.Line)
	sourcePCCache.Store(pc, res)
	return res
}

func shortenSource(file string, line int) string {
	if file == "" {
		return ""
	}
	p := filepathToSlash(file)
	rel := p
	for _, prefix := range []string{"ashgate-src/", "ashgate/"} {
		if strings.HasPrefix(p, prefix) {
			rel = p[len(prefix):]
			break
		}
	}
	if rel == p {
		for _, marker := range []string{"/ashgate-src/", "/ashgate/"} {
			if i := strings.LastIndex(p, marker); i >= 0 {
				rel = p[i+len(marker):]
				break
			}
		}
	}
	if rel == p {
		switch {
		case strings.Contains(p, "/internal/"):
			rel = p[strings.LastIndex(p, "/internal/")+1:]
		case strings.Contains(p, "/cmd/"):
			rel = p[strings.LastIndex(p, "/cmd/")+1:]
		default:
			if i := strings.LastIndex(p, "/"); i >= 0 {
				rel = p[i+1:]
			}
		}
	}
	if line > 0 {
		return fmt.Sprintf("%s:%d", rel, line)
	}
	return rel
}

func filepathToSlash(p string) string {
	return strings.ReplaceAll(p, `\`, "/")
}

func int64Value(v slog.Value) int64 {
	switch v.Kind() {
	case slog.KindInt64:
		return v.Int64()
	case slog.KindUint64:
		return int64(v.Uint64())
	case slog.KindFloat64:
		return int64(v.Float64())
	case slog.KindDuration:
		return v.Duration().Milliseconds()
	case slog.KindAny:
		switch n := v.Any().(type) {
		case int:
			return int64(n)
		case int32:
			return int64(n)
		case int64:
			return n
		case uint:
			return int64(n)
		case uint32:
			return int64(n)
		case uint64:
			return int64(n)
		case float64:
			return int64(n)
		case time.Duration:
			return n.Milliseconds()
		}
	}
	return 0
}

func stringSlice(v slog.Value) []string {
	if v.Kind() == slog.KindAny {
		switch s := v.Any().(type) {
		case []string:
			return append([]string(nil), s...)
		case []error:
			out := make([]string, 0, len(s))
			for _, e := range s {
				if e != nil {
					out = append(out, e.Error())
				}
			}
			return out
		case error:
			if s != nil {
				return []string{s.Error()}
			}
		}
	}
	if s := stringValue(v); s != "" {
		return []string{s}
	}
	return nil
}

// sanitizeText applies SanitizeTextHook, tolerating a panicking hook.
func sanitizeText(s string) (out string) {
	h := SanitizeTextHook
	if h == nil {
		return s
	}
	defer func() {
		if recover() != nil {
			out = s
		}
	}()
	return h(s)
}

// sanitizeValue applies SanitizeValueHook, tolerating a panicking hook.
func sanitizeValue(key string, val any) (out any) {
	if err, ok := val.(error); ok && err != nil {
		val = err.Error()
	}
	h := SanitizeValueHook
	if h == nil {
		return val
	}
	defer func() {
		if recover() != nil {
			out = val
		}
	}()
	return h(key, val)
}

// jsonSafe replaces values encoding/json cannot represent with their textual
// form, so one odd attribute cannot lose the whole record.
func jsonSafe(val any) any {
	switch v := val.(type) {
	case nil, string, bool,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64, uintptr,
		[]string, map[string]string, time.Time, json.Number:
		return val
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return fmt.Sprint(val)
		}
		return val
	case float32:
		if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
			return fmt.Sprint(val)
		}
		return val
	}
	if _, err := json.Marshal(val); err != nil {
		return fmt.Sprint(val)
	}
	return val
}
