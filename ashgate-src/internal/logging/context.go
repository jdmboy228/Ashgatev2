package logging

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"reflect"
	"sync/atomic"
	"syscall"
	"time"
)

type ctxKey int

const (
	opIDKey ctxKey = iota
	connIDKey
	parentIDKey
	goroutineKey
)

// fallbackID seeds NewID when crypto/rand is unavailable.
var fallbackID atomic.Uint64

// NewID returns a 12-character hex identifier used for run, operation and
// connection correlation. It uses crypto/rand and falls back to a counter
// mixed with the clock if the system source fails.
func NewID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	v := uint64(time.Now().UnixNano()) ^ fallbackID.Add(0x9e3779b97f4a7c15)
	return fmt.Sprintf("%012x", v&0xFFFFFFFFFFFF)
}

// WithOpID returns a context carrying an operation correlation ID.
func WithOpID(ctx context.Context, opID string) context.Context {
	return context.WithValue(ensureCtx(ctx), opIDKey, opID)
}

// OpIDFrom returns the operation ID stored in ctx, or "".
func OpIDFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	s, _ := ctx.Value(opIDKey).(string)
	return s
}

// WithConnID returns a context carrying a connection correlation ID.
func WithConnID(ctx context.Context, connID string) context.Context {
	return context.WithValue(ensureCtx(ctx), connIDKey, connID)
}

// ConnIDFrom returns the connection ID stored in ctx, or "".
func ConnIDFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	s, _ := ctx.Value(connIDKey).(string)
	return s
}

// WithParentID returns a context carrying a parent operation ID.
func WithParentID(ctx context.Context, parentID string) context.Context {
	return context.WithValue(ensureCtx(ctx), parentIDKey, parentID)
}

// ParentIDFrom returns the parent operation ID stored in ctx, or "".
func ParentIDFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	s, _ := ctx.Value(parentIDKey).(string)
	return s
}

// WithGoroutine returns a context carrying the role or name of the goroutine.
func WithGoroutine(ctx context.Context, name string) context.Context {
	return context.WithValue(ensureCtx(ctx), goroutineKey, name)
}

// GoroutineFrom returns the goroutine name stored in ctx, or "".
func GoroutineFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	s, _ := ctx.Value(goroutineKey).(string)
	return s
}

// EnsureOpID returns ctx and its operation ID, generating and storing a new
// one when ctx has none.
func EnsureOpID(ctx context.Context) (context.Context, string) {
	ctx = ensureCtx(ctx)
	if id := OpIDFrom(ctx); id != "" {
		return ctx, id
	}
	id := NewID()
	return WithOpID(ctx, id), id
}

func ensureCtx(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// Op is one timed operation. End must be called exactly once; later calls are
// ignored.
type Op struct {
	log       *Logger
	ctx       context.Context
	Component string
	Event     string
	msg       string
	start     time.Time
	level     slog.Level
	ended     atomic.Bool
}

// Context returns the context carrying the operation ID.
func (o *Op) Context() context.Context {
	if o == nil {
		return context.Background()
	}
	return o.ctx
}

// ID returns the operation's correlation ID.
func (o *Op) ID() string {
	if o == nil {
		return ""
	}
	return OpIDFrom(o.ctx)
}

// StartOp starts a timed operation on the default logger and emits
// "<eventBase>.start". When ctx already has an operation ID it is kept.
func StartOp(ctx context.Context, component, eventBase, msg string, attrs ...any) (context.Context, *Op) {
	return Default().startOp(ensureCtx(ctx), slog.LevelInfo, component, eventBase, msg, attrs)
}

// StartOpLevel is StartOp with an explicit level for the start record.
func StartOpLevel(ctx context.Context, level slog.Level, component, eventBase, msg string, attrs ...any) (context.Context, *Op) {
	return Default().startOp(ensureCtx(ctx), level, component, eventBase, msg, attrs)
}

// StartSubOp starts a nested operation: an existing operation ID becomes the
// parent ID and the new operation gets a fresh ID.
func StartSubOp(ctx context.Context, component, eventBase, msg string, attrs ...any) (context.Context, *Op) {
	ctx = ensureCtx(ctx)
	if parent := OpIDFrom(ctx); parent != "" {
		ctx = WithParentID(ctx, parent)
	}
	ctx = WithOpID(ctx, NewID())
	return Default().startOp(ctx, slog.LevelInfo, component, eventBase, msg, attrs)
}

// StartOp starts a timed operation and emits "<eventBase>.start" at INFO.
func (l *Logger) StartOp(ctx context.Context, component, eventBase, msg string, attrs ...any) (context.Context, *Op) {
	return l.startOp(ensureCtx(ctx), slog.LevelInfo, component, eventBase, msg, attrs)
}

// StartOpLevel starts a timed operation at the given level.
func (l *Logger) StartOpLevel(ctx context.Context, level slog.Level, component, eventBase, msg string, attrs ...any) (context.Context, *Op) {
	return l.startOp(ensureCtx(ctx), level, component, eventBase, msg, attrs)
}

// StartSubOp starts a nested operation. If ctx already carries an operation
// ID it becomes the parent ID of the new operation.
func (l *Logger) StartSubOp(ctx context.Context, component, eventBase, msg string, attrs ...any) (context.Context, *Op) {
	ctx = ensureCtx(ctx)
	if parent := OpIDFrom(ctx); parent != "" {
		ctx = WithParentID(ctx, parent)
	}
	ctx = WithOpID(ctx, NewID())
	return l.startOp(ctx, slog.LevelInfo, component, eventBase, msg, attrs)
}

func (l *Logger) startOp(ctx context.Context, level slog.Level, component, eventBase, msg string, attrs []any) (context.Context, *Op) {
	ctx, _ = EnsureOpID(ctx)
	op := &Op{
		log:       l,
		ctx:       ctx,
		Component: component,
		Event:     eventBase,
		msg:       msg,
		start:     time.Now(),
		level:     level,
	}
	if l != nil {
		l.emit(ctx, level, component, eventBase+".start", msg, attrsFrom(attrs), 4)
	}
	return ctx, op
}

// End finishes the operation, computes duration_ms and result, and emits
// "<eventBase>.end". It is a no-op after the first call.
func (o *Op) End(err error, attrs ...any) {
	if o == nil || !o.ended.CompareAndSwap(false, true) {
		return
	}
	if o.log == nil {
		return
	}
	duration := time.Since(o.start).Milliseconds()
	if duration < 0 {
		duration = 0
	}
	result := ClassifyResult(err)
	var level slog.Level
	switch result {
	case "ok":
		level = o.level
	case "cancelled", "timeout":
		level = slog.LevelWarn
	default:
		level = slog.LevelError
	}
	args := make([]any, 0, 6+2*len(attrs))
	args = append(args, "duration_ms", duration, "result", result)
	if err != nil {
		args = append(args, "err", err)
	}
	args = append(args, attrs...)
	o.log.emit(o.ctx, level, o.Component, o.Event+".end", o.msg, attrsFrom(args), 3)
}

// ClassifyResult maps an error to the schema result value.
func ClassifyResult(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	if ExplainedCode(err) == "net:timeout" {
		return "timeout"
	}
	return "error"
}

// describeError returns the sanitised message, concrete type, machine code and
// unwrapped chain for err.
func describeError(err error) (message, typ, code string, chain []string) {
	if err == nil {
		return "", "", "", nil
	}
	message = err.Error()
	typ = errorTypeName(err)
	code = errorCode(err)
	chain = errorChain(err)
	return message, typ, code, chain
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

// errorCode derives a stable machine code for common error classes.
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
		return fmt.Sprintf("win32:%d", uint64(errno))
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "net:timeout"
	}
	return ExplainedCode(err)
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
