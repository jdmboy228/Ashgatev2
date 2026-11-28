// Package logging writes Ashgate's structured logs: one JSON object per line
// (schema v1), with correlation IDs, dynamic levels, rotation, a separate
// errors.jsonl and standalone crash records.
//
// The package is built on the standard library's log/slog: a Logger owns a
// slog.Handler that renders the schema, an asynchronous writer that owns the
// files, and a LevelController that is read on every record.
package logging

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sync/atomic"
	"time"
)

// Options configures a Logger. Zero values select defaults.
type Options struct {
	// Dir is the log directory; DefaultLogDir when empty.
	Dir string
	// Level is the initial global level when non-zero (DEBUG is negative).
	Level slog.Level
	// Levels lets the caller supply an existing controller instead of the
	// package default.
	Levels *LevelController
	// RunID overrides the process run id, mainly for tests.
	RunID string
	// MaxBytes and MaxFiles configure ashgate.jsonl rotation.
	MaxBytes int64
	MaxFiles int
	// ErrorMaxBytes and ErrorMaxFiles configure errors.jsonl rotation.
	ErrorMaxBytes int64
	ErrorMaxFiles int
	// QueueSize is the bounded queue for records below ERROR.
	QueueSize int
	// PriorityQueueSize is the bounded queue for ERROR records.
	PriorityQueueSize int
	// FlushInterval bounds how long a written record stays buffered.
	FlushInterval time.Duration
}

// Logger is the structured logger. Methods are safe on a nil receiver: a
// package-level call before Init is a no-op rather than a panic.
type Logger struct {
	h     *schemaHandler
	w     *asyncWriter
	lc    *LevelController
	runID string
	dir   string

	watchdogOnce atomic.Pointer[Watchdog]
}

var (
	// processRunID is generated once per process run.
	processRunID = NewID()
	// globalLevels exists before Init so Levels() can be configured and
	// package-level calls remain safe.
	globalLevels = NewLevelController()
	// defaultLogger is the process-wide logger installed by Init.
	defaultLogger atomic.Pointer[Logger]
)

// New creates a logger that writes to opts.Dir. It does not replace the
// package default; use Init for that. The caller must Close it.
func New(opts Options) (*Logger, error) {
	return newLogger(opts, opts.Levels, processRunID)
}

// Init creates the process logger and installs it as the default. A previous
// logger, if any, is closed.
func Init(opts Options) error {
	if opts.Levels == nil {
		opts.Levels = globalLevels
	}
	l, err := newLogger(opts, opts.Levels, processRunID)
	if err != nil {
		return err
	}
	if old := defaultLogger.Swap(l); old != nil {
		_ = old.Close()
	}
	return nil
}

func newLogger(opts Options, lc *LevelController, runID string) (*Logger, error) {
	if lc == nil {
		lc = NewLevelController()
	}
	if runID == "" {
		runID = processRunID
	}
	dir := opts.Dir
	if dir == "" {
		dir = DefaultLogDir()
	}
	w, err := newAsyncWriter(writerOptions{
		dir:           dir,
		mainMaxBytes:  opts.MaxBytes,
		mainMaxFiles:  opts.MaxFiles,
		errMaxBytes:   opts.ErrorMaxBytes,
		errMaxFiles:   opts.ErrorMaxFiles,
		queueSize:     opts.QueueSize,
		prioSize:      opts.PriorityQueueSize,
		flushInterval: opts.FlushInterval,
	})
	if err != nil {
		return nil, err
	}
	l := &Logger{
		h: &schemaHandler{
			w:     w,
			lc:    lc,
			runID: runID,
			pid:   os.Getpid(),
		},
		w:     w,
		lc:    lc,
		runID: runID,
		dir:   dir,
	}
	w.onRotate = func(path string, size int64, archive string) {
		attrs := []slog.Attr{
			slog.String("file", filepath.Base(path)),
			slog.Int64("size_bytes", size),
		}
		if archive != "" {
			attrs = append(attrs, slog.String("archive", filepath.Base(archive)))
		}
		l.emit(context.Background(), slog.LevelInfo, "diag", EventLogRotate, "log file rotated", attrs, 4)
	}
	w.onDropped = func(n int64) {
		l.emit(context.Background(), slog.LevelWarn, "diag", EventLogBufferDropped, "log records dropped",
			[]slog.Attr{slog.Int64("dropped_count", n)}, 4)
	}
	lc.setEmit(func(oldLevel, newLevel slog.Level, component string) {
		attrs := []slog.Attr{
			slog.String("old", FormatLevel(oldLevel)),
			slog.String("new", FormatLevel(newLevel)),
		}
		if component != "" {
			attrs = append(attrs, slog.String("target", component))
		}
		l.emitUnfiltered(context.Background(), slog.LevelInfo, "diag", EventLogLevelChange, "log level changed", attrs, 4)
	})
	if opts.Level != 0 {
		lc.setGlobalSilent(opts.Level)
	}
	w.start()
	return l, nil
}

// Default returns the process logger, or nil before Init.
func Default() *Logger { return defaultLogger.Load() }

// Handler returns the slog.Handler behind l, or nil.
func (l *Logger) Handler() slog.Handler {
	if l == nil {
		return nil
	}
	return l.h
}

// RunID returns the process run id.
func RunID() string {
	if l := Default(); l != nil {
		return l.runID
	}
	return processRunID
}

// LogDir returns the directory the process logger writes to.
func LogDir() string {
	if l := Default(); l != nil {
		return l.dir
	}
	return DefaultLogDir()
}

// Levels returns the controller used by the process logger. Before Init it is
// the shared pre-init controller, so early configuration is kept.
func Levels() *LevelController {
	if l := Default(); l != nil {
		return l.lc
	}
	return globalLevels
}

// Stats returns the writer counters. Before Init it returns zero values.
func Stats() WriterStats {
	if l := Default(); l != nil {
		return l.w.Stats()
	}
	return WriterStats{}
}

// Flush waits until records enqueued before the call are written.
func Flush(timeout time.Duration) {
	if l := Default(); l != nil {
		l.Flush(timeout)
	}
}

// Close drains and closes the process logger. Later package-level calls are
// no-ops.
func Close() error {
	if l := defaultLogger.Swap(nil); l != nil {
		return l.Close()
	}
	return nil
}

// Flush waits until records enqueued before the call are written. It reports
// false when the timeout expired first.
func (l *Logger) Flush(timeout time.Duration) bool {
	if l == nil {
		return false
	}
	return l.w.Flush(timeout)
}

// Close drains the queues and closes the files.
func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	if wd := l.watchdogOnce.Load(); wd != nil {
		wd.Close()
	}
	return l.w.Close()
}

// LogDir returns l's log directory.
func (l *Logger) LogDir() string {
	if l == nil {
		return DefaultLogDir()
	}
	return l.dir
}

// RunID returns l's run id.
func (l *Logger) RunID() string {
	if l == nil {
		return processRunID
	}
	return l.runID
}

// Levels returns l's level controller.
func (l *Logger) Levels() *LevelController {
	if l == nil {
		return globalLevels
	}
	return l.lc
}

// Stats returns l's writer counters.
func (l *Logger) Stats() WriterStats {
	if l == nil {
		return WriterStats{}
	}
	return l.w.Stats()
}

// Watchdog returns a lazily created watchdog bound to l.
func (l *Logger) Watchdog() *Watchdog {
	if l == nil {
		return nil
	}
	if wd := l.watchdogOnce.Load(); wd != nil {
		return wd
	}
	wd := NewWatchdog(l)
	if l.watchdogOnce.CompareAndSwap(nil, wd) {
		return wd
	}
	wd.Close()
	return l.watchdogOnce.Load()
}

// Event emits one record at level. Empty component and event fall back to
// "app" and "log.message".
func (l *Logger) Event(ctx context.Context, level slog.Level, component, event, msg string, attrs ...any) {
	l.emit(ctx, level, component, event, msg, attrsFrom(attrs), 3)
}

// Debug emits a DEBUG record.
func (l *Logger) Debug(ctx context.Context, component, event, msg string, attrs ...any) {
	l.emit(ctx, slog.LevelDebug, component, event, msg, attrsFrom(attrs), 3)
}

// Info emits an INFO record.
func (l *Logger) Info(ctx context.Context, component, event, msg string, attrs ...any) {
	l.emit(ctx, slog.LevelInfo, component, event, msg, attrsFrom(attrs), 3)
}

// Warn emits a WARN record.
func (l *Logger) Warn(ctx context.Context, component, event, msg string, attrs ...any) {
	l.emit(ctx, slog.LevelWarn, component, event, msg, attrsFrom(attrs), 3)
}

// Error emits an ERROR record. err may be nil.
func (l *Logger) Error(ctx context.Context, component, event, msg string, err error, attrs ...any) {
	args := make([]any, 0, 2+len(attrs))
	if err != nil {
		args = append(args, "err", err)
	}
	args = append(args, attrs...)
	l.emit(ctx, slog.LevelError, component, event, msg, attrsFrom(args), 3)
}

// ErrorWithStack is Error plus a captured goroutine stack.
func (l *Logger) ErrorWithStack(ctx context.Context, component, event, msg string, err error, attrs ...any) {
	args := make([]any, 0, 4+len(attrs))
	if err != nil {
		args = append(args, "err", err)
	}
	args = append(args, "stack", string(debug.Stack()))
	args = append(args, attrs...)
	l.emit(ctx, slog.LevelError, component, event, msg, attrsFrom(args), 3)
}

// emit renders and enqueues one record. pcSkip is the number of stack frames
// to skip when capturing the caller's source location.
func (l *Logger) emit(ctx context.Context, level slog.Level, component, event, msg string, attrs []slog.Attr, pcSkip int) {
	if l == nil {
		return
	}
	if l.lc != nil && !l.lc.Enabled(effectiveComponent(component), level) {
		return
	}
	var pcs [1]uintptr
	runtime.Callers(pcSkip, pcs[:])
	r := slog.NewRecord(time.Now(), level, msg, pcs[0])
	r.AddAttrs(
		slog.String("event", effectiveEvent(event)),
		slog.String("component", effectiveComponent(component)),
	)
	r.AddAttrs(attrs...)
	_ = l.h.Handle(ensureCtx(ctx), r)
}

// emitUnfiltered is emit without the level check. Only configuration events
// whose own level change could hide them use it.
func (l *Logger) emitUnfiltered(ctx context.Context, level slog.Level, component, event, msg string, attrs []slog.Attr, pcSkip int) {
	if l == nil {
		return
	}
	var pcs [1]uintptr
	runtime.Callers(pcSkip, pcs[:])
	r := slog.NewRecord(time.Now(), level, msg, pcs[0])
	r.AddAttrs(
		slog.String("event", effectiveEvent(event)),
		slog.String("component", effectiveComponent(component)),
	)
	r.AddAttrs(attrs...)
	l.h.handleUnchecked(ensureCtx(ctx), r)
}

func effectiveEvent(event string) string {
	if event == "" {
		return defaultEvent
	}
	return event
}

func effectiveComponent(component string) string {
	if component == "" {
		return defaultComponent
	}
	return component
}

// Package-level helpers are safe no-ops before Init.

// Event emits one record on the default logger.
func Event(ctx context.Context, level slog.Level, component, event, msg string, attrs ...any) {
	if l := Default(); l != nil {
		l.emit(ctx, level, component, event, msg, attrsFrom(attrs), 3)
	}
}

// Debug emits a DEBUG record on the default logger.
func Debug(ctx context.Context, component, event, msg string, attrs ...any) {
	if l := Default(); l != nil {
		l.emit(ctx, slog.LevelDebug, component, event, msg, attrsFrom(attrs), 3)
	}
}

// Info emits an INFO record on the default logger.
func Info(ctx context.Context, component, event, msg string, attrs ...any) {
	if l := Default(); l != nil {
		l.emit(ctx, slog.LevelInfo, component, event, msg, attrsFrom(attrs), 3)
	}
}

// Warn emits a WARN record on the default logger.
func Warn(ctx context.Context, component, event, msg string, attrs ...any) {
	if l := Default(); l != nil {
		l.emit(ctx, slog.LevelWarn, component, event, msg, attrsFrom(attrs), 3)
	}
}

// Error emits an ERROR record on the default logger.
func Error(ctx context.Context, component, event, msg string, err error, attrs ...any) {
	if l := Default(); l != nil {
		args := make([]any, 0, 2+len(attrs))
		if err != nil {
			args = append(args, "err", err)
		}
		args = append(args, attrs...)
		l.emit(ctx, slog.LevelError, component, event, msg, attrsFrom(args), 3)
	}
}

// ErrorWithStack emits an ERROR record with a stack on the default logger.
func ErrorWithStack(ctx context.Context, component, event, msg string, err error, attrs ...any) {
	if l := Default(); l != nil {
		args := make([]any, 0, 4+len(attrs))
		if err != nil {
			args = append(args, "err", err)
		}
		args = append(args, "stack", string(debug.Stack()))
		args = append(args, attrs...)
		l.emit(ctx, slog.LevelError, component, event, msg, attrsFrom(args), 3)
	}
}

// attrsFrom converts slog-style key/value pairs into attributes. A trailing
// key without a value is preserved under !BADKEY, like slog does.
func attrsFrom(args []any) []slog.Attr {
	if len(args) == 0 {
		return nil
	}
	out := make([]slog.Attr, 0, len(args))
	for i := 0; i < len(args); i++ {
		switch a := args[i].(type) {
		case slog.Attr:
			out = append(out, a)
		case string:
			if i+1 < len(args) {
				out = append(out, slog.Any(a, args[i+1]))
				i++
			} else {
				out = append(out, slog.String("!BADKEY", a))
			}
		default:
			out = append(out, slog.Any("!BADKEY", a))
		}
	}
	return out
}

// WriteCrash records a panic synchronously: a standalone crash file, plus a
// runtime.panic record in ashgate.jsonl and errors.jsonl. It returns the crash
// file path (empty before Init).
func (l *Logger) WriteCrash(ctx context.Context, goroutineName string, recovered any, stack []byte) string {
	if l == nil {
		return ""
	}
	ctx = ensureCtx(ctx)
	msg := "panic"
	if recovered != nil {
		msg = fmt.Sprintf("panic: %v", recovered)
	}
	r := slog.NewRecord(time.Now(), slog.LevelError, msg, 0)
	r.AddAttrs(slog.String("component", "diag"), slog.String("event", EventRuntimePanic))
	if goroutineName != "" {
		r.AddAttrs(slog.String("goroutine", goroutineName))
	}
	if recovered != nil {
		r.AddAttrs(slog.Any("recovered", fmt.Sprint(recovered)))
	}
	if len(stack) > 0 {
		r.AddAttrs(slog.String("stack", string(stack)))
	}
	line := l.h.formatRecord(ctx, r)

	_ = os.MkdirAll(l.dir, 0o755)
	stamp := time.Now().Format("20060102-150405.000")
	path := filepath.Join(l.dir, fmt.Sprintf("crash-%s-%s.jsonl", stamp, l.runID))
	payload := make([]byte, 0, len(line)+1)
	payload = append(payload, line...)
	payload = append(payload, '\n')
	_ = os.WriteFile(path, payload, 0o600)

	l.w.directWrite(logRecord{line: line, level: slog.LevelError})
	crashRec := slog.NewRecord(time.Now(), slog.LevelInfo, "crash file written", 0)
	crashRec.AddAttrs(
		slog.String("component", "diag"),
		slog.String("event", EventRuntimeCrashWritten),
		slog.String("file", filepath.Base(path)),
	)
	if crashLine := l.h.formatRecord(ctx, crashRec); len(crashLine) > 0 {
		l.w.directWrite(logRecord{line: crashLine, level: slog.LevelInfo})
	}
	l.w.flushNow()
	return path
}

// WriteCrash writes a crash record through the default logger.
func WriteCrash(ctx context.Context, goroutineName string, recovered any, stack []byte) string {
	if l := Default(); l != nil {
		return l.WriteCrash(ctx, goroutineName, recovered, stack)
	}
	return ""
}

// Recover is meant to be deferred at the top of a goroutine. It logs the
// panic with its goroutine role and full stack, and writes a crash file.
func Recover(ctx context.Context, goroutineName string) {
	r := recover()
	if r == nil {
		return
	}
	stack := debug.Stack()
	if l := Default(); l != nil {
		l.WriteCrash(ctx, goroutineName, r, stack)
		return
	}
	fmt.Fprintf(os.Stderr, "ashgate: panic in %s: %v\n%s", goroutineName, r, stack)
}

// Go starts fn on a new goroutine with a name in its context and a panic
// handler installed.
func Go(ctx context.Context, name string, fn func(context.Context)) {
	if fn == nil {
		return
	}
	go func() {
		ctx := WithGoroutine(ensureCtx(ctx), name)
		defer Recover(ctx, name)
		fn(ctx)
	}()
}
