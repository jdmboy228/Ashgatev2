package logging

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

const (
	mainLogName  = "ashgate.jsonl"
	errorLogName = "errors.jsonl"

	defaultMaxBytes          int64 = 10 << 20
	defaultMaxFiles                = 10
	defaultErrorMaxBytes     int64 = 5 << 20
	defaultErrorMaxFiles           = 5
	defaultQueueSize               = 8192
	defaultPriorityQueueSize       = 1024
	defaultFlushInterval           = 250 * time.Millisecond
	defaultFlushTimeout            = 5 * time.Second
)

// WriterStats is a point-in-time view of the asynchronous writer.
type WriterStats struct {
	Written          int64
	WrittenErrors    int64
	Dropped          int64
	Rotations        int64
	QueueLen         int
	PriorityQueueLen int
}

// logRecord is one encoded JSON line on its way to disk.
type logRecord struct {
	line  []byte
	level slog.Level
}

// rotatingFile appends to a single file and archives it to .1.gz .. .N.gz when
// it grows past maxBytes. It is not safe for concurrent use; asyncWriter
// guards it with its mutex.
type rotatingFile struct {
	path     string
	maxBytes int64
	maxFiles int
	f        *os.File
	bw       *bufio.Writer
	size     int64
	onRotate func(path string, size int64, archive string)
}

func openRotatingFile(path string, maxBytes int64, maxFiles int) (*rotatingFile, error) {
	r := &rotatingFile{path: path, maxBytes: maxBytes, maxFiles: maxFiles}
	if err := r.open(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *rotatingFile) open() error {
	f, err := os.OpenFile(r.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	r.f = f
	r.bw = bufio.NewWriterSize(f, 64<<10)
	r.size = st.Size()
	return nil
}

func (r *rotatingFile) write(line []byte) error {
	if r.f == nil || r.bw == nil {
		return nil
	}
	need := int64(len(line)) + 1
	if r.maxBytes > 0 && r.size > 0 && r.size+need > r.maxBytes && need <= r.maxBytes {
		r.rotate()
	}
	if _, err := r.bw.Write(line); err != nil {
		return err
	}
	if err := r.bw.WriteByte('\n'); err != nil {
		return err
	}
	r.size += need
	return nil
}

func (r *rotatingFile) flush() error {
	if r.bw == nil {
		return nil
	}
	return r.bw.Flush()
}

func (r *rotatingFile) close() error {
	var first error
	if r.bw != nil {
		if err := r.bw.Flush(); err != nil {
			first = err
		}
		r.bw = nil
	}
	if r.f != nil {
		if err := r.f.Close(); err != nil && first == nil {
			first = err
		}
		r.f = nil
	}
	return first
}

// rotate archives the current file. Failures are intentionally best-effort:
// logging must not stop because a rename or a compressor hiccuped.
func (r *rotatingFile) rotate() {
	if r.f == nil {
		return
	}
	_ = r.bw.Flush()
	_ = r.f.Close()
	r.bw, r.f = nil, nil
	size := r.size
	archive := ""
	if r.maxFiles > 0 {
		for i := r.maxFiles - 1; i >= 1; i-- {
			old := r.archiveName(i)
			if _, err := os.Stat(old); err != nil {
				continue
			}
			dst := r.archiveName(i + 1)
			_ = os.Remove(dst)
			_ = os.Rename(old, dst)
		}
		dst := r.archiveName(1)
		if err := gzipFile(r.path, dst); err == nil {
			_ = os.Remove(r.path)
			archive = dst
		}
	}
	if err := r.open(); err != nil {
		// The directory disappeared or the disk is full. Try once to make a
		// fresh file so the next write has somewhere to go.
		_ = os.MkdirAll(filepath.Dir(r.path), 0o755)
		if err := r.open(); err != nil {
			return
		}
	}
	if r.onRotate != nil {
		r.onRotate(r.path, size, archive)
	}
}

func (r *rotatingFile) archiveName(n int) string {
	return fmt.Sprintf("%s.%d.gz", r.path, n)
}

func gzipFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	zw := gzip.NewWriter(out)
	_, copyErr := io.Copy(zw, in)
	closeErr := zw.Close()
	fileErr := out.Close()
	if copyErr != nil || closeErr != nil || fileErr != nil {
		_ = os.Remove(tmp)
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		return fileErr
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

type writerOptions struct {
	dir           string
	mainMaxBytes  int64
	mainMaxFiles  int
	errMaxBytes   int64
	errMaxFiles   int
	queueSize     int
	prioSize      int
	flushInterval time.Duration
}

// asyncWriter owns the log files and a writer goroutine. Non-error records
// wait in a bounded queue and are dropped (with a counter) when it is full;
// ERROR records use a priority queue and finally a synchronous write, so they
// are never lost.
type asyncWriter struct {
	dir  string
	main *rotatingFile
	errs *rotatingFile

	queue  chan logRecord
	prio   chan logRecord
	flushc chan chan struct{}
	done   chan struct{}

	wg        sync.WaitGroup
	closeOnce sync.Once
	started   bool

	mu     sync.Mutex
	closed atomic.Bool

	flushInterval time.Duration

	dropped       atomic.Int64
	droppedTotal  atomic.Int64
	written       atomic.Int64
	writtenErrors atomic.Int64
	rotations     atomic.Int64
	flushTicks    atomic.Int64

	onRotate  func(path string, size int64, archive string)
	onDropped func(count int64)

	errMu   sync.Mutex
	lastErr error
}

func newAsyncWriter(opts writerOptions) (*asyncWriter, error) {
	if opts.mainMaxBytes <= 0 {
		opts.mainMaxBytes = defaultMaxBytes
	}
	if opts.mainMaxFiles <= 0 {
		opts.mainMaxFiles = defaultMaxFiles
	}
	if opts.errMaxBytes <= 0 {
		opts.errMaxBytes = defaultErrorMaxBytes
	}
	if opts.errMaxFiles <= 0 {
		opts.errMaxFiles = defaultErrorMaxFiles
	}
	if opts.queueSize <= 0 {
		opts.queueSize = defaultQueueSize
	}
	if opts.prioSize <= 0 {
		opts.prioSize = defaultPriorityQueueSize
	}
	if opts.flushInterval <= 0 {
		opts.flushInterval = defaultFlushInterval
	}
	if err := os.MkdirAll(opts.dir, 0o755); err != nil {
		return nil, err
	}
	main, err := openRotatingFile(filepath.Join(opts.dir, mainLogName), opts.mainMaxBytes, opts.mainMaxFiles)
	if err != nil {
		return nil, err
	}
	errs, err := openRotatingFile(filepath.Join(opts.dir, errorLogName), opts.errMaxBytes, opts.errMaxFiles)
	if err != nil {
		_ = main.close()
		return nil, err
	}
	w := &asyncWriter{
		dir:           opts.dir,
		main:          main,
		errs:          errs,
		queue:         make(chan logRecord, opts.queueSize),
		prio:          make(chan logRecord, opts.prioSize),
		flushc:        make(chan chan struct{}),
		done:          make(chan struct{}),
		flushInterval: opts.flushInterval,
	}
	main.onRotate = func(path string, size int64, archive string) {
		w.rotations.Add(1)
		if fn := w.onRotate; fn != nil {
			fn(path, size, archive)
		}
	}
	errs.onRotate = func(path string, size int64, archive string) {
		w.rotations.Add(1)
		if fn := w.onRotate; fn != nil {
			fn(path, size, archive)
		}
	}
	return w, nil
}

func (w *asyncWriter) start() {
	if w == nil {
		return
	}
	w.mu.Lock()
	if w.started {
		w.mu.Unlock()
		return
	}
	w.started = true
	w.mu.Unlock()
	w.wg.Add(1)
	go w.run()
}

func (w *asyncWriter) run() {
	defer w.wg.Done()
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "ashgate: panic in logging.writer: %v\n", r)
		}
	}()
	var flushTimer *time.Timer
	var flushCh <-chan time.Time
	defer func() {
		if flushTimer != nil {
			flushTimer.Stop()
		}
	}()
	armFlush := func() {
		if flushCh != nil {
			return
		}
		if flushTimer == nil {
			flushTimer = time.NewTimer(w.flushInterval)
		} else {
			flushTimer.Reset(w.flushInterval)
		}
		flushCh = flushTimer.C
	}
	disarmFlush := func() {
		if flushTimer != nil {
			if !flushTimer.Stop() && flushCh != nil {
				select {
				case <-flushTimer.C:
				default:
				}
			}
		}
		flushCh = nil
	}
	for {
		select {
		case <-w.done:
			w.drainAll()
			return
		case ch := <-w.flushc:
			w.drainAll()
			disarmFlush()
			close(ch)
		case rec := <-w.prio:
			w.writeRec(rec)
			armFlush()
		case rec := <-w.queue:
			w.writeRec(rec)
			armFlush()
		case <-flushCh:
			flushCh = nil
			w.flushTicks.Add(1)
			w.flushFiles()
			w.reportDropped()
			if w.dropped.Load() > 0 {
				armFlush()
			}
		}
	}
}

func (w *asyncWriter) drainAll() {
	for {
		w.reportDropped()
		select {
		case rec := <-w.prio:
			w.writeRec(rec)
		case rec := <-w.queue:
			w.writeRec(rec)
		default:
			w.flushFiles()
			return
		}
	}
}

// write enqueues a record. Records below ERROR may be dropped; ERROR records
// fall back to a synchronous write when the priority queue is full.
func (w *asyncWriter) write(rec logRecord) {
	if w == nil || w.closed.Load() || rec.line == nil {
		return
	}
	if rec.level >= slog.LevelError {
		select {
		case w.prio <- rec:
		case <-w.done:
		default:
			w.directWrite(rec)
		}
		return
	}
	select {
	case w.queue <- rec:
	case <-w.done:
	default:
		w.dropped.Add(1)
		w.droppedTotal.Add(1)
	}
}

func (w *asyncWriter) directWrite(rec logRecord) {
	if w == nil || w.closed.Load() {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed.Load() {
		return
	}
	w.writeLocked(rec)
}

func (w *asyncWriter) writeRec(rec logRecord) {
	w.mu.Lock()
	w.writeLocked(rec)
	w.mu.Unlock()
}

func (w *asyncWriter) writeLocked(rec logRecord) {
	if rec.line == nil || rec.level < slog.LevelDebug {
		return
	}
	if err := w.main.write(rec.line); err != nil {
		w.setErr(err)
	} else {
		w.written.Add(1)
	}
	if rec.level >= slog.LevelWarn {
		if err := w.errs.write(rec.line); err != nil {
			w.setErr(err)
		} else {
			w.writtenErrors.Add(1)
		}
	}
}

func (w *asyncWriter) reportDropped() {
	n := w.dropped.Swap(0)
	if n <= 0 {
		return
	}
	if fn := w.onDropped; fn != nil {
		fn(n)
	}
}

func (w *asyncWriter) flushFiles() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.main != nil {
		if err := w.main.flush(); err != nil {
			w.setErr(err)
		}
	}
	if w.errs != nil {
		if err := w.errs.flush(); err != nil {
			w.setErr(err)
		}
	}
}

// Flush waits until every record enqueued before the call is on disk.
func (w *asyncWriter) Flush(timeout time.Duration) bool {
	if w == nil {
		return false
	}
	if timeout <= 0 {
		timeout = defaultFlushTimeout
	}
	ch := make(chan struct{})
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case w.flushc <- ch:
	case <-w.done:
		return false
	case <-timer.C:
		return false
	}
	select {
	case <-ch:
		return true
	case <-w.done:
		return false
	case <-timer.C:
		return false
	}
}

// Close drains the queues, flushes and closes the files. It is idempotent.
func (w *asyncWriter) Close() error {
	if w == nil {
		return nil
	}
	w.closeOnce.Do(func() {
		w.closed.Store(true)
		close(w.done)
	})
	w.wg.Wait()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.main != nil {
		if err := w.main.close(); err != nil {
			w.setErr(err)
		}
	}
	if w.errs != nil {
		if err := w.errs.close(); err != nil {
			w.setErr(err)
		}
	}
	return w.err()
}

func (w *asyncWriter) Stats() WriterStats {
	if w == nil {
		return WriterStats{}
	}
	return WriterStats{
		Written:          w.written.Load(),
		WrittenErrors:    w.writtenErrors.Load(),
		Dropped:          w.droppedTotal.Load(),
		Rotations:        w.rotations.Load(),
		QueueLen:         len(w.queue),
		PriorityQueueLen: len(w.prio),
	}
}

func (w *asyncWriter) setErr(err error) {
	if err == nil {
		return
	}
	w.errMu.Lock()
	w.lastErr = err
	w.errMu.Unlock()
}

func (w *asyncWriter) err() error {
	w.errMu.Lock()
	defer w.errMu.Unlock()
	return w.lastErr
}

// flushNow flushes both files synchronously. Used by crash reporting.
func (w *asyncWriter) flushNow() {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.main != nil {
		_ = w.main.flush()
	}
	if w.errs != nil {
		_ = w.errs.flush()
	}
}
