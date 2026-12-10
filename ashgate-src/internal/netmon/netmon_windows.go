//go:build windows

// Package netmon watches Windows' network configuration: adapters coming
// up or going away and routes changing. It reports the changes as
// structured log records so a support log shows the moment the machine's
// network moved under Ashgate.
package netmon

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"ashgate/internal/logging"

	"golang.org/x/sys/windows"
)

// notifyDebounce is how long changes are collected into one record, so a
// flapping adapter does not flood the log.
const notifyDebounce = 500 * time.Millisecond

// ADDRESS_FAMILY values Windows passes in the change rows.
const (
	addressFamilyUnspec = 0
	addressFamilyInet   = 2
	addressFamilyInet6  = 23
)

var (
	modIphlpapi = windows.NewLazySystemDLL("iphlpapi.dll")

	procNotifyIPInterfaceChange = modIphlpapi.NewProc("NotifyIpInterfaceChange")
	procNotifyRouteChange2      = modIphlpapi.NewProc("NotifyRouteChange2")
	procCancelMibChangeNotify2  = modIphlpapi.NewProc("CancelMibChangeNotify2")

	// Package-level Windows callbacks allocated once via sync.Once.
	// Go's runtime keeps windows.NewCallback slots in a fixed 2000-entry table
	// that is never reclaimed, so allocating per-Monitor callbacks leaks slots
	// and pins Monitor instances forever. CallerContext dispatches to active
	// monitors via monitorsMap instead.
	callbackOnce       sync.Once
	adapterCBAddr      uintptr
	routeCBAddr        uintptr
	callbacksAllocated atomic.Int64

	monitorsMu    sync.RWMutex
	monitorsMap   = map[uintptr]*Monitor{}
	nextMonitorID atomic.Uintptr
)

func ensureCallbacks() (uintptr, uintptr) {
	callbackOnce.Do(func() {
		adapterCBAddr = windows.NewCallback(adapterCallbackDispatch)
		callbacksAllocated.Add(1)
		routeCBAddr = windows.NewCallback(routeCallbackDispatch)
		callbacksAllocated.Add(1)
	})
	return adapterCBAddr, routeCBAddr
}

func registerMonitor(m *Monitor) uintptr {
	id := nextMonitorID.Add(1)
	if id == 0 {
		id = nextMonitorID.Add(1)
	}
	monitorsMu.Lock()
	monitorsMap[id] = m
	monitorsMu.Unlock()
	return id
}

func unregisterMonitor(id uintptr) {
	if id == 0 {
		return
	}
	monitorsMu.Lock()
	delete(monitorsMap, id)
	monitorsMu.Unlock()
}

func lookupMonitor(id uintptr) *Monitor {
	monitorsMu.RLock()
	m := monitorsMap[id]
	monitorsMu.RUnlock()
	return m
}

func adapterCallbackDispatch(ctx uintptr, row *mibIPInterfaceRow, notificationType uintptr) uintptr {
	if m := lookupMonitor(ctx); m != nil {
		return m.adapterChanged(ctx, row, notificationType)
	}
	return 0
}

func routeCallbackDispatch(ctx uintptr, row *mibIPForwardRow, notificationType uintptr) uintptr {
	if m := lookupMonitor(ctx); m != nil {
		return m.routeChanged(ctx, row, notificationType)
	}
	return 0
}

// mibIPInterfaceRow is the leading part of MIB_IPINTERFACE_ROW: the fields
// the callback needs. The rest of the structure is never read.
type mibIPInterfaceRow struct {
	Family         uint16
	_              [6]byte
	InterfaceLuid  uint64
	InterfaceIndex uint32
}

// mibIPForwardRow is the leading part of MIB_IPFORWARD_ROW2.
type mibIPForwardRow struct {
	InterfaceLuid  uint64
	InterfaceIndex uint32
}

// Monitor is one registration with the IP Helper API.
type Monitor struct {
	mu      sync.Mutex
	handles []windows.Handle
	id      uintptr

	deb *debouncer

	stopOnce    sync.Once
	stopped     chan struct{}
	watcherDone chan struct{}
}

// Start registers for adapter and route notifications. Cancelling ctx stops
// the monitor, as Stop does. A failure to register is logged and reported;
// it is not fatal to the caller.
func Start(ctx context.Context) (*Monitor, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	m := &Monitor{
		stopped:     make(chan struct{}),
		watcherDone: make(chan struct{}),
	}
	m.deb = newDebouncer(notifyDebounce, m.emit)
	m.id = registerMonitor(m)

	adapterCB, routeCB := ensureCallbacks()

	adapterH, err := notify(procNotifyIPInterfaceChange, adapterCB, m.id)
	if err != nil {
		unregisterMonitor(m.id)
		m.deb.stop()
		return nil, err
	}
	routeH, err := notify(procNotifyRouteChange2, routeCB, m.id)
	if err != nil {
		cancelNotify(adapterH)
		unregisterMonitor(m.id)
		m.deb.stop()
		return nil, err
	}
	m.mu.Lock()
	m.handles = []windows.Handle{adapterH, routeH}
	m.mu.Unlock()

	go func() {
		defer close(m.watcherDone)
		defer logging.Recover(context.Background(), "netmon.watch")
		select {
		case <-ctx.Done():
			m.Stop()
		case <-m.stopped:
		}
	}()
	return m, nil
}

// Stop cancels the notifications. It is safe to call more than once.
func (m *Monitor) Stop() {
	if m == nil {
		return
	}
	m.stopOnce.Do(func() {
		m.mu.Lock()
		handles := m.handles
		m.handles = nil
		id := m.id
		m.mu.Unlock()
		for _, h := range handles {
			cancelNotify(h)
		}
		unregisterMonitor(id)
		m.deb.stop()
		close(m.stopped)
	})
}

// notify calls one Notify*Change function with a shared callback and the
// monitor's dispatch id as CallerContext.
func notify(proc *windows.LazyProc, callback, callerCtx uintptr) (windows.Handle, error) {
	var h windows.Handle
	r, _, _ := proc.Call(
		uintptr(addressFamilyUnspec),
		callback,
		callerCtx,
		0, // InitialNotification: nothing goes to the log before Start returns
		uintptr(unsafe.Pointer(&h)),
	)
	if r != 0 {
		err := syscall.Errno(r)
		logging.Warn(context.Background(), "diag", logging.EventSysWinAPIError,
			"network change notification failed", "operation", "netmon.register", "err", err)
		return 0, fmt.Errorf("netmon: %s: %w", proc.Name, err)
	}
	return h, nil
}

// cancelNotify unregisters one notification handle.
func cancelNotify(h windows.Handle) {
	if h == 0 {
		return
	}
	r, _, _ := procCancelMibChangeNotify2.Call(uintptr(h))
	if r != 0 {
		err := syscall.Errno(r)
		logging.Warn(context.Background(), "diag", logging.EventSysWinAPIError,
			"network change unregister failed", "operation", "netmon.unregister", "err", err)
	}
}

// adapterChanged is the IpInterfaceChangeCallback. It only records the
// change; the debouncer writes the log record later, outside the system
// thread that called it.
func (m *Monitor) adapterChanged(_ uintptr, row *mibIPInterfaceRow, notificationType uintptr) uintptr {
	defer logging.Recover(context.Background(), "netmon.adapter")
	if row == nil {
		return 0
	}
	m.deb.add(debounceKey{
		event:  logging.EventNetAdapterChange,
		family: row.Family,
		index:  row.InterfaceIndex,
	}, uint32(notificationType))
	return 0
}

// routeChanged is the RouteChangeCallback.
func (m *Monitor) routeChanged(_ uintptr, row *mibIPForwardRow, notificationType uintptr) uintptr {
	defer logging.Recover(context.Background(), "netmon.route")
	if row == nil {
		return 0
	}
	m.deb.add(debounceKey{
		event: logging.EventNetRouteChange,
		index: row.InterfaceIndex,
	}, uint32(notificationType))
	return 0
}

// emit writes one debounced record.
func (m *Monitor) emit(k debounceKey, notificationType uint32, count int) {
	attrs := []any{
		"notification_type", notificationTypeName(notificationType),
		"interface_index", k.index,
		"count", count,
	}
	switch k.event {
	case logging.EventNetAdapterChange:
		attrs = append(attrs, "family", familyName(k.family))
		logging.Info(context.Background(), "network", logging.EventNetAdapterChange,
			"network adapter changed", attrs...)
	default:
		logging.Debug(context.Background(), "network", logging.EventNetRouteChange,
			"system route changed", attrs...)
	}
}

// notificationTypeName names MIB_NOTIFICATION_TYPE.
func notificationTypeName(t uint32) string {
	switch t {
	case 0:
		return "parameter_changed"
	case 1:
		return "added"
	case 2:
		return "deleted"
	case 3:
		return "initial"
	default:
		return strconv.FormatUint(uint64(t), 10)
	}
}

// familyName names an ADDRESS_FAMILY.
func familyName(f uint16) string {
	switch f {
	case addressFamilyInet:
		return "ipv4"
	case addressFamilyInet6:
		return "ipv6"
	default:
		return "unspec"
	}
}

// debounceKey identifies the thing that changed: one record is written per
// key and burst.
type debounceKey struct {
	event  string
	family uint16
	index  uint32
}

// pendingChange accumulates one key's changes until the debounce fires.
type pendingChange struct {
	notificationType uint32
	count            int
}

// debouncer collapses bursts of notifications into one callback per key.
type debouncer struct {
	mu      sync.Mutex
	delay   time.Duration
	emitFn  func(debounceKey, uint32, int)
	pending map[debounceKey]*pendingChange
	timer   *time.Timer
	stopped bool
}

func newDebouncer(delay time.Duration, emit func(debounceKey, uint32, int)) *debouncer {
	if delay <= 0 {
		delay = notifyDebounce
	}
	return &debouncer{delay: delay, emitFn: emit, pending: map[debounceKey]*pendingChange{}}
}

// add records one notification. The first of a burst arms the timer.
func (d *debouncer) add(k debounceKey, notificationType uint32) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped {
		return
	}
	p := d.pending[k]
	if p == nil {
		p = &pendingChange{}
		d.pending[k] = p
	}
	p.notificationType = notificationType
	p.count++
	if d.timer == nil {
		d.timer = time.AfterFunc(d.delay, func() {
			defer logging.Recover(context.Background(), "netmon.debounce")
			d.flush()
		})
	}
}

// flush writes the pending changes. It runs on the timer's goroutine.
func (d *debouncer) flush() {
	if d == nil {
		return
	}
	d.mu.Lock()
	if d.stopped || len(d.pending) == 0 {
		d.timer = nil
		d.mu.Unlock()
		return
	}
	items := d.pending
	d.pending = map[debounceKey]*pendingChange{}
	d.timer = nil
	emit := d.emitFn
	d.mu.Unlock()
	if emit == nil {
		return
	}
	for k, p := range items {
		emit(k, p.notificationType, p.count)
	}
}

// stop cancels the timer and drops whatever was pending.
func (d *debouncer) stop() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.stopped = true
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	d.pending = map[debounceKey]*pendingChange{}
	d.mu.Unlock()
}
