// Package mobile is the Android app's core, bound with gomobile. It reads
// profiles and runs Xray on the VpnService's TUN descriptor. Profiles cross
// the boundary as JSON (see mobilecfg.Profile).
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ashgate/internal/bootstrap"
	"ashgate/internal/logging"
	"ashgate/internal/mobilecfg"
	"ashgate/internal/vless"
)

// Mtu is the TUN's MTU; VpnService.Builder gets the same value.
const Mtu = mobilecfg.MTU

// mobileMemoryLimitBytes caps Go's soft memory limit for the Android VPN
// process so burst allocations (such as HTTP/2 stream buffers in sync.Pool)
// trigger GC and OS scavenging instead of letting GOGC=100 double the GC
// threshold to hundreds of megabytes after a traffic spike.
const mobileMemoryLimitBytes = 80 << 20 // 80 MiB

func init() {
	debug.SetMemoryLimit(mobileMemoryLimitBytes)
}

// ParseLink reads a vless:// link (XHTTP only) into a profile.
func ParseLink(link string) (string, error) {
	p, err := mobilecfg.FromLink(link)
	if err != nil {
		return "", err
	}
	return encode(p)
}

// ParseSubscription reads a 3x-ui subscription body into a JSON array of
// its XHTTP profiles.
func ParseSubscription(body []byte) (string, error) {
	list, err := mobilecfg.FromSubscription(body)
	if err != nil {
		return "", err
	}
	return encode(list)
}

// ParseProxy checks a SOCKS5 or HTTP proxy from the form into a profile.
func ParseProxy(kind, name, host string, port int, user, pass string) (string, error) {
	p, err := mobilecfg.Proxy(kind, name, host, port, user, pass)
	if err != nil {
		return "", err
	}
	return encode(p)
}

func encode(v any) (string, error) {
	raw, err := json.Marshal(v)
	return string(raw), err
}

var (
	// startMu сериализует вызовы Start (защищает глобальные переменные окружения xray.tun.fd / asset).
	startMu sync.Mutex
	// mu защищает только лёгкие поля состояния; блокирующие I/O и Close выполняются вне mu,
	// чтобы Stop() никогда не ждал запуска Xray.
	mu                sync.Mutex
	running           io.Closer
	freeOSMemoryDelay = 15 * time.Second
	freeOSMemory      = debug.FreeOSMemory
	freeTimer         *time.Timer
	startEpoch        uint64
	// runningConnID is the id of the session behind running. Stop takes it
	// under mu together with running, so a Stop that finds no instance cannot
	// clear the id of a newer Start that is still in progress.
	runningConnID string
	activeProfile mobilecfg.Profile
	// logProfile — профиль текущей попытки Start: им маскируются секреты в логах,
	// пока activeProfile ещё пуст (резолв адреса идёт до запуска ядра).
	logProfile          mobilecfg.Profile
	gen                 uint64
	maxStoppedClientGen int64
	activeClientGen     int64

	// A Stop can still own the previous TUN after it clears running.
	closingDone chan struct{}
	cancelBoot  context.CancelFunc

	// Core entry points, variables so tests can inject a fake failure without
	// starting Xray. Production code always uses the vless implementations.
	startCore  = vless.RunCompact
	verifyCore = vless.Verify
	checkCore  = vless.CheckOnce

	// physicalIPv6 tracks whether the active physical network has a global
	// unicast IPv6 address, set by Kotlin via SetPhysicalIPv6 before Start.
	physicalIPv6Set atomic.Bool
	physicalIPv6    atomic.Bool

	// physicalNet records the active physical network transport and validation
	// state, set by Kotlin via SetPhysicalNetwork before Start.
	physicalNet atomic.Pointer[physicalNetState]
)

type physicalNetState struct {
	transport string
	validated bool
}

// SetPhysicalNetwork records the active physical (non-VPN) network's
// transport ("WIFI", "CELLULAR", "ETHERNET", etc.) and validation flag so
// tunnel.connect.start and tunnel.connect.failed include physical network context.
func SetPhysicalNetwork(transport string, validated bool) {
	t := strings.TrimSpace(transport)
	if t == "" {
		physicalNet.Store(nil)
		return
	}
	s := physicalNetState{transport: t, validated: validated}
	physicalNet.Store(&s)
}

func addPhysicalNetworkFields(fields map[string]any) {
	if s := physicalNet.Load(); s != nil && s.transport != "" {
		fields["transport"] = s.transport
		fields["validated"] = s.validated
	}
}

// SetPhysicalIPv6 records whether the active physical (non-VPN) network
// currently has a global unicast IPv6 address. When false, direct Russian IPv6
// connections are routed to blackhole so they fail fast instead of waiting on
// freedom retries.
func SetPhysicalIPv6(hasIPv6 bool) {
	physicalIPv6.Store(hasIPv6)
	physicalIPv6Set.Store(true)
}

func allowDirectIPv6() bool {
	if physicalIPv6Set.Load() {
		return physicalIPv6.Load()
	}
	return hasGlobalIPv6Interface()
}

func hasGlobalIPv6Interface() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if strings.HasPrefix(strings.ToLower(iface.Name), "tun") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if isGlobalUnicastIPv6(ip) {
				return true
			}
		}
	}
	return false
}

func isGlobalUnicastIPv6(ip net.IP) bool {
	if ip == nil || ip.To4() != nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if !addr.Is6() || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	b := addr.As16()
	// Exclude deprecated site-local IPv6 (fec0::/10).
	if b[0] == 0xfe && (b[1]&0xc0) == 0xc0 {
		return false
	}
	return true
}

// resolveServerIP резолвит доменное имя сервера через DoH по IP (internal/bootstrap),
// чтобы имя VPN-сервера не утекало в системный DNS провайдера.
func resolveServerIP(ctx context.Context, host, assetDir string) (string, error) {
	if host == "" || net.ParseIP(host) != nil {
		return "", nil
	}
	if assetDir != "" {
		bootstrap.Default.SetFile(filepath.Join(filepath.Dir(assetDir), "dnscache.json"))
	}
	started := time.Now()
	emitLog("DEBUG", "dns", logging.EventDNSBootstrapStart, "dns bootstrap start", map[string]any{
		"server": host,
	})
	rctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	ips, err := bootstrap.Default.LookupIP(rctx, host)
	if err != nil || len(ips) == 0 {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		why := "нет адреса"
		if err != nil {
			why = err.Error()
		}
		fields := map[string]any{
			"server":      host,
			"duration_ms": time.Since(started).Milliseconds(),
			"result":      "error",
		}
		if err != nil {
			addErrorFields(fields, err)
		} else {
			fields["err"] = sanitizeWithActiveProfile(why)
		}
		emitLog("WARN", "dns", logging.EventDNSBootstrapEnd, "dns bootstrap failed", fields)
		return "", fmt.Errorf("VLESS: не удалось узнать адрес сервера %s без DNS провайдера (%s). Укажите в ссылке IP-адрес сервера", host, why)
	}
	resolved := ips[0].String()
	for _, ip := range ips {
		if ip.To4() != nil {
			resolved = ip.String()
			break
		}
	}
	emitLog("INFO", "dns", logging.EventDNSBootstrapEnd, "dns bootstrap end", map[string]any{
		"server":      host,
		"resolved_ip": logging.MaskServerAddr(resolved),
		"duration_ms": time.Since(started).Milliseconds(),
		"result":      "ok",
	})
	return resolved, nil
}

func formatError(p mobilecfg.Profile, err error) error {
	if errors.Is(err, context.Canceled) {
		return errors.New("Подключение отменено")
	}
	msg := p.Mask(err.Error())
	if p.Kind != mobilecfg.KindVLESS && strings.HasPrefix(msg, "VLESS: ") {
		msg = "Прокси: " + strings.TrimPrefix(msg, "VLESS: ")
	}
	return errors.New(msg)
}

// Start запускает Xray для профиля на дескрипторе TUN fd и проверяет, что
// соединение через прокси-сервер поднялось и стабильно. Xray дублирует fd,
// поэтому вызывающая сторона продолжает владеть им и закрывает его сама.
//
// Start — единственный владелец записи tunnel.connect.failed: reason (действие
// пользователя) и attempt (номер попытки) приходят из UI и попадают в неё.
func Start(profileJSON string, fd int, assetDir, reason string, attempt int) error {
	return StartGen(profileJSON, fd, assetDir, reason, attempt, 0)
}

// StartGen starts a session unless Kotlin has already stopped its generation.
func StartGen(profileJSON string, tunFD int, assetDir, reason string, attempt int, clientGen int64) error {
	mu.Lock()
	startEpoch++
	cancelFreeLocked()
	stopped := clientGen > 0 && clientGen <= maxStoppedClientGen
	mu.Unlock()
	if stopped {
		return errors.New("Подключение отменено")
	}
	started := time.Now()
	var p mobilecfg.Profile
	if err := json.Unmarshal([]byte(profileJSON), &p); err != nil {
		emitStartFailed(p, reason, attempt, started, err)
		return errors.New("Профиль повреждён")
	}
	host, err := mobilecfg.ServerHost(p)
	if err != nil {
		emitStartFailed(p, reason, attempt, started, err)
		return err
	}
	allowIPv6 := allowDirectIPv6()
	startFields := map[string]any{
		"kind":          p.Kind,
		"server":        host,
		"port":          p.Port,
		"reason":        reason,
		"attempt":       attempt,
		"physical_ipv6": allowIPv6,
	}
	addPhysicalNetworkFields(startFields)
	emitLog("DEBUG", "tunnel", logging.EventTunnelConnectStart, "tunnel connect start", startFields)

	startMu.Lock()
	defer startMu.Unlock()

	bootCtx, bootCancel := context.WithCancel(context.Background())
	mu.Lock()
	// StopUpTo may have raced parsing or the wait for startMu.
	if clientGen > 0 && clientGen <= maxStoppedClientGen {
		mu.Unlock()
		bootCancel()
		return errors.New("Подключение отменено")
	}
	cancelFreeLocked()
	activeClientGen = clientGen
	// prevGen is the generation of the session this Start replaces (if any);
	// myGen is the new attempt. Capturing both lets the old session's sampler
	// and noise buffer be ended without touching a newer one.
	prevGen := gen
	gen++
	myGen := gen
	prev := running
	done := closingDone
	if prev != nil {
		done = make(chan struct{})
		closingDone = done
	}
	prevConnID := runningConnID
	running = nil
	runningConnID = ""
	// The id belongs to this attempt: Kotlin sets it before calling Start.
	// Capture it now so a later SetConnID for a newer attempt cannot rename
	// this session.
	sessionConnID := currentLogConnID()
	activeProfile = mobilecfg.Profile{}
	logProfile = p
	oldBoot := cancelBoot
	cancelBoot = bootCancel
	mu.Unlock()
	if oldBoot != nil {
		oldBoot()
	}
	defer func() {
		bootCancel()
		mu.Lock()
		if gen == myGen {
			cancelBoot = nil
			if running == nil {
				activeClientGen = 0
			}
		}
		mu.Unlock()
	}()

	if prev != nil {
		emitLogWithConn("INFO", "tunnel", logging.EventTunnelSessionStop, "tunnel session stop", map[string]any{"reason": "replaced"}, prevConnID)
		closeSession(prev, done)
	} else if done != nil {
		select {
		case <-done:
		case <-bootCtx.Done():
			logTunnelCancelled(started)
			return errors.New("Подключение отменено")
		}
	}
	// The previous session's sampler and noise ticker must not outlive this
	// attempt: if the new Start fails, neither may be left behind. A successful
	// Start starts fresh ones below. endSession(prevGen) is generation-checked,
	// so a Stop already handling the old session is not fought over.
	perf.stopSampler()
	noise.endSession(prevGen)

	mu.Lock()
	if gen != myGen {
		mu.Unlock()
		logTunnelCancelled(started)
		return errors.New("Подключение отменено")
	}
	mu.Unlock()

	resolvedIP, err := resolveServerIP(bootCtx, host, assetDir)
	if err != nil {
		if bootCtx.Err() != nil || errors.Is(err, context.Canceled) {
			logTunnelCancelled(started)
			return errors.New("Подключение отменено")
		}
		emitStartFailed(p, reason, attempt, started, err)
		return formatError(p, err)
	}
	raw, err := mobilecfg.XrayJSONCompact(p, resolvedIP, allowDirectIPv6())
	if err != nil {
		emitStartFailed(p, reason, attempt, started, err)
		return err
	}

	mu.Lock()
	if gen != myGen {
		mu.Unlock()
		logTunnelCancelled(started)
		return errors.New("Подключение отменено")
	}
	mu.Unlock()

	os.Setenv("xray.location.asset", assetDir)
	os.Setenv("xray.tun.fd", strconv.Itoa(tunFD))
	inst, err := startCore(raw)
	if err != nil {
		emitStartFailed(p, reason, attempt, started, err)
		return errors.New("Не удалось запустить Xray: " + p.Mask(err.Error()))
	}

	mu.Lock()
	if gen != myGen {
		mu.Unlock()
		_ = inst.Close()
		logTunnelCancelled(started)
		return errors.New("Подключение отменено")
	}
	running = inst
	runningConnID = sessionConnID
	activeProfile = p
	mu.Unlock()

	if err := verifyCore(inst); err != nil {
		// Сначала убираем инстанс из глобального состояния под замком,
		// чтобы параллельный Check не получил уже закрываемый инстанс.
		mu.Lock()
		cancelled := gen != myGen
		own := running == inst
		if own {
			running = nil
			runningConnID = ""
			activeProfile = mobilecfg.Profile{}
		}
		mu.Unlock()
		// startMu serializes our own close. A concurrent Stop owns its close.
		if own {
			_ = inst.Close()
		}
		if cancelled || errors.Is(err, context.Canceled) {
			logTunnelCancelled(started)
			return errors.New("Подключение отменено")
		}
		ferr := formatError(p, err)
		emitStartFailed(p, reason, attempt, started, err)
		return ferr
	}
	mu.Lock()
	if gen != myGen || running != inst {
		mu.Unlock()
		logTunnelCancelled(started)
		return errors.New("Подключение отменено")
	}
	// The session is active: start the resource sampler and resume noise
	// aggregation, both bound to this generation. Starting them under mu makes
	// the handover with Stop atomic, and the generation tag lets a late Stop of
	// an older session recognise that it no longer owns them.
	noise.beginSession(myGen)
	perf.startFor(myGen)
	mu.Unlock()
	// Success is one record, tunnel.connect.end from Kotlin ("tunnel up").
	return nil
}

// profileServer is the masked host:port of a profile for log fields. Masking
// happens here too, so the value is right even if a sink skips SanitizeValue.
func profileServer(p mobilecfg.Profile) string {
	host, err := mobilecfg.ServerHost(p)
	if err != nil || host == "" {
		return ""
	}
	return logging.MaskServerAddr(net.JoinHostPort(host, strconv.Itoa(p.Port)))
}

// emitStartFailed writes the one ERROR of a failed Start. The cause (config,
// run or verification) goes into err/err_code/err_chain; a bridge failure is
// no longer logged as a second vless.bridge.failed.
func emitStartFailed(p mobilecfg.Profile, reason string, attempt int, started time.Time, err error) {
	fields := map[string]any{
		"duration_ms": time.Since(started).Milliseconds(),
		"result":      logging.ClassifyResult(err),
		"kind":        p.Kind,
		"port":        p.Port,
		"attempt":     attempt,
		"reason":      reason,
	}
	if server := profileServer(p); server != "" {
		fields["server"] = server
	}
	addPhysicalNetworkFields(fields)
	emitLog("ERROR", "tunnel", logging.EventTunnelConnectFailed, "tunnel connect failed", addErrorFields(fields, err))
}

// logTunnelCancelled reports a Start that lost the race to a newer Start or to
// Stop before it finished.
func logTunnelCancelled(started time.Time) {
	emitLog("WARN", "tunnel", logging.EventTunnelConnectEnd, "tunnel connect end", map[string]any{
		"duration_ms": time.Since(started).Milliseconds(),
		"result":      "cancelled",
	})
}

// Check проверяет, что запущенный туннель продолжает пропускать трафик через
// прокси-сервер. Возвращает ошибку, если туннель не запущен или сервер перестал отвечать.
//
// opID correlates the record with the UI operation. Check is the single writer
// of failover.check.end: DEBUG on success, WARN on failure, nothing when the
// check was cancelled (the caller then closes its own start record).
func Check(opID string) error {
	started := time.Now()
	mu.Lock()
	inst := running
	p := activeProfile
	myGen := gen
	mu.Unlock()
	if inst == nil {
		err := errors.New("Туннель не запущен")
		emitCheckEnd(opID, p, started, logging.ClassifyResult(err), err)
		return err
	}
	if err := checkCore(inst); err != nil {
		mu.Lock()
		stale := gen != myGen || running != inst
		mu.Unlock()
		if stale || errors.Is(err, context.Canceled) {
			return errors.New("Подключение отменено")
		}
		ferr := formatError(p, err)
		emitCheckEnd(opID, p, started, logging.ClassifyResult(err), err)
		return ferr
	}
	emitCheckEnd(opID, p, started, "ok", nil)
	return nil
}

// emitCheckEnd writes the one end record of a health check.
func emitCheckEnd(opID string, p mobilecfg.Profile, started time.Time, result string, err error) {
	level := "DEBUG"
	fields := map[string]any{
		"duration_ms": time.Since(started).Milliseconds(),
		"result":      result,
		"op_id":       opID,
	}
	if server := profileServer(p); server != "" {
		fields["server"] = server
	}
	if err != nil {
		level = "WARN"
		fields = addErrorFields(fields, err)
	}
	emitLog(level, "failover", logging.EventFailoverCheckEnd, "failover check end", fields)
}

// Stop останавливает Xray и прерывает любые текущие Start или Check.
// Безопасен при вызове в остановленном состоянии и не блокируется на запуске Xray.
func Stop() { stopThrough(0, false) }

// StopUpTo cancels sessions through maxClientGen, including queued starts.
func StopUpTo(maxClientGen int64) { stopThrough(maxClientGen, true) }

// IsTunDead reports TUN read failure for the currently published session.
func IsTunDead() bool {
	mu.Lock()
	defer mu.Unlock()
	r, ok := running.(interface{ TunDead() bool })
	return ok && r.TunDead()
}

// ProxyTxBytes returns app bytes sent through the current proxy, or zero when stopped.
func ProxyTxBytes() int64 {
	mu.Lock()
	defer mu.Unlock()
	if r, ok := running.(interface{ ProxyTxBytes() int64 }); ok {
		return r.ProxyTxBytes()
	}
	return 0
}

// ProxyRxBytes returns app bytes received through the current proxy, or zero when stopped.
func ProxyRxBytes() int64 {
	mu.Lock()
	defer mu.Unlock()
	if r, ok := running.(interface{ ProxyRxBytes() int64 }); ok {
		return r.ProxyRxBytes()
	}
	return 0
}

func closeSession(r io.Closer, done chan struct{}) {
	defer close(done)
	_ = r.Close()
}

func cancelFreeLocked() {
	if freeTimer != nil {
		freeTimer.Stop()
		freeTimer = nil
	}
}

func scheduleFreeLocked() {
	cancelFreeLocked()
	var timer *time.Timer
	timer = time.AfterFunc(freeOSMemoryDelay, func() {
		mu.Lock()
		// Stop may have raced a callback already waiting for mu.
		if freeTimer != timer {
			mu.Unlock()
			return
		}
		freeTimer = nil
		free := freeOSMemory
		mu.Unlock()
		free()
	})
	freeTimer = timer
}

func stopThrough(limit int64, bounded bool) {
	mu.Lock()
	if bounded {
		if limit > maxStoppedClientGen {
			maxStoppedClientGen = limit
		}
		if activeClientGen > limit {
			mu.Unlock()
			return
		}
	}
	activeClientGen = 0
	// The session this Stop is ending owns the current generation; the
	// increment below only invalidates in-progress Starts. Capturing the value
	// first lets the sampler/aggregator stop only what belongs to this session.
	epoch := startEpoch
	stoppedGen := gen
	gen++
	r := running
	running = nil
	var connID string
	var done chan struct{}
	if r != nil {
		done = make(chan struct{})
		closingDone = done
		// Take running and its id together: a concurrent Stop then sees
		// r == nil and stays silent. Clearing the id under mu too means the
		// aborter's Stop cannot wipe the id that a newer Start has already
		// installed; it clears it only while it is still this session's id.
		connID = runningConnID
		runningConnID = ""
		if connID != "" {
			if p := logConnID.Load(); p != nil && *p == connID {
				takeLogConnID()
			}
		}
	}
	// A Stop that finds no instance must not clear another Start's id: that
	// Start may be in progress and has not published its own runningConnID yet.
	activeProfile = mobilecfg.Profile{}
	boot := cancelBoot
	cancelBoot = nil
	mu.Unlock()
	if boot != nil {
		boot()
	}
	if r == nil {
		// No running instance: a repeated or early Stop is silent about the
		// session, but it still stops the sampler and flushes summaries that
		// belong to no newer session.
		perf.detachFor(stoppedGen)
		noise.endSession(stoppedGen)
		return
	}
	// Emit before Close: a hanging or panicking close must not lose the fact
	// that this running session ended. running was already cleared under mu,
	// so a concurrent or repeated Stop stays silent. The record keeps the id
	// of the session that just ended.
	emitLogWithConn("INFO", "tunnel", logging.EventTunnelSessionStop, "tunnel session stop", nil, connID)
	// Stop only this generation's sampler before Close: if a newer Start
	// already completed, detachFor leaves its sampler running. Then close, then
	// pause/flush the noise buffer for this generation (endSession checks the
	// generation too, so an old Stop cannot disable a new session). Flushing
	// after Close captures the records Xray emits while shutting down.
	perf.detachFor(stoppedGen)
	closeSession(r, done)
	noise.endSession(stoppedGen)
	mu.Lock()
	// A Start during Close owns the next session, even before publication.
	if startEpoch == epoch && running == nil && cancelBoot == nil && closingDone == done {
		scheduleFreeLocked()
	}
	mu.Unlock()
}
