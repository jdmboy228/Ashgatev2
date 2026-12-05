package vless

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	applog "github.com/xtls/xray-core/app/log"
	xraylog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"

	"ashgate/internal/logging"

	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/dns"
	_ "github.com/xtls/xray-core/app/geodata"
	_ "github.com/xtls/xray-core/app/log"
	_ "github.com/xtls/xray-core/app/policy"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	_ "github.com/xtls/xray-core/app/router"
	_ "github.com/xtls/xray-core/app/stats"
	_ "github.com/xtls/xray-core/main/json"
	_ "github.com/xtls/xray-core/proxy/blackhole"
	_ "github.com/xtls/xray-core/proxy/dns"
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/http"
	_ "github.com/xtls/xray-core/proxy/socks"
	_ "github.com/xtls/xray-core/proxy/tun"
	_ "github.com/xtls/xray-core/proxy/vless/outbound"
	_ "github.com/xtls/xray-core/transport/internet/grpc"
	_ "github.com/xtls/xray-core/transport/internet/headers/http"
	_ "github.com/xtls/xray-core/transport/internet/headers/noop"
	_ "github.com/xtls/xray-core/transport/internet/httpupgrade"
	_ "github.com/xtls/xray-core/transport/internet/reality"
	_ "github.com/xtls/xray-core/transport/internet/splithttp"
	_ "github.com/xtls/xray-core/transport/internet/tagged/taggedimpl"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/tls"
	_ "github.com/xtls/xray-core/transport/internet/udp"
	_ "github.com/xtls/xray-core/transport/internet/websocket"
)

// The Xray runtime lives in this file and inproc.go. The rest of the
// package builds Xray's JSON and manages bridges without importing Xray.

// instance is a running Xray core.
type instance = core.Instance

func init() {
	// Xray's console logger is created per instance. Swap that creator for a
	// ring buffer so dial failures can be turned into Russian log lines.
	_ = applog.RegisterHandlerCreator(applog.LogType_Console, func(applog.LogType, applog.HandlerCreatorOptions) (xraylog.Handler, error) {
		return logHook{}, nil
	})
}

type logHook struct{}

// Severity_Info нужен, т.к. Xray пишет часть ошибок splithttp/REALITY на уровне Info;
// рутинные Info-сообщения на каждое соединение отбрасываются в Handle до захвата logMu.
func (logHook) Severity() xraylog.Severity { return xraylog.Severity_Info }

func (logHook) Handle(msg xraylog.Message) {
	if msg == nil {
		return
	}
	switch m := msg.(type) {
	case *xraylog.AccessMessage:
		observeAccess(m)
		return
	case *xraylog.DNSLog:
		observeDNS(m)
		return
	case *xraylog.GeneralMessage:
		s := msg.String()
		// Если цикл чтения TUN-дескриптора в Xray завершился ошибкой, помечаем активный инстанс.
		if strings.Contains(s, "[tun]") && strings.Contains(strings.ToLower(s), "failed to read") {
			markActiveTunDead()
		}
		// Пропускаем рутинные Info-логи на горячем пути соединений, чтобы не брать logMu,
		// не удерживать домены в памяти и не вытеснять ошибки handshake из 64-строчного буфера.
		if m.Severity > xraylog.Severity_Warning && !isDiagnosticInfo(s) {
			return
		}
		// Событие отдаётся наблюдателю после pushLog, то есть уже без logMu.
		pushLog(s)
		observeGeneral(m.Severity, s)
		return
	}
	s := msg.String()
	if strings.Contains(s, "[tun]") && strings.Contains(strings.ToLower(s), "failed to read") {
		markActiveTunDead()
	}
	pushLog(s)
}

func isDiagnosticInfo(s string) bool {
	low := strings.ToLower(s)
	if strings.Contains(low, "processing from ") || strings.Contains(low, "connection ends") || strings.Contains(low, "taking detour") {
		return false
	}
	return strings.Contains(low, "fail") ||
		strings.Contains(low, "error") ||
		strings.Contains(low, "unexpected status") ||
		strings.Contains(low, "bad status") ||
		strings.Contains(low, "reality") ||
		strings.Contains(low, "splithttp") ||
		strings.Contains(low, "x509:") ||
		strings.Contains(low, "certificate") ||
		strings.Contains(low, "handshake") ||
		strings.Contains(low, "refused") ||
		strings.Contains(low, "timeout") ||
		strings.Contains(low, "unreachable") ||
		strings.Contains(low, "no route to host") ||
		strings.Contains(low, "no such host") ||
		strings.Contains(low, "name resolution")
}

// LogObserver receives structured events from Xray following logging Schema
// v1: a level ("DEBUG", "INFO", "WARN", "ERROR"), the owning component
// ("routing", "dns", "tunnel", "network"), a stable event code from
// internal/logging, a message and typed fields. It runs on Xray's own
// goroutines and must not block; address-like values are already masked with
// logging.MaskServerAddr and never carry payload, keys or full addresses.
type LogObserver func(level, component, event, message string, fields map[string]any)

// logObserver is read on every log message, so it is a single atomic pointer.
var logObserver atomic.Pointer[LogObserver]

// SetLogObserver installs fn as the receiver of structured events and nil
// removes it. Safe for concurrent use. Desktop builds never call it.
func SetLogObserver(fn LogObserver) {
	if fn == nil {
		logObserver.Store(nil)
		return
	}
	logObserver.Store(&fn)
}

func getLogObserver() LogObserver {
	if p := logObserver.Load(); p != nil {
		return *p
	}
	return nil
}

// Routing decisions and DNS answers follow every connection, so each bucket
// passes at most logRateMax events per second; the next allowed event reports
// how many were dropped in between.
const (
	logRateMax = 5

	rateRouting = iota
	rateDNS
	rateNet
	rateBuckets
)

type rateBucket struct {
	sec int64
	n   int
	sup int
}

type rateLimiter struct {
	mu sync.Mutex
	b  [rateBuckets]rateBucket
}

var logRates rateLimiter

// allow reports whether an event of bucket i may pass and how many events of
// that bucket were dropped since the previous allowed one.
func (r *rateLimiter) allow(i int) (suppressed int, ok bool) {
	now := time.Now().Unix()
	r.mu.Lock()
	defer r.mu.Unlock()
	b := &r.b[i]
	if b.sec != now {
		b.sec, b.n = now, 0
	}
	if b.n >= logRateMax {
		b.sup++
		return 0, false
	}
	b.n++
	suppressed, b.sup = b.sup, 0
	return suppressed, true
}

// observeAccess emits where a connection went without its destination payload.
func observeAccess(m *xraylog.AccessMessage) {
	if m == nil {
		return
	}
	obs := getLogObserver()
	if obs == nil {
		return
	}
	sup, ok := logRates.allow(rateRouting)
	if !ok {
		return
	}
	fields := make(map[string]any, 4)
	fields["status"] = string(m.Status)
	if m.Detour != "" {
		fields["detour"] = m.Detour
	}
	if dest := maskedDestination(m.To); dest != "" {
		fields["dst"] = dest
	}
	putSuppressed(fields, sup)
	callObserver(obs, "DEBUG", "routing", logging.EventRoutingDecision, "route decision", fields)
}

// maskedDestination formats a connection's target with its host partially
// masked, or "" when there is nothing to show. maskedHostPort strips the
// brackets Xray already puts around an IPv6 address, so the result keeps one
// pair: [2001:db8:*:*]:443.
func maskedDestination(to any) string {
	d, ok := to.(xnet.Destination)
	if !ok || d.Address == nil {
		return ""
	}
	return logging.MaskServerAddr(maskedHostPort(d.Address.String(), d.Port.Value()))
}

// observeDNS emits one DNS answer: status, masked server and domain, and the
// number of addresses, never the addresses themselves in full.
func observeDNS(l *xraylog.DNSLog) {
	if l == nil {
		return
	}
	obs := getLogObserver()
	if obs == nil {
		return
	}
	// A query cancelled because the session is going away is not a DNS
	// failure: no WARN, and no record to inherit a later session's conn_id.
	if isCanceledDNS(l.Error) {
		return
	}
	sup, ok := logRates.allow(rateDNS)
	if !ok {
		return
	}
	fields := make(map[string]any, 6)
	if l.Error != nil {
		// Xray fills Status with "got answer:" even when the query failed.
		fields["status"] = "error"
	} else {
		fields["status"] = string(l.Status)
	}
	if l.Domain != "" {
		fields["name"] = logging.MaskServerAddr(strings.TrimSuffix(l.Domain, "."))
	}
	fields["ip_count"] = len(l.Result)
	if l.Server != "" {
		if host := hostFromServerName(l.Server); host != "" {
			fields["server"] = logging.MaskServerAddr(host)
		}
	}
	if l.Elapsed > 0 {
		fields["duration_ms"] = l.Elapsed.Milliseconds()
	}
	level, event := "DEBUG", logging.EventDNSQueryProxy
	if l.Error != nil {
		level, event = "WARN", logging.EventDNSQueryFailed
		fields["err"] = logging.MaskHostsInText(logging.SanitizeText(l.Error.Error()))
	}
	putSuppressed(fields, sup)
	callObserver(obs, level, "dns", event, "dns query", fields)
}

// isCanceledDNS reports a DNS error that is only the tunnel being torn down
// (Stop or a replaced session). It is not a server fault.
func isCanceledDNS(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return true
	}
	return isCanceledText(err.Error())
}

// isCanceledText matches the cancellation spellings Xray and its transports
// produce on different platforms.
func isCanceledText(s string) bool {
	low := strings.ToLower(s)
	return strings.Contains(low, "context canceled") ||
		strings.Contains(low, "context cancelled") ||
		strings.Contains(low, "operation was canceled") ||
		strings.Contains(low, "operation was cancelled")
}

// observeGeneral emits an Xray message that the ring buffer keeps as well:
// errors, warnings and diagnostic info. Transport-level failures are VPN
// events, everything else is NET.
func observeGeneral(sev xraylog.Severity, s string) {
	obs := getLogObserver()
	if obs == nil {
		return
	}
	low := strings.ToLower(s)
	// The same session shutdown surfaces as an app/dns warning; it is not a
	// failed lookup. Check before the rate limiter so a cancellation neither
	// consumes the budget nor inflates `suppressed` and hides a real WARN.
	if strings.Contains(low, "app/dns") &&
		(sev == xraylog.Severity_Error || sev == xraylog.Severity_Warning) &&
		isCanceledText(s) {
		return
	}
	sup, ok := logRates.allow(rateNet)
	if !ok {
		return
	}
	level := "DEBUG"
	switch sev {
	case xraylog.Severity_Error:
		level = "ERROR"
	case xraylog.Severity_Warning:
		level = "WARN"
	}
	component := "network"
	if strings.Contains(low, "[tun]") || strings.Contains(low, "reality") || strings.Contains(low, "splithttp") {
		component = "tunnel"
	}
	event := logging.EventVLESSXrayLog
	if sev == xraylog.Severity_Error {
		event = logging.EventVLESSBridgeFailed
	}
	// Xray logs a failed DNS lookup (and often a successful one) at Info
	// severity under "app/dns". Warning and Error are a real DNS failure and
	// belong to dns.query.failed; Info stays a vless.xray.log DEBUG line.
	// Genuine transport errors elsewhere keep ERROR vless.bridge.failed.
	if strings.Contains(low, "app/dns") {
		component = "dns"
		if sev == xraylog.Severity_Error || sev == xraylog.Severity_Warning {
			level = "WARN"
			event = logging.EventDNSQueryFailed
		}
	}
	fields := make(map[string]any, 1)
	putSuppressed(fields, sup)
	text := logging.MaskHostsInText(logging.SanitizeText(strings.TrimSpace(s)))
	callObserver(obs, level, component, event, text, fields)
}

func putSuppressed(fields map[string]any, n int) {
	if n > 0 {
		fields["suppressed"] = n
	}
}

// callObserver keeps a panic in the app's callback out of Xray's goroutines.
func callObserver(obs LogObserver, level, component, event, message string, fields map[string]any) {
	defer func() { _ = recover() }()
	obs(level, component, event, message, fields)
}

func loadAndStart(raw []byte) (*instance, error) {
	cfg, err := serial.LoadJSONConfig(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	inst, err := core.New(cfg)
	if err != nil {
		return nil, err
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return nil, err
	}
	return inst, nil
}

// Run starts Xray with a ready JSON document. Closing the result stops it
// and closes every outbound socket it still holds open (including live UDP
// flows whose TUN queues Xray's stack.Close does not close).
// The Android core uses it; the desktop goes through Listen.
func Run(raw []byte) (io.Closer, error) {
	clearLog()
	tr := newRunTracker()
	setActiveTracker(tr)
	inst, err := loadAndStart(raw)
	if err != nil {
		tr.closeAll()
		clearActiveTracker(tr)
		return nil, err
	}
	r := &runInstance{inst: inst, tr: tr}
	setActiveRun(r)
	// Capture GeneralMessage dial/handshake failures in the in-memory ring
	// buffer even when the config's log section is "none" (nothing ever goes
	// to stdout or logcat).
	xraylog.RegisterHandler(logHook{})
	return r, nil
}

const (
	defaultProbeHost        = "www.gstatic.com"
	defaultProbePort uint16 = 80
)

// Настройки пробы для Verify и Check. Тесты перенаправляют ProbeHost и ProbePort
// на локальный HTTP-сервер и сокращают ProbePause / ProbeWait.
var (
	ProbeHost                = defaultProbeHost
	ProbePort         uint16 = defaultProbePort
	ProbeFallbackHost        = "cp.cloudflare.com"
	ProbeFallbackPort uint16 = 80
	ProbePause               = 300 * time.Millisecond
	ProbeWait                = 6 * time.Second
)

const probeUA = "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"

type probeStatusError struct {
	code int
}

func (e probeStatusError) Error() string {
	if e.code == http.StatusProxyAuthRequired {
		return "VLESS: отклонена авторизация прокси"
	}
	return fmt.Errorf("unexpected status %d", e.code).Error()
}

func probeTarget(parent context.Context, inst *instance, host string, port uint16) error {
	ctx, cancel := context.WithTimeout(parent, ProbeWait)
	defer cancel()
	// Тег "dns-in" (а не "tun") гарантирует маршрутизацию пробы через прокси-outbound,
	// даже когда тесты направляют ProbeHost на loopback/LAN.
	conn, err := dialInstance(ctx, inst, "dns-in", host, port)
	if err != nil {
		return err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	pad := make([]byte, 4+rand.IntN(44))
	for i := range pad {
		pad[i] = "0123456789abcdef"[rand.IntN(16)]
	}
	req := "GET /generate_204 HTTP/1.1\r\nHost: " + host +
		"\r\nUser-Agent: " + probeUA +
		"\r\nAccept: */*\r\nX-Request-Id: " + string(pad) +
		"\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	// Любой HTTP-ответ 2xx-4xx (кроме 407 Proxy Auth Required) подтверждает,
	// что туннель пропустил запрос и вернул ответ (даже если Google отдал 403/302 на VPS IP).
	if resp.StatusCode >= 200 && resp.StatusCode < 500 && resp.StatusCode != http.StatusProxyAuthRequired {
		return nil
	}
	return probeStatusError{code: resp.StatusCode}
}

func probeOnce(parent context.Context, inst *instance, attempt int) error {
	// Если тесты переопределили ProbeHost/ProbePort, используем только тестовую цель.
	useFallback := ProbeHost == defaultProbeHost && ProbePort == defaultProbePort && ProbeFallbackHost != ""
	host, port := ProbeHost, ProbePort
	altHost, altPort := ProbeFallbackHost, ProbeFallbackPort
	if useFallback && attempt%2 == 1 {
		host, port, altHost, altPort = altHost, altPort, host, port
	}
	err := probeTarget(parent, inst, host, port)
	if err == nil || !useFallback || parent.Err() != nil {
		return err
	}
	// При 5xx от первого контрольного хоста сразу пробуем резервный хост,
	// чтобы временный сбой gstatic/cloudflare не ломал проверку туннеля.
	var statusErr probeStatusError
	if errors.As(err, &statusErr) && statusErr.code >= 500 {
		return probeTarget(parent, inst, altHost, altPort)
	}
	return err
}

// isHardFailure reports errors that cannot recover on an immediate retry
// (handshake/key/cert/path/DNS/refused/no-network or a full probe timeout).
func isHardFailure(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.HasPrefix(s, "REALITY:") ||
		s == certFailed ||
		strings.Contains(s, "отклонил") ||
		strings.Contains(s, "отклонена авторизация") ||
		strings.Contains(s, noNetwork) ||
		strings.Contains(s, "не удалось найти адрес") ||
		strings.Contains(s, "(таймаут)")
}

// Verify checks that a running instance actually connects to its proxy
// server and carries traffic stably (two consecutive round-trips separated
// by ProbePause).
func Verify(c io.Closer) error {
	r, ok := c.(*runInstance)
	if !ok || r == nil || r.inst == nil {
		return errors.New("VLESS: локальный мост не запущен")
	}
	const need = 2
	const maxTries = 3
	good := 0
	hadGood := false
	var lastErr error
	for try := 0; try < maxTries && good < need; try++ {
		if try > 0 {
			select {
			case <-r.tr.ctx.Done():
				return r.tr.ctx.Err()
			case <-time.After(ProbePause):
			}
		}
		start := time.Now()
		err := probeOnce(r.tr.ctx, r.inst, try)
		if r.tr.ctx.Err() != nil {
			return r.tr.ctx.Err()
		}
		if err == nil {
			good++
			hadGood = true
			continue
		}
		good = 0
		lastErr = TunnelError(start, err)
		if !hadGood && (isHardFailure(lastErr) || try >= 1) {
			return lastErr
		}
	}
	if good >= need {
		return nil
	}
	if hadGood {
		return errors.New("VLESS: соединение нестабильно (оборвалось после подключения)")
	}
	if lastErr != nil {
		return lastErr
	}
	return logging.NewExplainedError(nil, notAnswered)
}

// Check probes a running instance to verify that the tunnel is still alive.
// A single failure is retried once after ProbePause before reporting an error.
func Check(c io.Closer) error {
	r, ok := c.(*runInstance)
	if !ok || r == nil || r.inst == nil {
		return errors.New("VLESS: локальный мост не запущен")
	}
	if r.tunDead.Load() {
		return errors.New("VLESS: локальный интерфейс TUN остановился")
	}
	var lastErr error
	for try := 0; try < 2; try++ {
		if try > 0 {
			select {
			case <-r.tr.ctx.Done():
				return r.tr.ctx.Err()
			case <-time.After(ProbePause):
			}
		}
		if r.tunDead.Load() {
			return errors.New("VLESS: локальный интерфейс TUN остановился")
		}
		start := time.Now()
		err := probeOnce(r.tr.ctx, r.inst, try)
		if r.tr.ctx.Err() != nil {
			return r.tr.ctx.Err()
		}
		if err == nil {
			if r.tunDead.Load() {
				return errors.New("VLESS: локальный интерфейс TUN остановился")
			}
			return nil
		}
		lastErr = TunnelError(start, err)
		if isHardFailure(lastErr) {
			return lastErr
		}
	}
	return lastErr
}

var (
	activeRunMu sync.Mutex
	activeRun   *runInstance
)

func setActiveRun(r *runInstance) {
	activeRunMu.Lock()
	activeRun = r
	activeRunMu.Unlock()
}

func clearActiveRun(r *runInstance) {
	activeRunMu.Lock()
	if activeRun == r {
		activeRun = nil
	}
	activeRunMu.Unlock()
}

func markActiveTunDead() {
	activeRunMu.Lock()
	r := activeRun
	activeRunMu.Unlock()
	if r != nil {
		r.tunDead.Store(true)
	}
}

type runInstance struct {
	inst    *instance
	tr      *runTracker
	tunDead atomic.Bool
	once    sync.Once
}

func (r *runInstance) Close() error {
	var err error
	r.once.Do(func() {
		clearActiveRun(r)
		clearActiveTracker(r.tr)
		r.tr.cancel()
		// Сначала принудительно закрываем активные сокеты, чтобы не блокироваться внутри inst.Close().
		r.tr.closeAll()
		err = r.inst.Close()
	})
	return err
}
