package vless

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	applog "github.com/xtls/xray-core/app/log"
	proxyman_outbound "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xraylog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	xoutbound "github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/transport"

	"ashgate/internal/logging"
	"ashgate/internal/rubypass"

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

var debugLogEnabled atomic.Bool

// SetDebugLogging controls DEBUG observer events and XHTTP XMUX diagnostics.
func SetDebugLogging(enabled bool) { debugLogEnabled.Store(enabled) }

func init() {
	SetDebugLogging(true) // Desktop captures XMUX rotations by default.
	// Xray's console logger is created per instance. Swap that creator for a
	// ring buffer so dial failures can be turned into Russian log lines.
	_ = applog.RegisterHandlerCreator(applog.LogType_Console, func(applog.LogType, applog.HandlerCreatorOptions) (xraylog.Handler, error) {
		return logHook{}, nil
	})
}

type logHook struct{}

// Severity_Info нужен, т.к. Xray пишет часть ошибок splithttp/REALITY на уровне Info;
// рутинные Info-сообщения на каждое соединение отбрасываются в Handle до захвата logMu.
// При активном XHTTP-соединении включается Severity_Debug для перехвата XMUX-ротаций.
func (logHook) Severity() xraylog.Severity {
	if xhttpActiveCount.Load() > 0 && debugLogEnabled.Load() {
		return xraylog.Severity_Debug
	}
	return xraylog.Severity_Info
}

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
		if m.Severity == xraylog.Severity_Debug {
			if xhttpActiveCount.Load() > 0 && debugLogEnabled.Load() {
				observeXmuxDebug(msg.String())
			}
			return
		}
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
	if strings.Contains(low, "processing from ") ||
		strings.Contains(low, "connection ends") ||
		strings.Contains(low, "taking detour") ||
		strings.Contains(low, "xhttp is dialing") {
		return false
	}
	if strings.Contains(low, "splithttp") && isSplitHTTPDiagnostic(low) {
		return true
	}
	return strings.Contains(low, "fail") ||
		strings.Contains(low, "error") ||
		strings.Contains(low, "unexpected status") ||
		strings.Contains(low, "bad status") ||
		strings.Contains(low, "reality") ||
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

func isSplitHTTPDiagnostic(low string) bool {
	return strings.Contains(low, "status") ||
		strings.Contains(low, "close") ||
		strings.Contains(low, "eof") ||
		strings.Contains(low, "reset") ||
		strings.Contains(low, "deadline")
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
	if m == nil || !debugLogEnabled.Load() {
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

// observeDNS records A/AAAA answers into the active run's ResolvedIPCache and
// emits one DNS answer log: status, masked server and domain, and the number
// of addresses, never the addresses themselves in full.
func observeDNS(l *xraylog.DNSLog) {
	if l == nil {
		return
	}
	// A query cancelled because the session is going away is not a DNS
	// failure: no WARN, and no record to inherit a later session's conn_id.
	if isCanceledDNS(l.Error) {
		return
	}
	if l.Error == nil && len(l.Result) > 0 {
		if ru := activeRUGuard(); ru != nil {
			ru.noteDNS(l)
		}
	}
	if !debugLogEnabled.Load() && (l.Error == nil || isEmptyDNSAnswer(l.Error)) {
		return
	}
	obs := getLogObserver()
	if obs == nil {
		return
	}
	sup, ok := logRates.allow(rateDNS)
	if !ok {
		return
	}
	fields := make(map[string]any, 7)
	if l.Domain != "" {
		fields["name"] = logging.MaskServerAddr(strings.TrimSuffix(l.Domain, "."))
	}
	fields["ip_count"] = len(l.Result)
	isLocal := false
	if l.Server != "" {
		if host := hostFromServerName(l.Server); host != "" {
			fields["server"] = logging.MaskServerAddr(host)
			isLocal = strings.EqualFold(host, "localhost")
		}
	}
	if l.Elapsed > 0 {
		fields["duration_ms"] = l.Elapsed.Milliseconds()
	}
	level, event := "DEBUG", logging.EventDNSQueryProxy
	if isLocal {
		event = logging.EventDNSQueryDirect
	}
	if l.Error != nil {
		fields["err"] = logging.MaskHostsInText(logging.SanitizeText(l.Error.Error()))
		if isEmptyDNSAnswer(l.Error) {
			fields["status"] = "nodata"
		} else {
			// Xray fills Status with "got answer:" even when the query failed.
			fields["status"] = "error"
			level, event = "WARN", logging.EventDNSQueryFailed
		}
	} else {
		fields["status"] = string(l.Status)
	}
	putSuppressed(fields, sup)
	callObserver(obs, level, "dns", event, "dns query", fields)
}

// isEmptyDNSAnswer reports a DNS error that reflects a normal empty/no-record
// answer (e.g. AAAA under UseIPv4 or NXDOMAIN/NODATA) rather than a DNS
// transport or server failure.
func isEmptyDNSAnswer(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "record not found") ||
		strings.Contains(low, "empty response")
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
	if sev > xraylog.Severity_Warning && !debugLogEnabled.Load() {
		return
	}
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
	return loadAndStartWith(raw, nil, nil)
}

func loadAndStartWithRU(raw []byte, ru *ruGuard) (*instance, error) {
	return loadAndStartWith(raw, ru, nil)
}

// xrayInitMu serializes core.New / xraylog.RegisterHandler because upstream
// xray-core mutates package globals (internet.InitSystemDialer, applog handler)
// without internal locking during instance initialization.
var xrayInitMu sync.Mutex

func loadAndStartWith(raw []byte, ru *ruGuard, obs *ruObserver) (*instance, error) {
	cfg, err := serial.LoadJSONConfig(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	xrayInitMu.Lock()
	inst, err := core.New(cfg)
	if err != nil {
		xrayInitMu.Unlock()
		return nil, err
	}
	// Restore logHook immediately after core.New's applog.Instance so starting
	// any bridge or probe never drops XMUX Debug capture or resets Severity.
	xraylog.RegisterHandler(logHook{})
	xrayInitMu.Unlock()
	if ru != nil || obs != nil {
		if obm, ok := inst.GetFeature(xoutbound.ManagerType()).(xoutbound.Manager); ok {
			if obs != nil {
				for _, tag := range []string{tagProxy, tagDirect} {
					h := obm.GetHandler(tag)
					if h == nil {
						continue
					}
					if err := obm.RemoveHandler(context.Background(), tag); err != nil {
						_ = inst.Close()
						return nil, err
					}
					if err := obm.AddHandler(context.Background(), wrapObservedOutbound(h, obs)); err != nil {
						_ = inst.Close()
						return nil, err
					}
				}
			}
			if ru != nil {
				if ru.preferV4 != nil {
					ru.preferV4.init(inst)
				}
				directH := obm.GetHandler(tagDirect)
				if !ru.desktopMode && directH != nil {
					directH = &mobileDirectOutbound{directH, ru}
					if err := obm.RemoveHandler(context.Background(), tagDirect); err != nil {
						_ = inst.Close()
						return nil, err
					}
					if err := obm.AddHandler(context.Background(), directH); err != nil {
						_ = inst.Close()
						return nil, err
					}
				}
				if proxyH := obm.GetHandler(tagProxy); proxyH != nil {
					blockH := obm.GetHandler(tagBlock)
					if ru.matchRUCIDRs && !ru.desktopMode && !ru.allowDirectIPv6 {
						if err := installRUHTTPSv4(inst, obm, directH); err != nil {
							_ = inst.Close()
							return nil, err
						}
					}
					if err := obm.RemoveHandler(context.Background(), tagProxy); err != nil {
						_ = inst.Close()
						return nil, err
					}
					if err := obm.AddHandler(context.Background(), wrapProxyOutbound(proxyH, directH, blockH, ru)); err != nil {
						_ = inst.Close()
						return nil, err
					}
				}
			}
		}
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
// The Android core uses RunCompact; tests calling Run directly keep the
// document's own routing rules verbatim.
func Run(raw []byte) (io.Closer, error) {
	return runWithRU(raw, false)
}

// RunCompact starts Xray with a compact mobile JSON document that omits the
// 10,856 RU CIDR strings from JSON routing rules; ruGuard matches RU CIDRs
// directly via rubypass.ContainsAddr with zero JSON/IPMatcher rebuild cost.
func RunCompact(raw []byte) (io.Closer, error) {
	return runWithRU(raw, true)
}

func runWithRU(raw []byte, matchRUCIDRs bool) (io.Closer, error) {
	return runWithLoader(raw, matchRUCIDRs, loadAndStartWithRU)
}

func runWithLoader(raw []byte, matchRUCIDRs bool, load func([]byte, *ruGuard) (*instance, error)) (io.Closer, error) {
	clearLog()
	tr := newRunTracker()
	setActiveTracker(tr)
	server := extractProxyServer(raw)
	if server != "" {
		gateAdd(server)
	}
	isXHTTP := extractProxyNetwork(raw) == "xhttp"
	ru := newRUGuard(raw)
	ru.matchRUCIDRs = matchRUCIDRs
	if matchRUCIDRs && isXHTTP {
		ru.preferV4 = &mobilePreferIPv4{}
	}
	r := &runInstance{tr: tr, ru: ru, server: server, isXHTTP: isXHTTP}
	// TUN can report a read failure before Instance.Start returns.
	setActiveRun(r)
	inst, err := load(raw, ru)
	if err != nil {
		clearActiveRun(r)
		if server != "" {
			gateRemove(server)
		}
		tr.closeAll()
		clearActiveTracker(tr)
		return nil, err
	}
	if isXHTTP {
		xhttpActiveCount.Add(1)
	}
	r.inst = inst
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
	if r.TunDead() {
		return ErrTunDead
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
		if r.TunDead() {
			return ErrTunDead
		}
		start := time.Now()
		err := probeOnce(r.tr.ctx, r.inst, try)
		if r.TunDead() {
			return ErrTunDead
		}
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
	return checkAttempts(c, 2)
}

// CheckOnce leaves retries to the mobile caller. probeOnce still falls back
// to the alternate host on a server error.
func CheckOnce(c io.Closer) error { return checkAttempts(c, 1) }

func checkAttempts(c io.Closer, attempts int) error {
	r, ok := c.(*runInstance)
	if !ok || r == nil || r.inst == nil {
		return errors.New("VLESS: локальный мост не запущен")
	}
	if r.TunDead() {
		return ErrTunDead
	}
	var lastErr error
	for try := 0; try < attempts; try++ {
		if try > 0 {
			select {
			case <-r.tr.ctx.Done():
				return r.tr.ctx.Err()
			case <-time.After(ProbePause):
			}
		}
		if r.TunDead() {
			return ErrTunDead
		}
		start := time.Now()
		err := probeOnce(r.tr.ctx, r.inst, try)
		if r.TunDead() {
			return ErrTunDead
		}
		if r.tr.ctx.Err() != nil {
			return r.tr.ctx.Err()
		}
		if err == nil {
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

func activeRUGuard() *ruGuard {
	activeRunMu.Lock()
	r := activeRun
	activeRunMu.Unlock()
	if r == nil {
		return nil
	}
	return r.ru
}

type runInstance struct {
	inst    *instance
	tr      *runTracker
	ru      *ruGuard
	server  string
	isXHTTP bool
	tunDead atomic.Bool
	once    sync.Once
}

// ErrTunDead indicates that the TUN reader stopped independently of the proxy.
var ErrTunDead = errors.New("VLESS: локальный интерфейс TUN остановился")

func (r *runInstance) ProxyTxBytes() int64 { return r.ru.proxyTxBytes.Load() }
func (r *runInstance) ProxyRxBytes() int64 { return r.ru.proxyRxBytes.Load() }

func (r *runInstance) TunDead() bool { return r.tunDead.Load() }

func (r *runInstance) Close() error {
	var err error
	r.once.Do(func() {
		clearActiveRun(r)
		clearActiveTracker(r.tr)
		if r.isXHTTP {
			xhttpActiveCount.Add(-1)
		}
		if r.server != "" {
			gateRemove(r.server)
		}
		r.tr.cancel()
		// Сначала принудительно закрываем активные сокеты, чтобы не блокироваться внутри inst.Close().
		r.tr.closeAll()
		err = r.inst.Close()
	})
	return err
}

// extractProxyServer returns the canonical host:port of the primary proxy
// outbound in raw Xray JSON so vless.Run can attach the same handshake gate as
// desktop bridges. Returns "" if no valid server address is present.
func extractProxyServer(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var doc struct {
		Outbounds []struct {
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
			Settings struct {
				Address string `json:"address"`
				Port    int    `json:"port"`
				Vnext   []struct {
					Address string `json:"address"`
					Port    int    `json:"port"`
				} `json:"vnext"`
				Servers []struct {
					Address string `json:"address"`
					Port    int    `json:"port"`
				} `json:"servers"`
			} `json:"settings"`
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
	ob := doc.Outbounds[idx]
	var host string
	var port int
	switch ob.Protocol {
	case "vless":
		if len(ob.Settings.Vnext) > 0 {
			host = ob.Settings.Vnext[0].Address
			port = ob.Settings.Vnext[0].Port
		}
	case "socks", "http":
		if ob.Settings.Address != "" && ob.Settings.Port > 0 {
			host = ob.Settings.Address
			port = ob.Settings.Port
		} else if len(ob.Settings.Servers) > 0 {
			host = ob.Settings.Servers[0].Address
			port = ob.Settings.Servers[0].Port
		}
	}
	host = strings.TrimSpace(host)
	if host == "" || port < 1 || port > 65535 {
		return ""
	}
	addr := xnet.ParseAddress(host)
	if addr == nil {
		return ""
	}
	return xnet.TCPDestination(addr, xnet.Port(port)).NetAddr()
}

const (
	tagBlock = "block"
	tagDNSIn = "dns-in"
)

// ruGuard protects the tunnel from Russian-traffic leaks through TagProxy.
// On Android it handles RU CIDR bypass (when compact JSON omits the 10,856
// CIDR strings), non-CIDR RU domains via DNS answer caching with shared-CDN
// conflict detection, and fast-fail IPv6 blocking when physical IPv6 is absent.
// On desktop bridges (desktopMode=true) it replaces the 10,856-CIDR Xray JSON
// rule with zero-alloc rubypass.ContainsAddr lookups, respecting target
// inbounds and user exclusions.
type ruGuard struct {
	proxyTxBytes    atomic.Int64
	proxyRxBytes    atomic.Int64
	preferV4        *mobilePreferIPv4
	cache           *rubypass.ResolvedIPCache
	directDomains   *rubypass.DomainMatcher
	allowDirectIPv6 bool
	matchRUCIDRs    bool
	rl              *logging.RateLimiter

	desktopMode      bool
	protectPublished bool
	excludeDomains   *rubypass.DomainMatcher
	excludePrefixes  []netip.Prefix
}

func newDesktopRUGuard(cc ClientConfig) *ruGuard {
	if !cc.Routing.RUProtection {
		return nil
	}
	_, excludePrefixes := rubypass.SplitExcludes(cc.Routing.ExcludeIPs)
	return &ruGuard{
		desktopMode:      true,
		matchRUCIDRs:     true,
		allowDirectIPv6:  true,
		protectPublished: cc.Routing.ProtectPublished,
		excludeDomains:   rubypass.NewDomainMatcher(cc.Routing.ExcludeDomains),
		excludePrefixes:  excludePrefixes,
	}
}

func (g *ruGuard) isDesktopExcluded(domain string, addr netip.Addr) bool {
	if domain != "" && g.excludeDomains.Match(domain) {
		return true
	}
	if addr.IsValid() && len(g.excludePrefixes) > 0 {
		for _, p := range g.excludePrefixes {
			if p.Contains(addr) {
				return true
			}
		}
	}
	return false
}

func (g *ruGuard) desktopInboundProtected(tag string) bool {
	if tag == tagAshgate {
		return true
	}
	return g.protectPublished && (tag == tagPublished || tag == tagPublishedHTTP)
}

func newRUGuard(raw []byte) *ruGuard {
	directDomains, allowDirectIPv6 := parseRUGuardConfig(raw)
	return &ruGuard{
		cache:           rubypass.NewResolvedIPCache(),
		directDomains:   rubypass.NewDomainMatcher(directDomains),
		allowDirectIPv6: allowDirectIPv6,
		rl:              logging.NewRateLimiter(30*time.Second, 256),
	}
}

// parseRUGuardConfig extracts direct domain suffixes and whether direct RU
// IPv6 is allowed from the rendered Xray JSON routing rules.
func parseRUGuardConfig(raw []byte) (directDomains []string, allowDirectIPv6 bool) {
	allowDirectIPv6 = true
	if len(raw) == 0 {
		return nil, true
	}
	var doc struct {
		Routing struct {
			Rules []struct {
				Domain      []string `json:"domain"`
				IP          []string `json:"ip"`
				OutboundTag string   `json:"outboundTag"`
			} `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, true
	}
	seen := make(map[string]struct{})
	for _, r := range doc.Routing.Rules {
		switch r.OutboundTag {
		case tagDirect:
			for _, d := range r.Domain {
				dom, ok := strings.CutPrefix(d, "domain:")
				if !ok {
					continue
				}
				dom = strings.TrimSpace(strings.ToLower(dom))
				if dom == "" {
					continue
				}
				if _, dup := seen[dom]; !dup {
					seen[dom] = struct{}{}
					directDomains = append(directDomains, dom)
				}
			}
		case tagBlock:
			for _, ipRule := range r.IP {
				if ipRule == "::/0" {
					allowDirectIPv6 = false
					break
				}
			}
		}
	}
	return directDomains, allowDirectIPv6
}

func (g *ruGuard) isDirectDomain(domain string) bool {
	return g.directDomains.Match(domain)
}

// noteDNS records A/AAAA addresses from Xray's DNSLog into ResolvedIPCache.
// Xray's DNSLog does not expose per-record DNS RR TTL, so Android records each
// answer with rubypass.ResolvedIPDefaultTTL (5m), clamped to [30s, 15m].
func (g *ruGuard) noteDNS(l *xraylog.DNSLog) {
	if g == nil || g.cache == nil || l == nil || l.Error != nil || len(l.Result) == 0 {
		return
	}
	dom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(l.Domain)), ".")
	if rubypass.IsLocalOrPrivateDNSName(dom) {
		return
	}
	isRU := rubypass.IsRussianDomain(dom) || g.isDirectDomain(dom)
	for _, ip := range l.Result {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if !rubypass.IsCacheableResolvedIP(addr) {
			continue
		}
		if conflict, other := g.cache.Note(addr, dom, isRU, rubypass.ResolvedIPDefaultTTL); conflict {
			g.logConflict(addr, dom, other, isRU)
		}
	}
}

func (g *ruGuard) logConflict(addr netip.Addr, domain, other string, domainIsRU bool) {
	obs := getLogObserver()
	if obs == nil {
		return
	}
	ruDom, nonRUDom := other, domain
	if domainIsRU {
		ruDom, nonRUDom = domain, other
	}
	ipStr := addr.String()
	key := "ru_ip_conflict|" + ipStr + "|" + ruDom + "|" + nonRUDom
	emit, sup := g.rl.Allow(key)
	if !emit {
		return
	}
	fields := map[string]any{
		"ip":            logging.MaskServerAddr(ipStr),
		"ru_domain":     logging.MaskServerAddr(ruDom),
		"non_ru_domain": logging.MaskServerAddr(nonRUDom),
	}
	putSuppressed(fields, int(sup))
	callObserver(obs, "DEBUG", "routing", logging.EventRoutingRUIPConflict,
		"IP resolved for both Russian and non-Russian domains; skipping RU IP cache bypass", fields)
}

// prepareDispatch inspects a connection about to be dispatched to TagProxy.
// If it matches an active non-conflicted RU DNS cache entry without a sniffed
// non-RU domain, it returns directH (or blockH for IPv6 when physical IPv6 is
// unavailable) and blockInline=true if blockH is absent. Otherwise it returns
// nil and emits WARN routing.ru_via_proxy if the connection is Russian.
func (g *ruGuard) prepareDispatch(ctx context.Context, directH, blockH xoutbound.Handler) (reroute xoutbound.Handler, blockInline bool) {
	if g == nil {
		return nil, false
	}
	inb := session.InboundFromContext(ctx)
	var inboundTag string
	if inb != nil {
		inboundTag = inb.Tag
	}
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		return nil, false
	}
	ob := outbounds[len(outbounds)-1]
	dest := ob.OriginalTarget
	if !dest.IsValid() {
		dest = ob.Target
	}
	if !dest.IsValid() || dest.Port == 53 {
		return nil, false
	}
	var addr netip.Addr
	if dest.Address != nil && dest.Address.Family().IsIP() {
		if a, ok := netip.AddrFromSlice(dest.Address.IP()); ok {
			addr = a.Unmap()
		}
	}
	domain := outboundDomain(ob)

	if g.desktopMode {
		if !g.desktopInboundProtected(inboundTag) || !addr.IsValid() {
			return nil, false
		}
		if rubypass.ContainsAddr(addr) && !g.isDesktopExcluded(domain, addr) && directH != nil {
			ob.Tag = tagDirect
			return directH, false
		}
		return nil, false
	}

	isRUDom := domain != "" && (rubypass.IsRussianDomain(domain) || g.isDirectDomain(domain))

	isRUIP := addr.IsValid() && rubypass.ContainsAddr(addr)
	// 1. Reroute RU CIDRs (when compact JSON omitted them) and non-CIDR RU IPs
	// learned from DNS (when no non-RU domain is sniffed).
	if inboundTag != tagDNSIn &&
		dest.Port != 853 &&
		addr.IsValid() {
		rerouteRU := (g.matchRUCIDRs && isRUIP) ||
			(addr.IsGlobalUnicast() && !addr.IsPrivate() &&
				(domain == "" || isRUDom) &&
				g.cache != nil && g.cache.IsDirectRU(addr))
		if rerouteRU {
			if addr.Is6() && !g.allowDirectIPv6 {
				if blockH != nil {
					ob.Tag = tagBlock
					return blockH, false
				}
				ob.Tag = tagBlock
				return nil, true
			}
			if directH != nil {
				ob.Tag = tagDirect
				return directH, false
			}
		}
	}

	// 2. Observer: report Russian domain or IP traffic still reaching TagProxy.
	if !isRUDom && !isRUIP {
		if g.preferV4 != nil && inboundTag == "tun" && (dest.Port == 443 || dest.Port == 853) && addr.Is6() && addr.IsGlobalUnicast() && !addr.IsPrivate() {
			g.preferV4.preferIPv4(ctx, ob)
		}
		return nil, false
	}
	if dest.Port == 853 && !isRUDom {
		return nil, false
	}
	g.logRUViaProxy(inboundTag, dest, domain, isRUDom)
	return nil, false
}

func (g *ruGuard) logRUViaProxy(inboundTag string, dest xnet.Destination, domain string, isRUDom bool) {
	obs := getLogObserver()
	if obs == nil {
		return
	}
	reason := "ru_ip"
	if isRUDom {
		reason = "ru_domain"
	}
	dstMasked := maskedDestination(dest)
	domMasked := ""
	if domain != "" {
		domMasked = logging.MaskServerAddr(domain)
	}
	key := "ru_via_proxy|" + inboundTag + "|" + reason + "|" + dstMasked + "|" + domMasked
	emit, sup := g.rl.Allow(key)
	if !emit {
		return
	}
	fields := map[string]any{
		"reason": reason,
	}
	if inboundTag != "" {
		fields["inbound"] = inboundTag
	}
	if dstMasked != "" {
		fields["dst"] = dstMasked
	}
	if domMasked != "" {
		fields["domain_if_known"] = domMasked
	}
	putSuppressed(fields, int(sup))
	callObserver(obs, "WARN", "routing", logging.EventRoutingRUViaProxy,
		"Russian IP or domain routed through a proxy", fields)
}

func wrapProxyOutbound(proxyH, directH, blockH xoutbound.Handler, ru *ruGuard) xoutbound.Handler {
	if ph, ok := proxyH.(*proxyman_outbound.Handler); ok {
		return &guardedProxymanOutbound{Handler: ph, directH: directH, blockH: blockH, ru: ru}
	}
	return &guardedGenericOutbound{Handler: proxyH, directH: directH, blockH: blockH, ru: ru}
}

type guardedProxymanOutbound struct {
	*proxyman_outbound.Handler
	directH xoutbound.Handler
	blockH  xoutbound.Handler
	ru      *ruGuard
}

// Allocate wrappers once per link. The actual byte accounting only needs
// the existing buffer lengths and an atomic add.
func (g *ruGuard) countProxyTraffic(link *transport.Link) *transport.Link {
	if link == nil {
		return nil
	}
	counted := *link
	reader := proxyReader{link.Reader, &g.proxyTxBytes}
	if tr, ok := link.Reader.(buf.TimeoutReader); ok {
		counted.Reader = &proxyTimeoutReader{reader, tr}
	} else {
		counted.Reader = &reader
	}
	counted.Writer = &proxyWriter{link.Writer, &g.proxyRxBytes}
	return &counted
}

type proxyReader struct {
	buf.Reader
	tx *atomic.Int64
}

func (r *proxyReader) Interrupt()   { _ = common.Interrupt(r.Reader) }
func (r *proxyReader) Close() error { return common.Close(r.Reader) }
func (r *proxyReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	r.tx.Add(int64(mb.Len()))
	return mb, err
}

// VLESS can consume the first payload through a timed read.
type proxyTimeoutReader struct {
	proxyReader
	timed buf.TimeoutReader
}

func (r *proxyTimeoutReader) ReadMultiBufferTimeout(d time.Duration) (buf.MultiBuffer, error) {
	mb, err := r.timed.ReadMultiBufferTimeout(d)
	r.tx.Add(int64(mb.Len()))
	return mb, err
}

type proxyWriter struct {
	buf.Writer
	rx *atomic.Int64
}

func (w *proxyWriter) Interrupt()   { _ = common.Interrupt(w.Writer) }
func (w *proxyWriter) Close() error { return common.Close(w.Writer) }
func (w *proxyWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	n := mb.Len() // WriteMultiBuffer takes ownership.
	err := w.Writer.WriteMultiBuffer(mb)
	if err == nil {
		w.rx.Add(int64(n))
	}
	return err
}

func dispatchWithRUGuard(ctx context.Context, link *transport.Link, proxyH, directH, blockH xoutbound.Handler, ru *ruGuard) {
	if reroute, blockInline := ru.prepareDispatch(ctx, directH, blockH); blockInline {
		common.Interrupt(link.Writer)
		common.Interrupt(link.Reader)
		return
	} else if reroute != nil {
		reroute.Dispatch(ctx, link)
		return
	}
	// Count only accepted app payloads, after the UDP destination guard.
	// DNS and health probes use dns-in and must never signal app activity.
	link = ru.guardUDP(ctx, link, false)
	if in := session.InboundFromContext(ctx); ru != nil && !ru.desktopMode && in != nil && in.Tag == "tun" {
		link = ru.countProxyTraffic(link)
	}
	proxyH.Dispatch(ctx, link)
}

func (o *guardedProxymanOutbound) Dispatch(ctx context.Context, link *transport.Link) {
	dispatchWithRUGuard(ctx, link, o.Handler, o.directH, o.blockH, o.ru)
}

type guardedGenericOutbound struct {
	xoutbound.Handler
	directH xoutbound.Handler
	blockH  xoutbound.Handler
	ru      *ruGuard
}

func (o *guardedGenericOutbound) Dispatch(ctx context.Context, link *transport.Link) {
	dispatchWithRUGuard(ctx, link, o.Handler, o.directH, o.blockH, o.ru)
}

type ruObserver struct {
	proxyName        string
	protectPublished bool
	directDomains    *rubypass.DomainMatcher
	excludeDomains   *rubypass.DomainMatcher
	excludePrefixes  []netip.Prefix
	onRUTraffic      func(RUTrafficEvent)
}

func newRUObserver(cc ClientConfig) *ruObserver {
	if cc.Routing.OnRUTraffic == nil {
		return nil
	}
	proxyName := cc.ProxyName
	if proxyName == "" {
		proxyName = cc.Routing.ProxyName
	}
	_, excludePrefixes := rubypass.SplitExcludes(cc.Routing.ExcludeIPs)
	return &ruObserver{
		proxyName:        proxyName,
		protectPublished: cc.Routing.ProtectPublished,
		directDomains:    rubypass.NewDomainMatcher(cc.Routing.Direct),
		excludeDomains:   rubypass.NewDomainMatcher(cc.Routing.ExcludeDomains),
		excludePrefixes:  excludePrefixes,
		onRUTraffic:      cc.Routing.OnRUTraffic,
	}
}

func (o *ruObserver) isExcluded(domain string, ip net.IP) bool {
	if domain != "" && o.excludeDomains.Match(domain) {
		return true
	}
	if ip != nil && len(o.excludePrefixes) > 0 {
		if addr, ok := netip.AddrFromSlice(ip); ok {
			addr = addr.Unmap()
			for _, p := range o.excludePrefixes {
				if p.Contains(addr) {
					return true
				}
			}
		}
	}
	return false
}

func (o *ruObserver) observe(ctx context.Context, outTag string) {
	if o == nil || o.onRUTraffic == nil {
		return
	}
	if outTag != tagProxy && outTag != tagDirect {
		return
	}
	inb := session.InboundFromContext(ctx)
	var inboundTag string
	if inb != nil {
		inboundTag = inb.Tag
	}
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		return
	}
	ob := outbounds[len(outbounds)-1]
	dest := ob.OriginalTarget
	if !dest.IsValid() {
		dest = ob.Target
	}
	if !dest.IsValid() || dest.Port == 53 {
		return
	}
	domain := outboundDomain(ob)
	var ip net.IP
	if dest.Address != nil && dest.Address.Family().IsIP() {
		ip = dest.Address.IP()
	}
	isRUDom := domain != "" && rubypass.IsRussianDomain(domain)
	isRUIP := ip != nil && rubypass.ContainsIP(ip)
	if !isRUDom && !isRUIP {
		return
	}

	ev := RUTrafficEvent{
		Proxy:   o.proxyName,
		Inbound: inboundTag,
		Dest:    dest.NetAddr(),
		Domain:  domain,
	}
	if outTag == tagDirect {
		ev.ViaProxy = false
		if isRUDom && (!isRUIP || o.directDomains.Match(domain)) {
			ev.Reason = "ru_domain"
		} else {
			ev.Reason = "ru_ip"
		}
	} else {
		ev.ViaProxy = true
		switch {
		case (inboundTag == tagPublished || inboundTag == tagPublishedHTTP) && !o.protectPublished:
			ev.Reason = "published_unprotected"
		case o.isExcluded(domain, ip):
			ev.Reason = "excluded"
		default:
			ev.Reason = "protection_disabled"
		}
	}
	o.onRUTraffic(ev)
}

func wrapObservedOutbound(h xoutbound.Handler, obs *ruObserver) xoutbound.Handler {
	if ph, ok := h.(*proxyman_outbound.Handler); ok {
		return &observedProxymanOutbound{Handler: ph, obs: obs}
	}
	return &observedGenericOutbound{Handler: h, obs: obs}
}

type observedProxymanOutbound struct {
	*proxyman_outbound.Handler
	obs *ruObserver
}

func (o *observedProxymanOutbound) Dispatch(ctx context.Context, link *transport.Link) {
	o.obs.observe(ctx, o.Tag())
	o.Handler.Dispatch(ctx, link)
}

type observedGenericOutbound struct {
	xoutbound.Handler
	obs *ruObserver
}

func (o *observedGenericOutbound) Dispatch(ctx context.Context, link *transport.Link) {
	o.obs.observe(ctx, o.Tag())
	o.Handler.Dispatch(ctx, link)
}
