//go:build windows

package runtime

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"ashgate/internal/config"
	"ashgate/internal/engine"
	"ashgate/internal/logbuf"
	"ashgate/internal/logging"
	"ashgate/internal/process"
	"ashgate/internal/vless"
	"ashgate/internal/windivert"
	"golang.org/x/sys/windows"
)

// Start loads WinDivert, diverts outbound TCP/UDP, and relays flows selected
// by the configuration. Other applications are reinjected unchanged.
// VLESS bridges created here close when capture stops.
func Start(parent context.Context, cfg *config.Config, logs *logbuf.Buffer) (*Session, error) {
	return start(parent, cfg, logs, nil)
}

// StartWith is Start, but VLESS bridges come from an existing manager.
// The caller keeps that manager running after capture stops.
func StartWith(parent context.Context, cfg *config.Config, logs *logbuf.Buffer, bridges *vless.Manager) (*Session, error) {
	return start(parent, cfg, logs, bridges)
}

func start(parent context.Context, cfg *config.Config, logs *logbuf.Buffer, bridges *vless.Manager) (sess *Session, err error) {
	if parent == nil {
		parent = context.Background()
	}
	defer func() {
		if err != nil {
			err = annotateStart(err)
		}
	}()
	vless.PortOwner = process.TCPOwner
	cp, err := cloneConfig(cfg)
	if err != nil {
		return nil, err
	}
	if !elevated() {
		logging.Warn(parent, "windivert", logging.EventSysPrivilegeDenied, "packet capture needs administrator rights",
			"operation", "capture.start")
		return nil, errors.New("Ashgate запущен без прав администратора.")
	}
	mutex, err := acquireEngine()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	captureCtx, captureCancel := context.WithCancel(context.Background())
	ownBridges := bridges == nil
	if ownBridges {
		bridges = vless.NewManager()
	}
	ok := false
	defer func() {
		if !ok {
			if ownBridges {
				bridges.Close()
			}
			cancel()
			captureCancel()
			windows.CloseHandle(mutex)
		}
	}()
	var engRef atomic.Pointer[engine.Engine]
	onRU := func(ev vless.RUTrafficEvent) {
		if eng := engRef.Load(); eng != nil && ShouldForwardRUTraffic(ev) {
			eng.RecordExternalRUTraffic(ev.Inbound, ev.Dest, ev.Domain, ev.Proxy, ev.Reason, ev.ViaProxy)
		}
	}
	statuses, err := WireVLESSWithObserver(ctx, bridges, cp, onRU)
	if ownBridges {
		LogBridges(logs, statuses)
	}
	if err != nil {
		return nil, err
	}

	res := process.New()
	ins := process.NewInspector()
	eng, err := engine.New(cp, engine.Options{Logs: logs, Resolver: res, Inspector: ins})
	if err != nil {
		return nil, err
	}
	engRef.Store(eng)
	defer func() {
		if !ok {
			engRef.Store(nil)
			eng.Close()
		}
	}()
	port4, err := relayPort(cp.Relay.TCP4)
	if err != nil {
		return nil, err
	}
	port6, err := relayPort(cp.Relay.TCP6)
	if err != nil {
		return nil, err
	}
	netH, err := windivert.Open(netFilter(port4, port6), windivert.LayerNetwork, 0, 0)
	if err != nil {
		logging.Error(parent, "windivert", logging.EventDriverError, "WinDivert open failed", err, "layer", "network")
		return nil, err
	}
	opened := []windivert.Handle{netH}
	defer func() {
		if !ok {
			for _, h := range opened {
				h.Close()
			}
		}
	}()
	sockH, err := windivert.Open(
		"(tcp or udp) and (event == BIND or event == CONNECT or event == ACCEPT or event == CLOSE)",
		windivert.LayerSocket, 0, windivert.FlagSniff|windivert.FlagRecvOnly)
	if err != nil {
		logging.Error(parent, "windivert", logging.EventDriverError, "WinDivert open failed", err, "layer", "socket")
		return nil, err
	}
	opened = append(opened, sockH)
	flowH, err := windivert.Open(flowFilter, windivert.LayerFlow, 0, windivert.FlagSniff|windivert.FlagRecvOnly)
	if err != nil {
		logging.Error(parent, "windivert", logging.EventDriverError, "WinDivert open failed", err, "layer", "flow")
		return nil, err
	}
	opened = append(opened, flowH)
	// Socket events bunch up too: a burst lost there leaves packets
	// without a program until holdFor runs out.
	for _, h := range opened {
		_ = h.ConfigureQueue()
	}
	logging.Info(parent, "windivert", logging.EventDriverStart, "WinDivert driver started",
		"handles", len(opened), "relay4", cp.Relay.TCP4, "relay6", cp.Relay.TCP6)

	var guard windivert.Handle
	protocolGuard := func(enable bool) error {
		if enable && guard == 0 {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			h, err := windivert.Open(unsupportedFilter, windivert.LayerNetwork, 1, windivert.FlagDrop)
			if err != nil {
				return fmt.Errorf("global protocol filter: %w", err)
			}
			guard = h
		} else if !enable && guard != 0 {
			if err := guard.Close(); err != nil {
				return err
			}
			guard = 0
		}
		return nil
	}
	if err := protocolGuard(cp.GlobalProxy != ""); err != nil {
		return nil, err
	}
	defer func() {
		if !ok {
			_ = protocolGuard(false)
		}
	}()
	div := &divert{h: netH}
	eng.SetInjector(div)

	ln4, err := net.Listen("tcp", cp.Relay.TCP4)
	if err != nil {
		return nil, fmt.Errorf("локальный приёмник %s: %w", cp.Relay.TCP4, err)
	}
	var ln6 net.Listener
	ln6, err = net.Listen("tcp", cp.Relay.TCP6)
	if err != nil {
		// Whatever holds the port must not get routed IPv6 TCP.
		eng.DisableIPv6Relay()
		if logs != nil {
			logs.Add(logbuf.Event{Proto: "TCP", Dest: cp.Relay.TCP6, Status: "error", Error: "IPv6-приёмник не открыт: " + err.Error()})
		}
		err = nil
	}

	udp := newUDPQueue(udpShards, udpShardDepth, logs, func(d engine.UDPDatagram) {
		_ = eng.ForwardUDP(ctx, d)
	})
	s := &Session{protocolGuard: protocolGuard, eng: eng, cancel: cancel, done: make(chan struct{}), bridges: bridges, bctx: ctx, relay: cp.Relay, udp: udp, started: time.Now(), onRU: onRU}
	var wg sync.WaitGroup
	wg.Add(1)
	go readEvents(ctx, cancel, s, "сокетов", sockH, res, eng, &wg)
	wg.Add(1)
	go readEvents(ctx, cancel, s, "потоков", flowH, res, eng, &wg)
	// Up to 16 batches (1024 packets) wait for consume; the driver's queue
	// holds the rest. A smaller window measured a load-throughput drop in
	// CI, so the depth stays; the RAM a burst would pin is bounded by
	// maxRecycleBufCap in capture.go instead.
	pkts := make(chan netBatch, 16)
	recycle := make(chan netBatch, 18)
	recvDone := make(chan struct{})
	wg.Add(1)
	go recvNet(captureCtx, ctx, cancel, s, netH, pkts, recycle, recvDone, &wg)
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer udp.close()
		defer logging.Recover(captureCtx, "runtime.consume")
		consume(captureCtx, newCapture(eng, div, udp), pkts, recycle)
	}()
	wg.Add(1)
	go acceptLoop(ctx, ln4, eng, &wg)
	if ln6 != nil {
		wg.Add(1)
		go acceptLoop(ctx, ln6, eng, &wg)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer logging.Recover(captureCtx, "runtime.janitor")
		eng.Janitor(captureCtx)
	}()
	wg.Add(1)
	go refreshLoop(ctx, eng, &wg)
	wg.Add(1)
	go trafficStats(ctx, s, eng, &wg)

	go func() {
		defer logging.Recover(context.Background(), "runtime.teardown")
		<-ctx.Done()
		if ownBridges {
			bridges.Close()
		}
		_ = ln4.Close()
		if ln6 != nil {
			_ = ln6.Close()
		}
		if s.Err() == nil && eng.CloseActiveTCP() > 0 {
			// Keep the capture loop translating closing FIN/ACK packets back to
			// proxied sockets briefly so clean stops do not strand them in
			// FIN_WAIT_2 (where tcpip.sys would later emit unproxied RST+ACK).
			drain := time.NewTimer(tcpShutdownDrain)
			select {
			case <-recvDone:
			case <-drain.C:
			}
			drain.Stop()
		}
		captureCancel()
		eng.SetInjector(nil)
		_ = netH.Shutdown(windivert.ShutdownRecv)
		_ = sockH.Shutdown(windivert.ShutdownBoth)
		_ = flowH.Shutdown(windivert.ShutdownBoth)
		wg.Wait()
		_ = netH.Shutdown(windivert.ShutdownBoth)
		engRef.Store(nil)
		eng.Close()
		eng.Wait()
		res.Close()
		_ = div.close()
		s.applyMu.Lock()
		_ = protocolGuard(false)
		s.applyMu.Unlock()
		_ = sockH.Close()
		_ = flowH.Close()
		// The driver does not unload by itself. Stop it before releasing
		// the engine mutex, so a new Start cannot race the unload.
		if err := windivert.StopDriver(); err != nil && logs != nil {
			logs.Add(logbuf.Event{Process: "ashgate", Status: "error", Error: "WinDivert: " + err.Error()})
		}
		logging.Info(ctx, "tunnel", logging.EventTunnelSessionStop, "tunnel session stopped",
			"duration_ms", time.Since(s.started).Milliseconds(), "err", s.Err())
		windows.CloseHandle(mutex)
		close(s.done)
	}()
	if logs != nil {
		logs.Add(logbuf.Event{Process: "ashgate", Proto: "TCP", Dest: cp.Relay.TCP4, Status: "open", Via: "relay"})
	}
	logging.Info(parent, "tunnel", logging.EventTunnelSessionStart, "tunnel session started",
		"relay4", cp.Relay.TCP4, "relay6", cp.Relay.TCP6,
		"rules_count", len(cp.Rules), "proxies_count", len(cp.Proxies))
	ok = true
	return s, nil
}

// trafficEvery is how often the running session reports its counters.
const trafficEvery = 30 * time.Second

// trafficStats reports the session's flow counts and byte totals until ctx
// ends, so a rising load or a stalled session is visible in the log.
func trafficStats(ctx context.Context, s *Session, eng *engine.Engine, wg *sync.WaitGroup) {
	defer wg.Done()
	defer logging.Recover(ctx, "runtime.traffic_stats")
	tick := time.NewTicker(trafficEvery)
	defer tick.Stop()
	var lastUp, lastDown int64
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			up, down := eng.Traffic()
			tcp, udp := eng.FlowCounts()
			logging.Debug(ctx, "tunnel", logging.EventTunnelTrafficStats, "tunnel traffic",
				"active_tcp", tcp, "active_udp", udp,
				"bytes_up", up, "bytes_down", down,
				"delta_up", up-lastUp, "delta_down", down-lastDown,
				"interval_ms", trafficEvery.Milliseconds())
			lastUp, lastDown = up, down
		}
	}
}

// udpProto is IPPROTO_UDP in a socket event.
const udpProto = 17

// readEvents feeds the resolver with socket or flow events (what names the
// events in an error). Without them programs stay unknown, so a read error
// ends the session like recvNet's does, instead of leaving capture running
// blind.
func readEvents(ctx context.Context, cancel context.CancelFunc, s *Session, what string, h windivert.Handle, res *process.Resolver, eng *engine.Engine, wg *sync.WaitGroup) {
	defer wg.Done()
	defer logging.Recover(ctx, "runtime.read_events")
	var addr windivert.Address
	for {
		if ctx.Err() != nil {
			return
		}
		if _, err := h.Recv(nil, &addr); err != nil {
			if ctx.Err() == nil && !windivert.IsNoData(err) {
				s.setErr(fmt.Errorf("WinDivertRecv (события %s): %s", what, windivert.FormatError(err)))
				cancel()
			}
			return
		}
		ev := addr.Event()
		closing := ev == windivert.EventSocketClose || ev == windivert.EventFlowDeleted
		if ev == windivert.EventFlowEstablished || ev == windivert.EventFlowDeleted {
			res.ObserveFlow(addr.Protocol(), addr.Local(), addr.ProcessID(), closing)
		} else {
			res.Observe(addr.Protocol(), addr.Local(), addr.ProcessID(), closing)
		}
		if ev == windivert.EventSocketClose && addr.Protocol() == udpProto {
			// The port's next socket may be a routed program's.
			eng.ForgetUDPPort(addr.Local().Port)
		}
	}
}

// tcpShutdownDrain is how long a clean stop keeps translating loopback relay
// FIN/ACK packets back to proxied sockets when active or recently closed TCP
// flows exist.
const tcpShutdownDrain = 50 * time.Millisecond

// recvNet reads up to recvBatch packets per call into one reused buffer.
// Each batch is copied into a recycled buffer, and its packets are slices of that copy.
func recvNet(captureCtx, sessionCtx context.Context, cancel context.CancelFunc, s *Session, h windivert.Handle, out chan<- netBatch, recycle <-chan netBatch, done chan<- struct{}, wg *sync.WaitGroup) {
	defer wg.Done()
	defer close(done)
	defer logging.Recover(captureCtx, "runtime.recv_net")
	defer close(out)
	buf := make([]byte, recvBatch*windivert.MTUMax)
	addrs := make([]windivert.Address, recvBatch)
	for {
		n, count, err := h.RecvBatch(buf, addrs)
		if err != nil {
			if sessionCtx.Err() == nil && captureCtx.Err() == nil && !windivert.IsNoData(err) {
				s.setErr(fmt.Errorf("WinDivertRecv: %s", windivert.FormatError(err)))
				cancel()
			}
			return
		}
		if n == 0 || count == 0 {
			continue
		}
		var b netBatch
		select {
		case b = <-recycle:
		default:
		}
		if cap(b.buf) < n {
			b.buf = make([]byte, n)
		} else {
			b.buf = b.buf[:n]
		}
		copy(b.buf, buf[:n])
		b.pkts = windivert.SplitBatch(b.buf, count, b.pkts[:0])
		b.addrs = append(b.addrs[:0], addrs[:len(b.pkts)]...)
		select {
		case out <- b:
		case <-captureCtx.Done():
			return
		}
	}
}

func acceptLoop(ctx context.Context, ln net.Listener, eng *engine.Engine, wg *sync.WaitGroup) {
	defer wg.Done()
	defer logging.Recover(ctx, "runtime.accept_loop")
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer logging.Recover(ctx, "runtime.serve_conn")
			eng.ServeConn(ctx, c)
		}()
	}
}

// bypassEvery is how often proxy host names are resolved again. Each
// lookup goes to the system resolver outside the tunnel, so a short period
// would announce the proxy server on a fixed rhythm; Session.Apply resolves
// at once when the proxies change.
const bypassEvery = 30 * time.Minute

func refreshLoop(ctx context.Context, eng *engine.Engine, wg *sync.WaitGroup) {
	defer wg.Done()
	defer logging.Recover(ctx, "runtime.refresh")
	eng.RefreshBypass(ctx)
	tick := time.NewTicker(bypassEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			eng.RefreshBypass(ctx)
		}
	}
}

type divert struct {
	h  windivert.Handle
	mu sync.Mutex
}

func (d *divert) send(pkt []byte, addr *windivert.Address) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.h == 0 {
		return windows.ERROR_INVALID_HANDLE
	}
	return d.h.Send(pkt, addr)
}

func (d *divert) sendBatch(b *windivert.Batch) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.h == 0 {
		return 0, windows.ERROR_INVALID_HANDLE
	}
	return d.h.SendBatch(b.Buf, b.Addrs)
}

func (d *divert) close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.h == 0 {
		return nil
	}
	h := d.h
	d.h = 0
	return h.Close()
}

func (d *divert) InjectInbound(pkt []byte, ifIdx, subIfIdx uint32) error {
	var addr windivert.Address
	addr.SetLayer(windivert.LayerNetwork)
	addr.SetEvent(windivert.EventNetworkPacket)
	addr.SetOutbound(false)
	addr.SetImpostor(true)
	addr.SetIfIdx(ifIdx)
	addr.SetSubIfIdx(subIfIdx)
	windivert.MarkValidChecksums(&addr, pkt)
	return d.send(pkt, &addr)
}

func acquireEngine() (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(`Global\AshgateEngine`)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateMutex(nil, false, name)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		if h != 0 {
			windows.CloseHandle(h)
		}
		return 0, errors.New("движок Ashgate уже запущен")
	}
	if err != nil {
		return 0, err
	}
	if h == 0 {
		return 0, errors.New("не удалось создать мьютекс движка")
	}
	return h, nil
}

func elevated() bool {
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return false
	}
	defer token.Close()
	return token.IsElevated()
}

func annotateStart(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if accessDenied(err) && !strings.Contains(msg, "перехват уже занят") {
		msg = windivert.FormatError(syscall.Errno(5))
	}
	if !elevated() && !strings.Contains(msg, "без прав администратора") {
		msg = "Ashgate запущен без прав администратора. " + msg
	}
	if accessDenied(err) || !elevated() || strings.Contains(msg, "WinDivert") || strings.Contains(msg, "перехват уже занят") || strings.Contains(msg, "без прав администратора") {
		if list := process.Conflicts(); len(list) > 0 && !strings.Contains(msg, "Сейчас запущены:") {
			msg += " Сейчас запущены: " + strings.Join(list, ", ") + "."
		}
	}
	if msg == err.Error() {
		return err
	}
	return errors.New(msg)
}

func accessDenied(err error) bool {
	var n syscall.Errno
	if errors.As(err, &n) && n == syscall.Errno(5) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "access is denied")
}
