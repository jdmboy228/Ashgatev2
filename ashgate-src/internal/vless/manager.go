package vless

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"ashgate/internal/logging"
)

// Status is one bridge as Ashgate and the window see it.
type Status struct {
	// SOCKS, User and Pass are the private inbound Ashgate dials. They
	// change on every start and never leave the process.
	SOCKS string `json:"-"`
	User  string `json:"-"`
	Pass  string `json:"-"`
	// Published and HTTP are the fixed ports for other programs.
	Published string `json:"published,omitempty"`
	HTTP      string `json:"http,omitempty"`
	// PubUser and PubPass are set only when they were generated for this
	// start (no login in the config), so the window can show them.
	PubUser string `json:"user,omitempty"`
	PubPass string `json:"pass,omitempty"`
	Err     string `json:"error,omitempty"`
	Up      bool   `json:"up"`
	// Server is the VLESS server's host:port the bridge dials.
	Server string `json:"-"`
}

// Endpoint is one VLESS proxy the manager should keep running.
type Endpoint struct {
	Name    string
	Address string
	Params  Params
	Inbound Inbound
	Routing Routing
}

// Manager keeps one local SOCKS bridge per VLESS proxy.
// Unchanged proxies keep their port across Sync calls.
// Bridges follow the manager's lifetime, not the caller's context, so capture
// can stop without closing a port that other applications are using.
type Manager struct {
	mu     sync.Mutex
	by     map[string]*running
	ctx    context.Context
	cancel context.CancelFunc
}

type running struct {
	fp     string
	meta   endpointMeta
	bridge *Bridge
}

// endpointMeta stores only non-secret fields plus SHA-256 hashes of secret
// fields so Manager never retains plaintext UUID, PublicKey, ShortID or
// Inbound.Pass in RAM after a bridge has started.
type endpointMeta struct {
	Address         string
	Network         string
	Security        string
	ParamsRestHash  [32]byte
	InboundPort     int
	InboundAuthHash [32]byte
	Routing         Routing
}

func metaOf(ep Endpoint) endpointMeta {
	return endpointMeta{
		Address:         ep.Address,
		Network:         ep.Params.Network,
		Security:        ep.Params.Security,
		ParamsRestHash:  paramsRestHash(ep.Params),
		InboundPort:     ep.Inbound.Port,
		InboundAuthHash: inboundAuthHash(ep.Inbound),
		Routing: Routing{
			TunnelDNS:        ep.Routing.TunnelDNS,
			Direct:           append([]string(nil), ep.Routing.Direct...),
			ExcludeDomains:   append([]string(nil), ep.Routing.ExcludeDomains...),
			ExcludeIPs:       append([]string(nil), ep.Routing.ExcludeIPs...),
			RUProtection:     ep.Routing.RUProtection,
			ProtectPublished: ep.Routing.ProtectPublished,
			DNS:              append([]string(nil), ep.Routing.DNS...),
			Raw:              ep.Routing.Raw,
		},
	}
}

func paramsRestHash(p Params) [32]byte {
	raw, _ := json.Marshal(struct {
		UUID          string          `json:"u"`
		Encryption    string          `json:"e"`
		Flow          string          `json:"f"`
		SNI           string          `json:"sni"`
		Fingerprint   string          `json:"fp"`
		PublicKey     string          `json:"pbk"`
		ShortID       string          `json:"sid"`
		SpiderX       string          `json:"spx"`
		Path          string          `json:"path"`
		Host          string          `json:"host"`
		ServiceName   string          `json:"svc"`
		Mode          string          `json:"mode"`
		Authority     string          `json:"auth"`
		ALPN          string          `json:"alpn"`
		HeaderType    string          `json:"ht"`
		AllowInsecure bool            `json:"ai"`
		PinnedSHA256  string          `json:"pcs"`
		Extra         json.RawMessage `json:"extra"`
	}{
		p.UUID, p.Encryption, p.Flow, p.SNI, p.Fingerprint, p.PublicKey,
		p.ShortID, p.SpiderX, p.Path, p.Host, p.ServiceName, p.Mode,
		p.Authority, p.ALPN, p.HeaderType, p.AllowInsecure, p.PinnedSHA256, p.Extra,
	})
	sum := sha256.Sum256(raw)
	clear(raw)
	return sum
}

func inboundAuthHash(in Inbound) [32]byte {
	raw, _ := json.Marshal([2]string{in.User, in.Pass})
	sum := sha256.Sum256(raw)
	clear(raw)
	return sum
}

// NewManager returns an empty manager.
func NewManager() *Manager {
	ctx, cancel := context.WithCancel(context.Background())
	return &Manager{by: map[string]*running{}, ctx: ctx, cancel: cancel}
}

// Sync starts missing bridges, restarts changed ones, and stops removed ones.
// Unchanged proxies keep their port. Bridges without a fixed published-port
// conflict are restarted make-before-break with zero outage window; bridges
// whose fixed published port conflicts with a replacement pre-resolve first and
// pause concurrent in-process dials during the swap so no connection sees
// ErrBridgeNotRunning. A failure on one proxy does not stop the others; the
// returned error lists the proxies that did not come up.
func (m *Manager) Sync(ctx context.Context, items []Endpoint) (map[string]Status, error) {
	if m == nil {
		return nil, ErrBridgeNotRunning
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ctx == nil || m.ctx.Err() != nil {
		return nil, ErrBridgeNotRunning
	}

	// Deduplicate by Name (first occurrence wins) so no started bridge is leaked.
	unique := make([]Endpoint, 0, len(items))
	want := make(map[string]string, len(items))
	for _, item := range items {
		if _, dup := want[item.Name]; dup {
			continue
		}
		want[item.Name] = fingerprint(item)
		unique = append(unique, item)
	}

	// Phase A: stop removed bridges first so renamed proxies release fixed ports.
	for name, cur := range m.by {
		if _, ok := want[name]; !ok {
			logging.Info(ctx, "vless", logging.EventVLESSBridgeStop, "VLESS bridge stopped",
				"proxy", name, "reason", "removed")
			cur.bridge.Close()
			delete(m.by, name)
		}
	}

	// Determine which fixed published ports are requested by changed or new
	// endpoints. Any changed bridge currently holding one of those ports must
	// stop before the new listener binds (break-before-make); all other changed
	// bridges use make-before-break with zero outage window.
	wantedPorts := map[int]bool{}
	for _, item := range unique {
		if cur, ok := m.by[item.Name]; ok && cur.fp == want[item.Name] {
			continue
		}
		for _, port := range publishedPorts(item.Inbound) {
			wantedPorts[port] = true
		}
	}
	breakBeforeMake := map[string]*running{}
	for name, cur := range m.by {
		if cur.fp == want[name] {
			continue
		}
		for _, port := range publishedPorts(Inbound{Port: cur.meta.InboundPort}) {
			if wantedPorts[port] {
				breakBeforeMake[name] = cur
				break
			}
		}
	}

	type prepResult struct {
		cc        ClientConfig
		generated bool
		err       error
		start     time.Time
	}

	// Phase B: pre-resolve break-before-make endpoints (DoH / validation) while
	// the old bridges are still up and serving traffic.
	var bbmItems []Endpoint
	for _, item := range unique {
		if breakBeforeMake[item.Name] != nil {
			bbmItems = append(bbmItems, item)
		}
	}
	prepped := make(map[string]prepResult, len(bbmItems))
	if len(bbmItems) == 1 {
		item := bbmItems[0]
		rt := item.Routing
		if rt.ProxyName == "" {
			rt.ProxyName = item.Name
		}
		start := time.Now()
		cc, gen, err := prepareListen(m.ctx, item.Address, item.Params, item.Inbound, rt)
		if err != nil {
			err = maskSecrets(err, item.Params)
		}
		prepped[item.Name] = prepResult{cc: cc, generated: gen, err: err, start: start}
	} else if len(bbmItems) > 1 {
		bbmResults := make([]prepResult, len(bbmItems))
		var wg sync.WaitGroup
		for i, item := range bbmItems {
			wg.Add(1)
			go func(idx int, ep Endpoint) {
				defer wg.Done()
				rt := ep.Routing
				if rt.ProxyName == "" {
					rt.ProxyName = ep.Name
				}
				start := time.Now()
				cc, gen, err := prepareListen(m.ctx, ep.Address, ep.Params, ep.Inbound, rt)
				if err != nil {
					err = maskSecrets(err, ep.Params)
				}
				bbmResults[idx] = prepResult{cc: cc, generated: gen, err: err, start: start}
			}(i, item)
		}
		wg.Wait()
		for i, item := range bbmItems {
			prepped[item.Name] = bbmResults[i]
		}
	}

	next := make(map[string]*running, len(unique))
	status := make(map[string]Status, len(unique))
	var errs []error

	// Phase C: stop break-before-make bridges together (releasing conflicting
	// fixed ports, including port swaps between two proxies) while holding
	// swap waiters open for in-process dials, then immediately bind replacements.
	if len(breakBeforeMake) > 0 {
		swapDone := make(map[string]func(), len(breakBeforeMake))
		oldAddrs := make(map[string]string, len(breakBeforeMake))
		oldMeta := make(map[string]endpointMeta, len(breakBeforeMake))
		defer func() {
			for _, done := range swapDone {
				if done != nil {
					done()
				}
			}
		}()
		for name, cur := range breakBeforeMake {
			swapDone[name] = beginSwap(cur.bridge.Addr)
			oldAddrs[name] = cur.bridge.Addr
			oldMeta[name] = cur.meta
			logging.Info(ctx, "vless", logging.EventVLESSBridgeStop, "VLESS bridge stopped",
				"proxy", name, "reason", "changed")
			cur.bridge.Close()
			delete(m.by, name)
		}
		for _, item := range unique {
			pr, ok := prepped[item.Name]
			if !ok {
				continue
			}
			var br *Bridge
			err := pr.err
			if err == nil {
				br, err = listenPrepared(m.ctx, pr.cc, pr.generated)
				if err != nil {
					err = maskSecrets(err, item.Params)
				}
			}
			attrs := []any{
				"proxy", item.Name,
				"server", logging.MaskServerAddr(item.Address),
				"network", item.Params.Network,
				"security", item.Params.Security,
				"duration_ms", time.Since(pr.start).Milliseconds(),
			}
			if err != nil {
				if done := swapDone[item.Name]; done != nil {
					done()
					delete(swapDone, item.Name)
				}
				errs = append(errs, fmt.Errorf("прокси %s: %w", item.Name, err))
				status[item.Name] = Status{Err: err.Error()}
				logging.Error(ctx, "vless", logging.EventVLESSBridgeFailed, "VLESS bridge failed", err,
					append(attrs, "result", logging.ClassifyResult(err))...)
				continue
			}
			markSuperseded(oldAddrs[item.Name], br.Addr)
			if done := swapDone[item.Name]; done != nil {
				done()
				delete(swapDone, item.Name)
			}
			changedFields := diffEndpoint(oldMeta[item.Name], item)
			reason := strings.Join(changedFields, ",")
			if reason == "" {
				reason = "changed"
			}
			logging.Info(ctx, "vless", logging.EventVLESSBridgeStart, "VLESS bridge started",
				append(attrs, "result", "ok")...)
			logging.Info(ctx, "vless", logging.EventVLESSBridgeRestart, "VLESS bridge restarting",
				append(attrs, "result", "ok", "mode", "break_before_make", "reason", reason, "changed_fields", changedFields)...)
			next[item.Name] = &running{fp: want[item.Name], meta: metaOf(item), bridge: br}
			status[item.Name] = statusOf(br)
		}
	}

	// Phase D: keep unchanged bridges, make-before-break restart remaining
	// changed bridges, and start newly added bridges (concurrently when >1).
	type startJob struct {
		item Endpoint
		fp   string
		cur  *running
		had  bool
	}
	type startRes struct {
		br    *Bridge
		err   error
		start time.Time
	}
	var jobs []startJob
	for _, item := range unique {
		if _, handled := status[item.Name]; handled {
			continue
		}
		fp := want[item.Name]
		cur, had := m.by[item.Name]
		if had && cur.fp == fp {
			next[item.Name] = cur
			status[item.Name] = statusOf(cur.bridge)
			continue
		}
		jobs = append(jobs, startJob{item: item, fp: fp, cur: cur, had: had})
	}
	results := make([]startRes, len(jobs))
	runJob := func(idx int, job startJob) {
		start := time.Now()
		rt := job.item.Routing
		if rt.ProxyName == "" {
			rt.ProxyName = job.item.Name
		}
		br, err := ListenWith(m.ctx, job.item.Address, job.item.Params, job.item.Inbound, rt)
		results[idx] = startRes{br: br, err: err, start: start}
	}
	if len(jobs) == 1 {
		runJob(0, jobs[0])
	} else if len(jobs) > 1 {
		var wg sync.WaitGroup
		for i, job := range jobs {
			wg.Add(1)
			go func(idx int, j startJob) {
				defer wg.Done()
				runJob(idx, j)
			}(i, job)
		}
		wg.Wait()
	}
	for i, job := range jobs {
		item, fp, cur, had := job.item, job.fp, job.cur, job.had
		br, err, start := results[i].br, results[i].err, results[i].start
		attrs := []any{
			"proxy", item.Name,
			"server", logging.MaskServerAddr(item.Address),
			"network", item.Params.Network,
			"security", item.Params.Security,
			"duration_ms", time.Since(start).Milliseconds(),
		}
		if err != nil {
			if had {
				logging.Info(ctx, "vless", logging.EventVLESSBridgeStop, "VLESS bridge stopped",
					"proxy", item.Name, "reason", "changed")
				cur.bridge.Close()
				delete(m.by, item.Name)
			}
			errs = append(errs, fmt.Errorf("прокси %s: %w", item.Name, err))
			status[item.Name] = Status{Err: err.Error()}
			logging.Error(ctx, "vless", logging.EventVLESSBridgeFailed, "VLESS bridge failed", err,
				append(attrs, "result", logging.ClassifyResult(err))...)
			continue
		}
		if had {
			markSuperseded(cur.bridge.Addr, br.Addr)
			changedFields := diffEndpoint(cur.meta, item)
			reason := strings.Join(changedFields, ",")
			if reason == "" {
				reason = "changed"
			}
			logging.Info(ctx, "vless", logging.EventVLESSBridgeStart, "VLESS bridge started",
				append(attrs, "result", "ok")...)
			logging.Info(ctx, "vless", logging.EventVLESSBridgeRestart, "VLESS bridge restarting",
				append(attrs, "result", "ok", "mode", "make_before_break", "reason", reason, "changed_fields", changedFields)...)
			next[item.Name] = &running{fp: fp, meta: metaOf(item), bridge: br}
			status[item.Name] = statusOf(br)
			logging.Info(ctx, "vless", logging.EventVLESSBridgeStop, "VLESS bridge stopped",
				"proxy", item.Name, "reason", "replaced")
			cur.bridge.Close()
			delete(m.by, item.Name)
			continue
		}
		logging.Info(ctx, "vless", logging.EventVLESSBridgeStart, "VLESS bridge started",
			append(attrs, "result", "ok")...)
		next[item.Name] = &running{fp: fp, meta: metaOf(item), bridge: br}
		status[item.Name] = statusOf(br)
	}
	m.by = next
	if len(errs) > 0 {
		return status, errors.Join(errs...)
	}
	return status, nil
}

// Snapshot returns the current status of every running bridge without
// synchronizing or restarting anything.
func (m *Manager) Snapshot() map[string]Status {
	if m == nil {
		return map[string]Status{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]Status, len(m.by))
	for name, cur := range m.by {
		out[name] = statusOf(cur.bridge)
	}
	return out
}

// Close stops every bridge.
func (m *Manager) Close() {
	if m == nil {
		return
	}
	// Cancel before locking m.mu so in-flight ListenWith/DoH/waitPort calls
	// inside Sync abort immediately. m.cancel is immutable after NewManager.
	if m.cancel != nil {
		m.cancel()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for name, cur := range m.by {
		logging.Info(context.Background(), "vless", logging.EventVLESSBridgeStop, "VLESS bridge stopped",
			"proxy", name, "reason", "closed")
		cur.bridge.Close()
		delete(m.by, name)
	}
}

func statusOf(b *Bridge) Status {
	if b == nil || b.Addr == "" {
		return Status{}
	}
	st := Status{SOCKS: b.Addr, User: b.User, Pass: b.Pass, Published: b.Published, HTTP: b.HTTP, Up: true, Server: b.server}
	if b.Generated {
		st.PubUser, st.PubPass = b.PubUser, b.PubPass
	}
	return st
}

func fingerprint(item Endpoint) string {
	raw, _ := json.Marshal(struct {
		Address string  `json:"address"`
		Params  Params  `json:"vless"`
		Inbound Inbound `json:"in"`
		Routing Routing `json:"routing"`
	}{item.Address, item.Params, item.Inbound, item.Routing})
	sum := sha256.Sum256(raw)
	clear(raw)
	return hex.EncodeToString(sum[:])
}

func publishedPorts(in Inbound) []int {
	if in.Port <= 0 {
		return nil
	}
	if in.Port < 65535 {
		return []int{in.Port, in.Port + 1}
	}
	return []int{in.Port}
}

// diffEndpoint lists the non-secret field names that changed between two
// Endpoint definitions of the same proxy.
func diffEndpoint(old endpointMeta, next Endpoint) []string {
	var fields []string
	if old.Address != next.Address {
		fields = append(fields, "address")
	}
	if old.Network != next.Params.Network {
		fields = append(fields, "vless.network")
	}
	if old.Security != next.Params.Security {
		fields = append(fields, "vless.security")
	}
	if old.ParamsRestHash != paramsRestHash(next.Params) {
		fields = append(fields, "vless.params")
	}
	if old.InboundPort != next.Inbound.Port {
		fields = append(fields, "inbound.port")
	}
	if old.InboundAuthHash != inboundAuthHash(next.Inbound) {
		fields = append(fields, "inbound.auth")
	}
	if !slices.Equal(old.Routing.Direct, next.Routing.Direct) {
		fields = append(fields, "routing.direct")
	}
	if !slices.Equal(old.Routing.ExcludeDomains, next.Routing.ExcludeDomains) {
		fields = append(fields, "routing.exclude_domains")
	}
	if !slices.Equal(old.Routing.ExcludeIPs, next.Routing.ExcludeIPs) {
		fields = append(fields, "routing.exclude_ips")
	}
	if old.Routing.RUProtection != next.Routing.RUProtection {
		fields = append(fields, "routing.ru_protection")
	}
	if old.Routing.ProtectPublished != next.Routing.ProtectPublished {
		fields = append(fields, "routing.protect_published")
	}
	if old.Routing.TunnelDNS != next.Routing.TunnelDNS {
		fields = append(fields, "routing.tunnel_dns")
	}
	if !slices.Equal(old.Routing.DNS, next.Routing.DNS) {
		fields = append(fields, "routing.dns")
	}
	if old.Routing.Raw != next.Routing.Raw {
		fields = append(fields, "routing.raw")
	}
	return fields
}
