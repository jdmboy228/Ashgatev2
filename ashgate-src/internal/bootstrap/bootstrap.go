// Package bootstrap resolves the names Ashgate itself needs before a tunnel
// is up: proxy servers and the subscription host. It asks DNS over HTTPS
// resolvers addressed by IP, so the provider's DNS never sees these names
// (a VLESS server's domain is the clearest sign of it), and it does not use
// the Windows DNS client, whose lookups Ashgate sends through the tunnel.
package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"ashgate/internal/atomicfile"
	"ashgate/internal/logging"

	"golang.org/x/net/dns/dnsmessage"
)

// DefaultServers answer DoH on their own IP and are reachable from Russia.
var DefaultServers = []string{
	"https://1.1.1.1/dns-query",
	"https://8.8.8.8/dns-query",
	"https://9.9.9.9/dns-query",
	"https://94.140.14.14/dns-query",
}

const (
	perServer      = 5 * time.Second
	overallTimeout = 5 * time.Second
	minTTL         = 5 * time.Minute
	maxTTL         = 24 * time.Hour
	// staleFor is how long a cached answer still serves when every
	// resolver fails, so a server known yesterday is still reachable.
	staleFor        = 30 * 24 * time.Hour
	maxCacheEntries = 128
)

// Resolver looks up host names over DoH and caches the answers.
type Resolver struct {
	mu      sync.Mutex
	writeMu sync.Mutex
	servers []string
	stagger time.Duration
	cache   map[string]entry
	file    string
	loaded  bool
	client  *http.Client
	now     func() time.Time
}

type entry struct {
	IPs   []net.IP  `json:"ips"`
	Until time.Time `json:"until"`
	At    time.Time `json:"at"`
}

// Default is the process-wide resolver.
var Default = New()

// CacheFile is where Default keeps its answers: next to the config.
func CacheFile(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "dnscache.json")
}

// New returns a resolver with the default servers and no cache file.
func New() *Resolver {
	return &Resolver{
		cache:   map[string]entry{},
		stagger: 150 * time.Millisecond,
		client: &http.Client{Transport: &http.Transport{
			Proxy:               nil,
			ForceAttemptHTTP2:   true,
			DialContext:         (&net.Dialer{Timeout: perServer}).DialContext,
			TLSHandshakeTimeout: perServer,
			MaxIdleConns:        16,
			IdleConnTimeout:     30 * time.Second,
		}},
		now: time.Now,
	}
}

// SetServers replaces the DoH URLs; empty restores DefaultServers.
func (r *Resolver) SetServers(urls []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.servers = append([]string(nil), urls...)
}

// SetFile keeps the cache in file across restarts ("" for none). A stored
// answer lets Ashgate reach a known server when every resolver is blocked.
func (r *Resolver) SetFile(file string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if file != r.file {
		r.file, r.loaded = file, false
	}
}

// LookupIP returns the addresses of host. An IP literal is returned as is.
func (r *Resolver) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	if host == "" {
		return nil, errors.New("пустое имя")
	}
	if lanName(host) {
		// Only the LAN knows these; the engine lets such lookups go there.
		return net.DefaultResolver.LookupIP(ctx, "ip", host)
	}
	r.mu.Lock()
	r.loadLocked()
	cached, ok := r.cache[host]
	servers := append([]string(nil), r.servers...)
	r.mu.Unlock()
	now := r.now()
	if ok && now.Before(cached.Until) {
		return append([]net.IP(nil), cached.IPs...), nil
	}
	if len(servers) == 0 {
		servers = DefaultServers
	}
	ctx, op := logging.StartOp(ctx, "dns", "dns.bootstrap", "bootstrap DNS lookup",
		"server", logging.MaskServerAddr(host), "resolvers", len(servers))
	raceCtx, cancel := context.WithTimeout(ctx, overallTimeout)
	defer cancel()

	type attempt struct {
		doh string
		ips []net.IP
		ttl time.Duration
		err error
	}
	ch := make(chan attempt, len(servers))
	var errs []string
	var timer *time.Timer
	var next <-chan time.Time
	launched := 0
	launchNext := func() {
		doh := servers[launched]
		launched++
		go func() {
			var res attempt
			res.doh = doh
			// Registered after Recover so a panic still delivers an attempt
			// and never stalls the race.
			defer func() { ch <- res }()
			defer logging.Recover(raceCtx, "dns.bootstrap_race")
			res.ips, res.ttl, res.err = r.ask(raceCtx, doh, host)
		}()
		if launched < len(servers) {
			if timer == nil {
				timer = time.NewTimer(r.stagger)
			} else {
				timer.Reset(r.stagger)
			}
			next = timer.C
		} else {
			next = nil
		}
	}
	if len(servers) > 0 {
		launchNext()
	}
	if timer != nil {
		defer timer.Stop()
	}
raceLoop:
	for len(errs) < len(servers) {
		select {
		case <-next:
			launchNext()
		case win := <-ch:
			if win.err == nil && len(win.ips) > 0 {
				cancel()
				r.store(host, append([]net.IP(nil), win.ips...), win.ttl)
				op.End(nil, "resolver", resolverHost(win.doh))
				return append([]net.IP(nil), win.ips...), nil
			}
			if win.err != nil {
				errs = append(errs, win.err.Error())
			} else {
				errs = append(errs, fmt.Sprintf("%s: нет адресов", host))
			}
			// Don't wait out the stagger if every in-flight resolver failed.
			if len(errs) == launched && launched < len(servers) {
				launchNext()
			}
		case <-raceCtx.Done():
			errs = append(errs, raceCtx.Err().Error())
			break raceLoop
		}
	}
	if ok && now.Sub(cached.At) < staleFor {
		op.End(nil, "resolver", "stale-cache")
		return append([]net.IP(nil), cached.IPs...), nil
	}
	err := fmt.Errorf("DoH не ответил: %s", strings.Join(errs, "; "))
	op.End(err, "resolver", "")
	return nil, err
}

// resolverHost names a DoH endpoint without its path: the endpoint is
// public and debugging needs to know which one answered.
func resolverHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	return u.Host
}

// lanName reports localhost, dotless names and LAN suffixes.
func lanName(host string) bool {
	if !strings.Contains(host, ".") {
		return true
	}
	for _, s := range []string{"localhost", "local", "localdomain", "lan", "home.arpa", "internal"} {
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	return false
}

// ask queries one server for A and AAAA at once.
func (r *Resolver) ask(ctx context.Context, url, host string) ([]net.IP, time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, perServer)
	defer cancel()
	type res struct {
		ips []net.IP
		ttl time.Duration
		err error
	}
	out := make(chan res, 2)
	var v4, v6 []net.IP
	for _, t := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		go func(t dnsmessage.Type) {
			var got res
			// Registered after Recover so a panic still answers the caller,
			// which waits for both queries.
			defer func() { out <- got }()
			defer logging.Recover(ctx, "dns.bootstrap_query")
			got.ips, got.ttl, got.err = r.query(ctx, url, host, t)
		}(t)
	}
	var ips []net.IP
	ttl := maxTTL
	var firstErr error
	answered := false
	for i := 0; i < 2; i++ {
		x := <-out
		if x.err != nil {
			if firstErr == nil {
				firstErr = x.err
			}
			continue
		}
		answered = true
		for _, ip := range x.ips {
			if ip.To4() != nil {
				v4 = append(v4, ip)
			} else {
				v6 = append(v6, ip)
			}
		}
		if len(x.ips) > 0 && x.ttl < ttl {
			ttl = x.ttl
		}
	}
	ips = append(v4, v6...)
	if !answered {
		return nil, 0, firstErr
	}
	if len(ips) == 0 {
		return nil, 0, fmt.Errorf("%s: нет адресов", host)
	}
	return ips, ttl, nil
}

func (r *Resolver) query(ctx context.Context, url, host string, t dnsmessage.Type) ([]net.IP, time.Duration, error) {
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return nil, 0, err
	}
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: t, Class: dnsmessage.ClassINET}},
	}
	body, err := msg.Pack()
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("%s: HTTP %d", resp.Request.URL.Host, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, 0, err
	}
	return parseAnswer(raw, t)
}

// parseAnswer takes the addresses of type t from a DNS response. NXDOMAIN
// and an empty answer are answers too: no addresses, no error.
func parseAnswer(raw []byte, t dnsmessage.Type) ([]net.IP, time.Duration, error) {
	var p dnsmessage.Parser
	h, err := p.Start(raw)
	if err != nil {
		return nil, 0, err
	}
	if !h.Response {
		return nil, 0, errors.New("не ответ DNS")
	}
	switch h.RCode {
	case dnsmessage.RCodeSuccess, dnsmessage.RCodeNameError:
	default:
		return nil, 0, fmt.Errorf("DNS: %v", h.RCode)
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, 0, err
	}
	var ips []net.IP
	ttl := maxTTL
	for {
		ah, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, 0, err
		}
		if ah.Type != t {
			if err := p.SkipAnswer(); err != nil {
				return nil, 0, err
			}
			continue
		}
		switch t {
		case dnsmessage.TypeA:
			a, err := p.AResource()
			if err != nil {
				return nil, 0, err
			}
			ips = append(ips, net.IP(a.A[:]).To16())
		case dnsmessage.TypeAAAA:
			a, err := p.AAAAResource()
			if err != nil {
				return nil, 0, err
			}
			ips = append(ips, net.IP(a.AAAA[:]))
		}
		if d := time.Duration(ah.TTL) * time.Second; d < ttl {
			ttl = d
		}
	}
	return ips, ttl, nil
}

func (r *Resolver) store(host string, ips []net.IP, ttl time.Duration) {
	ttl = max(minTTL, min(ttl, maxTTL))
	now := r.now()
	r.writeMu.Lock()
	defer r.writeMu.Unlock()
	r.mu.Lock()
	r.cache[host] = entry{IPs: ips, Until: now.Add(ttl), At: now}
	r.pruneLocked(now)
	file := r.file
	if file == "" {
		r.mu.Unlock()
		return
	}
	raw, err := json.Marshal(r.cache)
	r.mu.Unlock()
	if err != nil {
		return
	}
	_ = atomicfile.Write(file, raw)
}

// pruneLocked keeps TTL-expired answers available for fallback until staleFor.
// The caller holds r.mu.
func (r *Resolver) pruneLocked(now time.Time) {
	for host, answer := range r.cache {
		if now.Sub(answer.At) >= staleFor {
			delete(r.cache, host)
		}
	}
	excess := len(r.cache) - maxCacheEntries
	if excess <= 0 {
		return
	}
	hosts := make([]string, 0, len(r.cache))
	for host := range r.cache {
		hosts = append(hosts, host)
	}
	sort.Slice(hosts, func(i, j int) bool {
		a, b := r.cache[hosts[i]].At, r.cache[hosts[j]].At
		if a.Equal(b) {
			return hosts[i] < hosts[j]
		}
		return a.Before(b)
	})
	for _, host := range hosts[:excess] {
		delete(r.cache, host)
	}
}

// loadLocked reads the cache file once and bounds legacy caches.
func (r *Resolver) loadLocked() {
	if r.loaded || r.file == "" {
		return
	}
	r.loaded = true
	raw, err := os.ReadFile(r.file)
	if err != nil {
		return
	}
	var stored map[string]entry
	if json.Unmarshal(raw, &stored) != nil {
		return
	}
	for k, v := range stored {
		if _, ok := r.cache[k]; !ok && len(v.IPs) > 0 {
			r.cache[k] = v
		}
	}
	r.pruneLocked(r.now())
}

// Dial connects to addr ("host:port") from this process, finding a host
// name with Default instead of the system resolver.
func Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := Default.LookupIP(ctx, host)
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	var last error
	for _, ip := range ips {
		dctx, cancel := ctx, context.CancelFunc(func() {})
		if len(ips) > 1 {
			dctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		}
		c, err := d.DialContext(dctx, network, net.JoinHostPort(ip.String(), port))
		cancel()
		if err == nil {
			return c, nil
		}
		last = err
	}
	if last == nil {
		last = fmt.Errorf("%s: нет адресов", host)
	}
	return nil, last
}
