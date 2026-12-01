//go:build !race

package vless_test

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ashgate/internal/rubypass"
	"ashgate/internal/vless"
)

// countingVLESSServer starts a local VLESS server behind a TCP pass-through
// counter so tests can assert whether a connection traversed the VLESS tunnel
// or bypassed it via Xray's direct outbound.
func countingVLESSServer(t *testing.T, uuid string) (addr string, hits *atomic.Int64) {
	t.Helper()
	srvPort := mustFree(t)
	stop, err := vless.StartRaw(mustServer(t, map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": srvPort, "protocol": "vless",
			"settings": map[string]any{
				"decryption": "none",
				"clients":    []any{map[string]any{"id": uuid}},
			},
		}},
		"outbounds": []any{testFreedom},
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var counter atomic.Int64
	backend := net.JoinHostPort("127.0.0.1", itoa(srvPort))
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			counter.Add(1)
			go func(src net.Conn) {
				defer src.Close()
				dst, err := net.DialTimeout("tcp", backend, 5*time.Second)
				if err != nil {
					return
				}
				defer dst.Close()
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(dst, src); done <- struct{}{} }()
				go func() { _, _ = io.Copy(src, dst); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()
	return ln.Addr().String(), &counter
}

func dialSOCKS5Auth(proxyAddr, user, pass, dstHost string, dstPort uint16) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		_ = c.Close()
		return nil, err
	}
	var m [2]byte
	if _, err := io.ReadFull(c, m[:]); err != nil || m[0] != 0x05 || m[1] != 0x02 {
		_ = c.Close()
		return nil, fmt.Errorf("socks5 method reply %v (%v)", m, err)
	}
	auth := append([]byte{0x01, byte(len(user))}, user...)
	auth = append(auth, byte(len(pass)))
	auth = append(auth, pass...)
	if _, err := c.Write(auth); err != nil {
		_ = c.Close()
		return nil, err
	}
	if _, err := io.ReadFull(c, m[:]); err != nil || m[1] != 0x00 {
		_ = c.Close()
		return nil, fmt.Errorf("socks5 auth reply %v (%v)", m, err)
	}
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(dstHost); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		req = append(req, 0x03, byte(len(dstHost)))
		req = append(req, dstHost...)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], dstPort)
	req = append(req, p[:]...)
	if _, err := c.Write(req); err != nil {
		_ = c.Close()
		return nil, err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[1] != 0x00 {
		_ = c.Close()
		return nil, fmt.Errorf("socks5 connect reply %v (%v)", hdr, err)
	}
	var skip int
	switch hdr[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			_ = c.Close()
			return nil, err
		}
		skip = int(l[0]) + 2
	}
	if _, err := io.ReadFull(c, make([]byte, skip)); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

func dialHTTPConnectAuth(proxyAddr, user, pass, dstHost string, dstPort uint16) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	target := net.JoinHostPort(dstHost, fmt.Sprint(dstPort))
	cred := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	_, err = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", target, target, cred)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, "200") {
		_ = c.Close()
		return nil, fmt.Errorf("http connect reply %q (%v)", line, err)
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			_ = c.Close()
			return nil, err
		}
		if l == "\r\n" || l == "\n" {
			break
		}
	}
	return c, nil
}

func freeConsecutivePort(t *testing.T) int {
	t.Helper()
	for p := 24200; p < 32000; p += 2 {
		ln1, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			continue
		}
		ln2, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p+1))
		_ = ln1.Close()
		if err != nil {
			continue
		}
		_ = ln2.Close()
		return p
	}
	t.Fatal("no free consecutive port pair")
	return 0
}

type ruEventRecorder struct {
	mu     sync.Mutex
	events []vless.RUTrafficEvent
}

func (r *ruEventRecorder) record(ev vless.RUTrafficEvent) {
	r.mu.Lock()
	r.events = append(r.events, ev)
	r.mu.Unlock()
}

func (r *ruEventRecorder) take() []vless.RUTrafficEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.events
	r.events = nil
	return out
}

func TestPublishedRUProtectionE2E(t *testing.T) {
	const uuid = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
	vlessAddr, hits := countingVLESSServer(t, uuid)
	targetAddr := httpOrigin(t, "ru-target-ok")
	targetHost, targetPort := splitHostPort(t, targetAddr)

	// Redirect synthetic RU IPs to the local test HTTP origin so RU IP rules
	// can be exercised end-to-end offline.
	restoreDial := vless.RedirectDialForTest(map[string]string{
		"77.88.8.8:80": targetAddr,
		"95.163.1.1:80": targetAddr,
	})
	t.Cleanup(restoreDial)

	httpGetViaConn := func(t *testing.T, conn net.Conn, hostHeader string) string {
		t.Helper()
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", hostHeader); err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		return string(b)
	}

	t.Run("ProtectPublished=true routes RU domains and RU IPs direct and respects exclusions", func(t *testing.T) {
		rec := &ruEventRecorder{}
		pubPort := freeConsecutivePort(t)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		m := vless.NewManager()
		t.Cleanup(m.Close)
		st, err := m.Sync(ctx, []vless.Endpoint{{
			Name:    "aeza",
			Address: vlessAddr,
			Params:  vless.Params{UUID: uuid, Network: "tcp", Security: "none"},
			Inbound: vless.Inbound{Port: pubPort, User: "u", Pass: "p"},
			Routing: vless.Routing{
				Direct:           rubypass.BuiltinDomainsASCII(),
				ExcludeDomains:   []string{"excluded.yastatic.net"},
				ExcludeIPs:       []string{"95.163.1.1"},
				RUProtection:     true,
				ProtectPublished: true,
				OnRUTraffic:      rec.record,
			},
		}})
		if err != nil {
			t.Fatalf("Sync: %v", err)
		}
		s := st["aeza"]

		// 1. yastatic.net on published SOCKS5 bypasses VLESS.
		before := hits.Load()
		c, err := dialSOCKS5Auth(s.Published, "u", "p", targetHost, targetPort)
		if err != nil {
			t.Fatal(err)
		}
		if body := httpGetViaConn(t, c, "yastatic.net"); !strings.Contains(body, "ru-target-ok") {
			t.Fatalf("published socks yastatic.net: %q", body)
		}
		if hits.Load() != before {
			t.Fatalf("yastatic.net on published SOCKS5 went through VLESS server (hits %d -> %d)", before, hits.Load())
		}
		evs := rec.take()
		if len(evs) != 1 || evs[0].Proxy != "aeza" || evs[0].Inbound != "published" || evs[0].Domain != "yastatic.net" || evs[0].ViaProxy || evs[0].Reason != "ru_domain" {
			t.Fatalf("yastatic.net event = %+v", evs)
		}

		// 2. userapi.com on published-http CONNECT bypasses VLESS.
		before = hits.Load()
		c, err = dialHTTPConnectAuth(s.HTTP, "u", "p", targetHost, targetPort)
		if err != nil {
			t.Fatal(err)
		}
		if body := httpGetViaConn(t, c, "userapi.com"); !strings.Contains(body, "ru-target-ok") {
			t.Fatalf("published-http userapi.com: %q", body)
		}
		if hits.Load() != before {
			t.Fatalf("userapi.com on published-http went through VLESS server")
		}
		evs = rec.take()
		if len(evs) != 1 || evs[0].Inbound != "published-http" || evs[0].Domain != "userapi.com" || evs[0].ViaProxy || evs[0].Reason != "ru_domain" {
			t.Fatalf("userapi.com event = %+v", evs)
		}

		// 3. RU IP 77.88.8.8:80 on published SOCKS5 bypasses VLESS.
		before = hits.Load()
		c, err = dialSOCKS5Auth(s.Published, "u", "p", "77.88.8.8", 80)
		if err != nil {
			t.Fatal(err)
		}
		if body := httpGetViaConn(t, c, "cdn.example.org"); !strings.Contains(body, "ru-target-ok") {
			t.Fatalf("published socks RU IP: %q", body)
		}
		if hits.Load() != before {
			t.Fatalf("RU IP 77.88.8.8 on published SOCKS5 went through VLESS server")
		}
		evs = rec.take()
		if len(evs) != 1 || evs[0].Inbound != "published" || evs[0].Dest != "77.88.8.8:80" || evs[0].ViaProxy || evs[0].Reason != "ru_ip" {
			t.Fatalf("RU IP event = %+v", evs)
		}

		// 4. Plain HTTP proxy request to RU IP 77.88.8.8:80 via published-http bypasses VLESS.
		before = hits.Load()
		proxyURL, _ := url.Parse("http://u:p@" + s.HTTP)
		hc := &http.Client{
			Timeout:   10 * time.Second,
			Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		}
		resp, err := hc.Get("http://77.88.8.8:80/")
		if err != nil {
			t.Fatal(err)
		}
		rb, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		hc.CloseIdleConnections()
		if !strings.Contains(string(rb), "ru-target-ok") {
			t.Fatalf("published-http plain HTTP RU IP: %q", rb)
		}
		if hits.Load() != before {
			t.Fatalf("plain HTTP RU IP on published-http went through VLESS server")
		}
		evs = rec.take()
		if len(evs) != 1 || evs[0].Inbound != "published-http" || evs[0].Dest != "77.88.8.8:80" || evs[0].ViaProxy || evs[0].Reason != "ru_ip" {
			t.Fatalf("plain HTTP RU IP event = %+v", evs)
		}

		// 5. Excluded domain (excluded.yastatic.net) goes through VLESS and fires excluded event.
		before = hits.Load()
		c, err = dialSOCKS5Auth(s.Published, "u", "p", targetHost, targetPort)
		if err != nil {
			t.Fatal(err)
		}
		if body := httpGetViaConn(t, c, "excluded.yastatic.net"); !strings.Contains(body, "ru-target-ok") {
			t.Fatalf("excluded domain: %q", body)
		}
		if hits.Load() <= before {
			t.Fatalf("excluded domain did NOT go through VLESS server")
		}
		evs = rec.take()
		if len(evs) != 1 || evs[0].Inbound != "published" || evs[0].Domain != "excluded.yastatic.net" || !evs[0].ViaProxy || evs[0].Reason != "excluded" {
			t.Fatalf("excluded domain event = %+v", evs)
		}

		// 6. Excluded IP (95.163.1.1:80) goes through VLESS, overriding RU IP rule.
		before = hits.Load()
		c, err = dialSOCKS5Auth(s.Published, "u", "p", "95.163.1.1", 80)
		if err != nil {
			t.Fatal(err)
		}
		if body := httpGetViaConn(t, c, "example.com"); !strings.Contains(body, "ru-target-ok") {
			t.Fatalf("excluded IP: %q", body)
		}
		if hits.Load() <= before {
			t.Fatalf("excluded IP did NOT go through VLESS server")
		}
		evs = rec.take()
		if len(evs) != 1 || evs[0].Dest != "95.163.1.1:80" || !evs[0].ViaProxy || evs[0].Reason != "excluded" {
			t.Fatalf("excluded IP event = %+v", evs)
		}

		// 7. Non-RU domain goes through VLESS and emits no OnRUTraffic event.
		before = hits.Load()
		c, err = dialSOCKS5Auth(s.Published, "u", "p", targetHost, targetPort)
		if err != nil {
			t.Fatal(err)
		}
		if body := httpGetViaConn(t, c, "example.com"); !strings.Contains(body, "ru-target-ok") {
			t.Fatalf("non-RU domain: %q", body)
		}
		if hits.Load() <= before {
			t.Fatalf("non-RU domain did NOT go through VLESS server")
		}
		if evs := rec.take(); len(evs) != 0 {
			t.Fatalf("unexpected OnRUTraffic events for non-RU traffic: %+v", evs)
		}
	})

	t.Run("ProtectPublished=false sends published RU traffic via VLESS and fires published_unprotected", func(t *testing.T) {
		rec := &ruEventRecorder{}
		pubPort := freeConsecutivePort(t)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		br, err := vless.ListenWith(ctx, vlessAddr, vless.Params{UUID: uuid, Network: "tcp", Security: "none"},
			vless.Inbound{Port: pubPort, User: "u", Pass: "p"},
			vless.Routing{
				ProxyName:        "srv",
				Direct:           rubypass.BuiltinDomainsASCII(),
				RUProtection:     true,
				ProtectPublished: false,
				OnRUTraffic:      rec.record,
			})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(br.Close)

		// Published SOCKS5 -> RU domain goes via VLESS!
		before := hits.Load()
		c, err := dialSOCKS5Auth(br.Published, "u", "p", targetHost, targetPort)
		if err != nil {
			t.Fatal(err)
		}
		if body := httpGetViaConn(t, c, "yastatic.net"); !strings.Contains(body, "ru-target-ok") {
			t.Fatalf("unprotected published socks: %q", body)
		}
		if hits.Load() <= before {
			t.Fatalf("ProtectPublished=false did not send published traffic through VLESS")
		}
		evs := rec.take()
		if len(evs) != 1 || evs[0].Proxy != "srv" || evs[0].Inbound != "published" || evs[0].Domain != "yastatic.net" || !evs[0].ViaProxy || evs[0].Reason != "published_unprotected" {
			t.Fatalf("unprotected published domain event = %+v", evs)
		}

		// Published HTTP -> RU IP goes via VLESS!
		before = hits.Load()
		c, err = dialHTTPConnectAuth(br.HTTP, "u", "p", "77.88.8.8", 80)
		if err != nil {
			t.Fatal(err)
		}
		if body := httpGetViaConn(t, c, "cdn.example.org"); !strings.Contains(body, "ru-target-ok") {
			t.Fatalf("unprotected published-http RU IP: %q", body)
		}
		if hits.Load() <= before {
			t.Fatalf("ProtectPublished=false did not send published-http RU IP through VLESS")
		}
		evs = rec.take()
		if len(evs) != 1 || evs[0].Inbound != "published-http" || evs[0].Dest != "77.88.8.8:80" || !evs[0].ViaProxy || evs[0].Reason != "published_unprotected" {
			t.Fatalf("unprotected published-http IP event = %+v", evs)
		}

		// Ashgate in-process DialTCP still protects RU domains and exposes Domain().
		before = hits.Load()
		ic, err := vless.DialTCP(br.Addr, targetHost, targetPort)
		if err != nil {
			t.Fatal(err)
		}
		if body := httpGetViaConn(t, ic, "yastatic.net"); !strings.Contains(body, "ru-target-ok") {
			t.Fatalf("inproc yastatic.net: %q", body)
		}
		if hits.Load() != before {
			t.Fatalf("inproc ashgate yastatic.net went through VLESS")
		}
		if dc, ok := ic.(interface{ Direct() bool }); !ok || !dc.Direct() {
			t.Fatalf("inproc Direct() = %v", ok && dc.Direct())
		}
		if dm, ok := ic.(interface{ Domain() string }); !ok || dm.Domain() != "yastatic.net" {
			t.Fatalf("inproc Domain() = %q", dm.Domain())
		}
		evs = rec.take()
		if len(evs) != 1 || evs[0].Inbound != "ashgate" || evs[0].Domain != "yastatic.net" || evs[0].ViaProxy || evs[0].Reason != "ru_domain" {
			t.Fatalf("ashgate inproc event = %+v", evs)
		}
	})

	t.Run("RUProtection=false sends RU traffic via VLESS and fires protection_disabled", func(t *testing.T) {
		rec := &ruEventRecorder{}
		pubPort := freeConsecutivePort(t)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		br, err := vless.ListenWith(ctx, vlessAddr, vless.Params{UUID: uuid, Network: "tcp", Security: "none"},
			vless.Inbound{Port: pubPort, User: "u", Pass: "p"},
			vless.Routing{
				RUProtection:     false,
				ProtectPublished: true,
				OnRUTraffic:      rec.record,
			})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(br.Close)

		// Domain leak on published SOCKS5.
		before := hits.Load()
		c, err := dialSOCKS5Auth(br.Published, "u", "p", targetHost, targetPort)
		if err != nil {
			t.Fatal(err)
		}
		if body := httpGetViaConn(t, c, "userapi.com"); !strings.Contains(body, "ru-target-ok") {
			t.Fatalf("protection disabled domain: %q", body)
		}
		if hits.Load() <= before {
			t.Fatalf("RUProtection=false did not send traffic through VLESS")
		}
		evs := rec.take()
		if len(evs) != 1 || evs[0].Inbound != "published" || evs[0].Domain != "userapi.com" || !evs[0].ViaProxy || evs[0].Reason != "protection_disabled" {
			t.Fatalf("protection disabled domain event = %+v", evs)
		}

		// RU IP leak on published SOCKS5.
		before = hits.Load()
		c, err = dialSOCKS5Auth(br.Published, "u", "p", "77.88.8.8", 80)
		if err != nil {
			t.Fatal(err)
		}
		if body := httpGetViaConn(t, c, "cdn.example.org"); !strings.Contains(body, "ru-target-ok") {
			t.Fatalf("protection disabled IP: %q", body)
		}
		if hits.Load() <= before {
			t.Fatalf("RUProtection=false did not send RU IP through VLESS")
		}
		evs = rec.take()
		if len(evs) != 1 || evs[0].Inbound != "published" || evs[0].Dest != "77.88.8.8:80" || !evs[0].ViaProxy || evs[0].Reason != "protection_disabled" {
			t.Fatalf("protection disabled IP event = %+v", evs)
		}
	})
}

func TestDNSExclusionPriorityE2E(t *testing.T) {
	if _, err := net.LookupHost("example.com"); err != nil {
		t.Skip("no system DNS here:", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	params := vless.Params{UUID: "ffffffff-ffff-4fff-8fff-ffffffffffff", Network: "tcp", Security: "none"}
	br, err := vless.ListenWith(ctx, deadServer(t), params, vless.Inbound{}, vless.Routing{
		Direct:         []string{"example.com"},
		ExcludeDomains: []string{"sub.example.com"},
		DNS:            []string{"https://1.1.1.1/dns-query"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(br.Close)

	ask := func(name string, id uint16) (answers int, replied bool) {
		us, err := vless.DialUDP(br.Addr)
		if err != nil {
			t.Fatal(err)
		}
		defer us.Close()
		if err := us.Send(ctx, &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 53}, dnsQuery(id, name)); err != nil {
			t.Fatal(err)
		}
		got := make(chan []byte, 1)
		go func() {
			_, b, err := us.Recv(ctx)
			if err == nil {
				got <- b
			}
		}()
		select {
		case b := <-got:
			return int(b[6])<<8 | int(b[7]), true
		case <-time.After(4 * time.Second):
			return 0, false
		}
	}

	// Direct domain resolves via system DNS.
	if n, ok := ask("example.com", 0x1111); !ok || n == 0 {
		t.Fatalf("Direct domain: replied=%v answers=%d", ok, n)
	}
	// Excluded subdomain of Direct domain must NOT fall back to system DNS when tunnel is down.
	if n, _ := ask("sub.example.com", 0x2222); n != 0 {
		t.Fatalf("Excluded domain resolved via system DNS with tunnel down (%d answers)", n)
	}
}
