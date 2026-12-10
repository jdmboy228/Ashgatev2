//go:build !race

package vless_test

import (
	"context"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"

	"ashgate/internal/config"
	"ashgate/internal/dialer"
	"ashgate/internal/runtime"
	"ashgate/internal/socks5"
	"ashgate/internal/vless"
)

func mustFreeConsecutivePair(t *testing.T, start int) int {
	t.Helper()
	for p := start; p < start+2000; p += 2 {
		ln1, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", itoa(p)))
		if err != nil {
			continue
		}
		ln2, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", itoa(p+1)))
		if err != nil {
			_ = ln1.Close()
			continue
		}
		_ = ln2.Close()
		_ = ln1.Close()
		return p
	}
	t.Fatal("could not find free consecutive TCP port pair")
	return 0
}

// TestFixedPortCurlDynamic exercises the exact same published SOCKS5/HTTP,
// private loopback auth, UDP ASSOCIATE rejection, and credential-switch
// contract as TestFixedSOCKSCurl, using dynamic free port pairs so it runs
// reliably even on developer machines where 10808/10809 are already in use.
func TestFixedPortCurlDynamic(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Fatal("curl is required")
	}
	const uuid = "33333333-3333-4333-8333-333333333333"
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

	pubPort := mustFreeConsecutivePair(t, 20808)
	pubSOCKS := net.JoinHostPort("127.0.0.1", itoa(pubPort))
	pubHTTP := net.JoinHostPort("127.0.0.1", itoa(pubPort+1))

	origin := httpOrigin(t, "ashgate-fixed-dyn")
	params := vless.Params{UUID: uuid, Network: "tcp", Security: "none"}
	cfg := config.Default()
	cfg.Proxies = []config.Proxy{{
		Name: "aeza", Type: "vless", SOCKSPort: pubPort,
		Address: net.JoinHostPort("127.0.0.1", itoa(srvPort)),
		VLESS:   &params,
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	m := vless.NewManager()
	t.Cleanup(m.Close)
	st, err := runtime.WireVLESS(ctx, m, cfg)
	if err != nil {
		t.Fatalf("bridge: %v\n%s", err, vless.RecentLog(time.Now().Add(-20*time.Second)))
	}
	a := st["aeza"]
	local := cfg.Proxies[0].Local
	if !a.Up || a.Published != pubSOCKS || a.HTTP != pubHTTP || local == a.Published || !strings.HasPrefix(local, "127.0.0.1:") {
		t.Fatalf("local %s status %+v", local, a)
	}
	if a.PubUser == "" || a.PubPass == "" || cfg.Proxies[0].LocalAuthUser == "" || cfg.Proxies[0].LocalAuthUser == a.PubUser {
		t.Fatalf("credentials: %+v private user %q", a, cfg.Proxies[0].LocalAuthUser)
	}
	login := a.PubUser + ":" + a.PubPass + "@"

	body := curlOut(t, "http://"+origin+"/", "--socks5-hostname", login+pubSOCKS)
	if !strings.Contains(body, "ashgate-fixed-dyn") {
		t.Fatalf("socks body %q", body)
	}
	httpBody := curlOut(t, "http://"+origin+"/", "-x", "http://"+login+pubHTTP)
	if !strings.Contains(httpBody, "ashgate-fixed-dyn") {
		t.Fatalf("http body %q", httpBody)
	}
	for _, args := range [][]string{{"--socks5-hostname", pubSOCKS}, {"--socks5-hostname", local}, {"-x", "http://" + pubHTTP}} {
		cmd := exec.Command("curl", append([]string{"-fsS", "--max-time", "8"}, append(args, "http://"+origin+"/")...)...)
		if out, err := cmd.CombinedOutput(); err == nil {
			t.Fatalf("no login accepted via %v: %s", args, out)
		}
	}
	for _, addr := range []string{pubSOCKS, local} {
		user, pass := a.PubUser, a.PubPass
		if addr == local {
			user, pass = cfg.Proxies[0].LocalAuthUser, cfg.Proxies[0].LocalAuthPass
		}
		if as, err := socks5.Associate(ctx, config.Proxy{Address: addr, Username: user, Password: pass}); err == nil {
			_ = as.Close()
			t.Fatalf("UDP ASSOCIATE accepted on %s", addr)
		}
	}

	udpAddr := udpEcho(t)
	assoc, err := dialer.Net{}.DialUDP(ctx, config.Proxy{Type: "vless", Local: local, VLESS: &params})
	if err != nil {
		t.Fatal(err)
	}
	defer assoc.Close()
	dst, err := net.ResolveUDPAddr("udp", udpAddr)
	if err != nil {
		t.Fatal(err)
	}
	if err := assoc.Send(ctx, dst, []byte("udp-ok")); err != nil {
		t.Fatal(err)
	}
	uctx, ucancel := context.WithTimeout(ctx, 8*time.Second)
	defer ucancel()
	_, data, err := assoc.Recv(uctx)
	if err != nil {
		t.Fatalf("udp: %v\n%s", err, vless.RecentLog(time.Now().Add(-20*time.Second)))
	}
	if string(data) != "udp-ok" {
		t.Fatalf("udp echo %q", data)
	}

	authPort := mustFreeConsecutivePair(t, pubPort+10)
	authSOCKS := net.JoinHostPort("127.0.0.1", itoa(authPort))
	cfg.Proxies[0].SOCKSPort = authPort
	cfg.Proxies[0].LocalUser = "dolphin"
	cfg.Proxies[0].LocalPass = "secret"
	st, err = runtime.WireVLESS(ctx, m, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !st["aeza"].Up || st["aeza"].Published != authSOCKS || st["aeza"].PubUser != "" {
		t.Fatalf("%+v %s", st["aeza"], cfg.Proxies[0].Local)
	}
	authed := curlOut(t, "http://"+origin+"/", "--socks5-hostname", "dolphin:secret@"+authSOCKS)
	if !strings.Contains(authed, "ashgate-fixed-dyn") {
		t.Fatalf("auth body %q", authed)
	}
	bad := exec.Command("curl", "-fsS", "--max-time", "8", "--socks5-hostname", "dolphin:wrong@"+authSOCKS, "http://"+origin+"/")
	if err := bad.Run(); err == nil {
		t.Fatal("wrong password was accepted")
	}
}
