//go:build windows && e2e

package e2e

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"ashgate/e2e/harness"
	"ashgate/internal/config"
	"ashgate/internal/killswitch"
)

// A global target expands into address/port scopes on CONNECT v4/v6,
// unlike an application target that also covers RECV_ACCEPT.
func checkGlobal(t *testing.T, s *harness.Session, proxy string) {
	t.Helper()
	err := harness.Eventually(30*time.Second, 300*time.Millisecond, func() error {
		st, err := s.App.State()
		if err != nil {
			return err
		}
		if !st.Running || st.Config == nil || st.Config.GlobalProxy != proxy || !st.KillSwitch.On || st.KillSwitch.Error != "" {
			return fmt.Errorf("global session %q not ready: %s", proxy, st.KillSwitch.Error)
		}
		w, err := killswitch.InspectWFP()
		if err != nil {
			return err
		}
		if w.HasEffectiveBlocks() || w.HasTransferProvider || !w.SubLayerPersistent {
			return fmt.Errorf("unexpected live WFP state")
		}
		for _, layer := range []string{"ALE_AUTH_CONNECT_V4", "ALE_AUTH_CONNECT_V6"} {
			scopes := map[string]int{}
			for _, f := range w.Filters {
				if f.Layer != layer || !strings.HasPrefix(f.Program, killswitch.GlobalTarget) {
					continue
				}
				if f.StandbyHardBlock && f.Persistent {
					scopes[f.Program] |= 1
				}
				if f.DynamicSoftPermit && f.Dynamic {
					scopes[f.Program] |= 2
				}
			}
			if len(scopes) == 0 {
				return fmt.Errorf("no global filters on %s", layer)
			}
			for scope, pair := range scopes {
				if pair != 3 {
					return fmt.Errorf("incomplete WFP pair %s on %s", scope, layer)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func globalCapture(t *testing.T, s *harness.Session, fn func()) {
	t.Helper()
	c, err := harness.StartCapture(t, s.Env, strings.ReplaceAll(t.Name(), "/", "-"))
	if err != nil {
		t.Fatal(err)
	}
	fn()
	packets, err := c.Stop()
	if err != nil {
		t.Fatal(err)
	}
	testNet := harness.ToTestNet()
	leaks := harness.Filter(packets, func(p harness.Packet) bool {
		return testNet(p) || (p.Dst == "1.1.1.1" || p.Dst == "8.8.8.8") && (p.DstPort == 53 || p.DstPort == 443 || p.DstPort == 853)
	})
	if len(leaks) > 0 {
		t.Errorf("global bypass:%s", harness.Brief(leaks, 10))
	}
}

// Documentation addresses never answer. Observe the actual outbound
// packet to distinguish restored routing from a local refusal.
func checkDirect(t *testing.T, s *harness.Session) {
	t.Helper()
	c, err := harness.StartCapture(t, s.Env, strings.ReplaceAll(t.Name(), "/", "-")+"-direct")
	if err != nil {
		t.Fatal(err)
	}
	harness.RunClient(t, s.Direct, "tcp", "-addr", harness.ControlIP, "-timeout", "3s")
	pkts, err := c.Stop()
	if err != nil {
		t.Fatal(err)
	}
	if len(harness.Filter(pkts, func(p harness.Packet) bool {
		return net.JoinHostPort(p.Dst, fmt.Sprint(p.DstPort)) == harness.ControlIP && p.SYN
	})) == 0 {
		t.Fatal("unruled client did not reach the network card")
	}
}

func TestGlobalProxy(t *testing.T) {
	env := harness.LoadEnv(t)
	harness.EnsureQuit(env.Exe)
	s := harness.NewSession(t, harness.SessionOpts{GlobalProxy: harness.SubName, NoCapture: true})
	globalCapture(t, s, func() {
		if err := s.App.StartCapture(); err != nil {
			t.Fatal(err)
		}
		harness.WaitTunnel(t, s.Direct, 60*time.Second)
	})
	// Direct is outside every app rule. Only the fallback can deliver it.
	get := func(t *testing.T, addr string) {
		t.Helper()
		if r := harness.RunClient(t, s.Direct, "get", "-url", harness.URL(addr), "-n", "1000000"); !r.OK {
			t.Fatal(r)
		}
	}
	t.Run("G01Start", func(t *testing.T) {
		checkGlobal(t, s, harness.SubName)
		globalCapture(t, s, func() { get(t, harness.TargetTCP) })
	})
	t.Run("G05IPv4", func(t *testing.T) {
		globalCapture(t, s, func() {
			get(t, harness.TargetTCP)
			if r := harness.RunClient(t, s.Direct, "udp", "-addr", harness.TargetUDP); !r.OK {
				t.Fatal(r)
			}
		})
	})
	t.Run("G06IPv6", func(t *testing.T) {
		nic, err := harness.MainNIC()
		if err != nil {
			t.Fatal(err)
		}
		undo, err := harness.SetupFakeIPv6(nic)
		if err != nil {
			t.Fatal(err)
		}
		defer undo()
		globalCapture(t, s, func() {
			get(t, harness.TargetV6)
			if r := harness.RunClient(t, s.Direct, "udp", "-addr", harness.TargetV6UDP); !r.OK {
				t.Fatal(r)
			}
		})
	})
	t.Run("G08Modes", func(t *testing.T) {
		globalCapture(t, s, func() {
			switchGlobal(t, s, "", s.Client)
		})
		checkDirect(t, s)
		globalCapture(t, s, func() {
			switchGlobal(t, s, harness.SubName, s.Client)
			get(t, harness.TargetTCP)
		})
	})
	t.Run("G10Recovery", func(t *testing.T) {
		globalCapture(t, s, func() {
			get(t, harness.TargetTCP)
			for _, g := range []*harness.Gate{s.Fx.XHTTP, s.Fx.RAW} {
				g.Set(harness.GateRefuse)
				defer g.Set(harness.GatePass)
			}
			if r := harness.RunClient(t, s.Direct, "get", "-url", harness.URL(harness.TargetTCP), "-n", "1000", "-stall", "5s"); r.OK || r.Error == "" {
				t.Fatalf("expected blocked transfer: %s", r)
			}
			s.Fx.XHTTP.Set(harness.GatePass)
			s.Fx.RAW.Set(harness.GatePass)
			harness.WaitTunnel(t, s.Direct, 60*time.Second)
			checkGlobal(t, s, harness.SubName)
		})
	})
	const httpName = "global-http"
	if err := s.App.UpdateConfig(func(c *config.Config) {
		c.Proxies = append(c.Proxies, config.Proxy{Name: httpName, Type: "http", Address: s.Fx.HTTP.Addr, Username: s.Fx.ProxyUser, Password: s.Fx.ProxyPass})
	}); err != nil {
		t.Fatal(err)
	}
	t.Run("G09ProxyChange", func(t *testing.T) {
		globalCapture(t, s, func() {
			switchGlobal(t, s, httpName, s.Direct)
			// A stale subscription route cannot satisfy this probe.
			s.Fx.XHTTP.Set(harness.GateRefuse)
			defer s.Fx.XHTTP.Set(harness.GatePass)
			s.Fx.RAW.Set(harness.GateRefuse)
			defer s.Fx.RAW.Set(harness.GatePass)
			get(t, harness.TargetTCP)
			s.Fx.XHTTP.Set(harness.GatePass)
			s.Fx.RAW.Set(harness.GatePass)
			switchGlobal(t, s, harness.SubName, s.Direct)
		})
	})
	if err := s.App.UpdateConfig(func(c *config.Config) { c.GlobalProxy = httpName }); err != nil {
		t.Fatal(err)
	}
	checkGlobal(t, s, httpName)
	for _, tc := range []struct {
		name, server string
		tcp          bool
	}{{"G02DNSUDP", "1.1.1.1:53", false}, {"G03DNSTCP", "8.8.8.8:53", true}} {
		t.Run(tc.name, func(t *testing.T) {
			globalCapture(t, s, func() {
				args := []string{"dns", "-server", tc.server, "-name", harness.RandHex(8) + ".example.com"}
				if tc.tcp {
					args = append(args, "-tcp")
				}
				if r := harness.RunClient(t, s.Direct, args...); !r.OK || r.Answer != "rcode=0 answers=0" {
					t.Fatalf("expected HTTP fixture DNS response: %s", r)
				}
			})
		})
	}
	t.Run("G04EncryptedDNS", func(t *testing.T) { globalCapture(t, s, func() { encryptedDNS(t, s) }) })
	t.Run("G07UnsupportedUDP", func(t *testing.T) {
		globalCapture(t, s, func() {
			get(t, harness.TargetTCP)
			for _, dst := range []string{harness.TargetUDP, harness.TargetQUIC} {
				if r := harness.RunClient(t, s.Direct, "udp", "-addr", dst, "-timeout", "3s"); r.Sent == 0 || r.OK || r.Error == "" {
					t.Fatalf("UDP via TCP-only proxy %s: %s", dst, r)
				}
			}
		})
	})
	t.Run("G12Stop", func(t *testing.T) {
		get(t, harness.TargetTCP)
		if err := s.App.StopCapture(); err != nil {
			t.Fatal(err)
		}
		// App rules stay protected after Stop. Only the global scope goes away.
		if err := waitKillRules(s.Client, 20*time.Second); err != nil {
			t.Fatal(err)
		}
		w, err := killswitch.InspectWFP()
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range w.Filters {
			if strings.HasPrefix(f.Program, killswitch.GlobalTarget) {
				t.Fatalf("residual global filter %d", f.FilterID)
			}
		}
		if err := harness.Eventually(20*time.Second, time.Second, func() error {
			r := harness.RunClient(t, s.Direct, "tcp", "-addr", "1.1.1.1:443", "-timeout", "4s")
			if !r.OK {
				return fmt.Errorf("no connectivity after stop: %s", r)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		checkDirect(t, s)
	})
}

func switchGlobal(t *testing.T, s *harness.Session, proxy, client string) {
	t.Helper()
	traffic := harness.StartTraffic(t, client, 200*time.Millisecond)
	defer func() {
		for _, r := range traffic.Stop() {
			if !r.OK {
				t.Errorf("interrupted during switch to %q: %s", proxy, r.Error)
			}
		}
	}()
	if err := harness.Eventually(10*time.Second, 100*time.Millisecond, func() error {
		if _, ok := traffic.FirstOK(time.Time{}); !ok {
			return fmt.Errorf("no successful pre-switch request")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.App.UpdateConfig(func(c *config.Config) { c.GlobalProxy = proxy }); err != nil {
		t.Fatal(err)
	}
	if proxy != "" {
		checkGlobal(t, s, proxy)
	} else if _, err := waitArmedKillRules([]string{s.Client}, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	harness.WaitTunnel(t, client, 60*time.Second)
}

// Run separately in the isolated adapter-change job.
func TestGlobalG11NetworkChange(t *testing.T) {
	testNetworkChange(t, harness.SessionOpts{GlobalProxy: harness.SubName})
}
