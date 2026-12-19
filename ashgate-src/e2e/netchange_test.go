//go:build windows && e2e

package e2e

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"ashgate/e2e/harness"
)

// TestNetworkChange is the netchange job: the runner's network card goes
// down and up while capture runs. It is its own job because the runner can
// lose its connection to GitHub while the card is off.
func TestNetworkChange(t *testing.T) {
	testNetworkChange(t, harness.SessionOpts{})
}

func testNetworkChange(t *testing.T, opts harness.SessionOpts) {
	t.Helper()
	env := harness.LoadEnv(t)
	harness.EnsureQuit(env.Exe)
	s := harness.NewSession(t, opts)
	client := s.Client
	if opts.GlobalProxy != "" {
		client = s.Direct
	}
	a := s.App
	nic, err := harness.MainNIC()
	if err != nil {
		t.Fatal(err)
	}
	if r := harness.RunClient(t, client, "get", "-url", harness.URL(harness.TargetTCP), "-n", "1000000"); !r.OK {
		t.Fatalf("before the change: %s", r)
	}
	// Safety net: a SYSTEM task turns the card back on after 20 s even if
	// this process or the runner's session is gone.
	task := "ashgate-e2e-nic"
	tr := fmt.Sprintf("powershell -NoProfile -Command Start-Sleep 20; Get-NetAdapter -InterfaceIndex %d | Enable-NetAdapter -Confirm:$false", nic.Index)
	if out, err := harness.Run("schtasks", "/Create", "/TN", task, "/SC", "ONCE", "/ST", "23:59", "/RU", "SYSTEM", "/TR", tr, "/F"); err != nil {
		t.Fatalf("safety task: %v: %s", err, out)
	}
	defer func() {
		if out, err := harness.Run("schtasks", "/Delete", "/TN", task, "/F"); err != nil {
			t.Errorf("delete safety task: %v: %s", err, out)
		}
	}()

	c, err := harness.StartCapture(t, env, "adapter-flap")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := harness.Run("schtasks", "/Run", "/TN", task); err != nil {
		t.Fatalf("safety task run: %v: %s", err, out)
	}
	setEnabled := func(action string) error {
		_, err := harness.PS(fmt.Sprintf(`Get-NetAdapter -InterfaceIndex %d -ErrorAction Stop | %s-NetAdapter -Confirm:$false -ErrorAction Stop`, nic.Index, action))
		return err
	}
	checkStatus := func(want string) error {
		out, err := harness.PS(fmt.Sprintf(`(Get-NetAdapter -InterfaceIndex %d -ErrorAction Stop).Status`, nic.Index))
		if err != nil {
			return err
		}
		if !strings.EqualFold(strings.TrimSpace(out), want) {
			return fmt.Errorf("adapter %s, want %s", out, want)
		}
		return nil
	}
	restored := false
	defer func() {
		if !restored {
			if err := setEnabled("Enable"); err != nil {
				t.Errorf("restore adapter: %v", err)
			}
		}
	}()
	if err := setEnabled("Disable"); err != nil {
		t.Fatalf("disable adapter: %v", err)
	}
	if err := harness.Eventually(8*time.Second, time.Second, func() error { return checkStatus("Disabled") }); err != nil {
		t.Fatal(err)
	}
	downAt := time.Now()
	// The fixture runs on loopback, so disconnect its upstreams too. A TCP
	// handshake with a local redirector alone cannot prove connectivity.
	s.Fx.XHTTP.Set(harness.GateRefuse)
	s.Fx.RAW.Set(harness.GateRefuse)
	during := harness.RunClient(t, client, "get", "-url", harness.URL(harness.TargetTCP), "-n", "1000", "-request-timeout", "3s")
	if err := checkStatus("Disabled"); err != nil {
		t.Fatalf("during request: %v", err)
	}
	if during.OK || during.Error == "" {
		t.Errorf("expected a failed request while offline: %s", during)
	}
	time.Sleep(7 * time.Second)
	if err := setEnabled("Enable"); err != nil {
		t.Fatalf("enable adapter: %v", err)
	}
	if err := harness.Eventually(60*time.Second, time.Second, func() error { return checkStatus("Up") }); err != nil {
		t.Fatalf("adapter did not come back: %v", err)
	}
	restored = true
	s.Fx.XHTTP.Set(harness.GatePass)
	s.Fx.RAW.Set(harness.GatePass)
	upAt := time.Now()
	t.Logf("card off for %s; proxied attempt while off: %s", upAt.Sub(downAt).Round(time.Second), during)
	err = harness.Eventually(60*time.Second, 2*time.Second, func() error {
		if r := harness.RunClient(t, client, "get", "-url", harness.URL(harness.TargetTCP), "-n", "1000000", "-stall", "8s"); !r.OK {
			return errors.New(r.Error)
		}
		return nil
	})
	pkts, stopErr := c.Stop()
	if stopErr != nil {
		t.Fatalf("pktmon: %v", stopErr)
	}
	if err != nil {
		t.Errorf("proxied app did not recover within 60 s of the card coming back: %v", err)
	} else {
		env.Metric("netchange.recover_seconds", time.Since(upAt).Seconds(), "s", "lower")
	}
	if !a.MustState().Running {
		t.Errorf("capture stopped after the card went down and up")
	}
	if leak := harness.Filter(pkts, harness.ToTestNet()); len(leak) > 0 {
		t.Errorf("leak around the network change:%s", harness.Brief(leak, 10))
	}
}
