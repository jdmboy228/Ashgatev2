package vless

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTunFailureDuringLoad(t *testing.T) {
	raw := []byte(`{"outbounds":[{"tag":"proxy","protocol":"freedom"}]}`)
	c, err := runWithLoader(raw, true, func(raw []byte, g *ruGuard) (*instance, error) {
		logHook{}.Handle(fakeMsg("[tun] failed to read a packet: bad file descriptor"))
		return loadAndStartWithRU(raw, g)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(c); err != ErrTunDead {
		t.Errorf("startup failure lost: %v", err)
	}
	_ = c.Close()
	failed := errors.New("start failed")
	_, err = runWithLoader(raw, true, func([]byte, *ruGuard) (*instance, error) { return nil, failed })
	if err != failed || activeRUGuard() != nil || currentTracker() != nil {
		t.Fatal("failed start left active state")
	}
}

func TestTunFailureDuringVerify(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		markActiveTunDead()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	oldHost, oldPort := ProbeHost, ProbePort
	defer func() { ProbeHost, ProbePort = oldHost, oldPort }()
	addr := server.Listener.Addr().(*net.TCPAddr)
	ProbeHost, ProbePort = addr.IP.String(), uint16(addr.Port)
	c, err := RunCompact([]byte(`{"outbounds":[{"tag":"proxy","protocol":"freedom"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := Verify(c); err != ErrTunDead {
		t.Fatalf("Verify returned %v", err)
	}
	if err := CheckOnce(c); err != ErrTunDead {
		t.Fatalf("CheckOnce returned %v", err)
	}
	if err := Check(c); err != ErrTunDead {
		t.Fatalf("Check returned %v", err)
	}
}

func TestSpiderPathValidation(t *testing.T) {
	for _, path := range []string{"https://example.org", "//example.org", "/bad\n", "/bad%0d", "/bad%zz", "/" + strings.Repeat("x", 2048)} {
		p := Params{UUID: sampleUUID, Security: "reality", PublicKey: samplePBK, SNI: "example.org", SpiderX: path}
		if err := p.Normalize(); err == nil || !strings.Contains(err.Error(), "spiderX") {
			t.Errorf("unexpected error for %.20q: %v", path, err)
		}
	}
}
