package gui

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"ashgate/internal/config"
)

// heapReq sends one request through the real Handler, so the token, loopback
// Host and same-origin checks run exactly as in the app.
func heapReq(c *controller, method, target string, withToken bool) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	req.Host = "127.0.0.1:5000"
	if method == http.MethodPost {
		// Handler rejects a POST without a JSON content type with 415 before
		// the route sees it; the method check under test is below that.
		req.Header.Set("Content-Type", "application/json")
	}
	if withToken {
		req.Header.Set(tokenHeader, c.token)
	}
	rr := httptest.NewRecorder()
	c.Handler().ServeHTTP(rr, req)
	return rr
}

func newHeapTestController(t *testing.T) *controller {
	t.Helper()
	c := newController(filepath.Join(t.TempDir(), "config.json"), config.Default(), nil, hooks{})
	t.Cleanup(c.shutdown)
	return c
}

func TestHeapProfileRequiresToken(t *testing.T) {
	t.Setenv("ASHGATE_PPROF", "1")
	c := newHeapTestController(t)
	if rr := heapReq(c, http.MethodGet, "/api/debug/pprof/heap", false); rr.Code != http.StatusForbidden {
		t.Fatalf("no token: %d, want 403", rr.Code)
	}
}

func TestHeapProfileOffByDefault(t *testing.T) {
	c := newHeapTestController(t)
	for _, v := range []string{"", "0"} {
		t.Setenv("ASHGATE_PPROF", v)
		if rr := heapReq(c, http.MethodGet, "/api/debug/pprof/heap", true); rr.Code != http.StatusNotFound {
			t.Fatalf("ASHGATE_PPROF=%q: %d, want 404", v, rr.Code)
		}
	}
}

func TestHeapProfileRejectsPost(t *testing.T) {
	t.Setenv("ASHGATE_PPROF", "1")
	c := newHeapTestController(t)
	if rr := heapReq(c, http.MethodPost, "/api/debug/pprof/heap", true); rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d, want 405", rr.Code)
	}
}

func TestHeapProfileBinary(t *testing.T) {
	t.Setenv("ASHGATE_PPROF", "1")
	c := newHeapTestController(t)
	rr := heapReq(c, http.MethodGet, "/api/debug/pprof/heap?gc=1", true)
	if rr.Code != http.StatusOK {
		t.Fatalf("%d: %s", rr.Code, rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); ct != "application/octet-stream" {
		t.Fatalf("Content-Type = %q", ct)
	}
	body := rr.Body.Bytes()
	if len(body) < 2 || body[0] != 0x1f || body[1] != 0x8b {
		t.Fatalf("not gzip: % x", body[:min(8, len(body))])
	}
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer zr.Close()
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("gunzip: %v", err)
	}
	if len(raw) == 0 {
		t.Fatal("empty pprof payload")
	}
}

func TestHeapProfileText(t *testing.T) {
	t.Setenv("ASHGATE_PPROF", "1")
	c := newHeapTestController(t)
	rr := heapReq(c, http.MethodGet, "/api/debug/pprof/heap?debug=1", true)
	if rr.Code != http.StatusOK {
		t.Fatalf("%d: %s", rr.Code, rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("Content-Type = %q", ct)
	}
	if !strings.Contains(rr.Body.String(), "heap profile:") {
		t.Fatalf("no heap profile text: %.120q", rr.Body.String())
	}
}
