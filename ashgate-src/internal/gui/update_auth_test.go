package gui

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"ashgate/internal/config"
)

var updateMutationEndpoints = []string{
	"/api/update/download",
	"/api/update/status",
	"/api/update/cancel",
	"/api/update/apply",
}

func TestUpdateEndpointsForbiddenForTestToken(t *testing.T) {
	cfg := config.Default()
	cfg.AllowLocalTests = true

	c := newController(filepath.Join(t.TempDir(), "config.json"), cfg, nil, hooks{})
	defer c.shutdown()
	h := c.Handler()

	doReq := func(method, path, tok, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Host = "127.0.0.1:5000"
		if tok != "" {
			req.Header.Set(tokenHeader, tok)
		}
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// Sanity check: the scoped test token is active and accepted on an allowed read-only route.
	if rr := doReq(http.MethodGet, "/api/state", c.testToken, ""); rr.Code != http.StatusOK {
		t.Fatalf("testToken GET /api/state: got %d want 200 (%s)", rr.Code, rr.Body.String())
	}

	for _, path := range updateMutationEndpoints {
		if rr := doReq(http.MethodPost, path, c.token, `{"url":"https://other.invalid/example"}`); rr.Code < 400 || rr.Code == http.StatusForbidden {
			t.Errorf("unexpected parameters accepted on %s: %d", path, rr.Code)
		}
		if testTokenAllowed(http.MethodPost, path) {
			t.Errorf("testTokenAllowed(POST, %q) = true, want false", path)
		}
		if rr := doReq(http.MethodPost, path, c.testToken, `{}`); rr.Code != http.StatusForbidden {
			t.Errorf("testToken POST %s: got %d want 403 (%s)", path, rr.Code, rr.Body.String())
		}
		if rr := doReq(http.MethodPost, path, "", `{}`); rr.Code != http.StatusForbidden {
			t.Errorf("unauthenticated POST %s: got %d want 403 (%s)", path, rr.Code, rr.Body.String())
		}
		if rr := doReq(http.MethodPost, path, "invalid-token", `{}`); rr.Code != http.StatusForbidden {
			t.Errorf("invalid token POST %s: got %d want 403 (%s)", path, rr.Code, rr.Body.String())
		}
	}
}

func TestUpdateEndpointsForbiddenForTestTokenWhenLocalTestsDisabled(t *testing.T) {
	cfg := config.Default()
	cfg.AllowLocalTests = false

	c := newController(filepath.Join(t.TempDir(), "config.json"), cfg, nil, hooks{})
	defer c.shutdown()
	h := c.Handler()

	for _, path := range updateMutationEndpoints {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
		req.Host = "127.0.0.1:5000"
		req.Header.Set(tokenHeader, c.testToken)
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Errorf("testToken (AllowLocalTests=false) POST %s: got %d want 403 (%s)", path, rr.Code, rr.Body.String())
		}
	}
}
