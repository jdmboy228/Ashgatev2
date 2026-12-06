package gui

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"

	"ashgate/internal/logging"
	"ashgate/internal/version"
)

type testAPIInfo struct {
	URL       string `json:"url"`
	Token     string `json:"token"`
	PID       int    `json:"pid"`
	Version   string `json:"version"`
	CreatedAt string `json:"createdAt"`
}

func encodeTestAPIInfo(apiURL, token string, now time.Time) ([]byte, error) {
	info := testAPIInfo{
		URL:       apiURL,
		Token:     token,
		PID:       os.Getpid(),
		Version:   version.Version,
		CreatedAt: now.UTC().Format(time.RFC3339),
	}
	data, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func removeTestAPIFile(path string) (removed bool, err error) {
	if path == "" {
		return false, nil
	}
	err = os.Remove(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

func (c *controller) setLocalAPIURL(apiURL string) {
	if c == nil {
		return
	}
	c.testAPIMu.Lock()
	defer c.testAPIMu.Unlock()
	c.testAPIURL = strings.TrimSpace(apiURL)
	c.syncTestAPILocked(context.Background(), "start")
}

func (c *controller) syncTestAPI(ctx context.Context, reason string) {
	if c == nil {
		return
	}
	c.testAPIMu.Lock()
	defer c.testAPIMu.Unlock()
	c.syncTestAPILocked(ctx, reason)
}

func (c *controller) resolveTestAPIPathLocked() (string, error) {
	if c.testAPIPath != "" {
		return c.testAPIPath, nil
	}
	return defaultTestAPIPath()
}

func (c *controller) syncTestAPILocked(ctx context.Context, reason string) {
	if ctx == nil {
		ctx = context.Background()
	}
	c.mu.Lock()
	allow := c.cfg != nil && c.cfg.AllowLocalTests
	closed := c.closed
	c.mu.Unlock()

	apiURL := c.testAPIURL
	// Avoid touching the user's default %ProgramData%\Ashgate\test-api.json
	// when no HTTP listener or test path override was attached (for example, in
	// unrelated controller unit tests).
	if apiURL == "" && !c.testAPIActive && c.testAPIPath == "" {
		return
	}

	path, err := c.resolveTestAPIPathLocked()
	if err != nil || path == "" {
		return
	}

	if allow && !closed && apiURL != "" {
		data, err := encodeTestAPIInfo(apiURL, c.testToken, time.Now())
		if err != nil {
			logging.Error(ctx, "app", logging.EventTestAPIEnabled, "local test API encode failed", err, "path", path)
			return
		}
		if err := writeTestAPIFile(path, data); err != nil {
			logging.Error(ctx, "app", logging.EventTestAPIEnabled, "local test API write failed", err, "path", path)
			return
		}
		if !c.testAPIActive {
			c.testAPIActive = true
			logging.Info(ctx, "app", logging.EventTestAPIEnabled, "local test API enabled",
				"path", path, "url", apiURL, "pid", os.Getpid())
		}
		return
	}

	if !allow || closed {
		removed, err := removeTestAPIFile(path)
		if err != nil {
			logging.Error(ctx, "app", logging.EventTestAPIDisabled, "local test API remove failed", err,
				"path", path, "reason", reason)
			return
		}
		if c.testAPIActive || (removed && reason != "start") {
			c.testAPIActive = false
			logging.Info(ctx, "app", logging.EventTestAPIDisabled, "local test API disabled",
				"path", path, "reason", reason)
		}
	}
}
