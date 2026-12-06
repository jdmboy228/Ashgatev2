package runtime

import (
	"strings"
	"testing"

	"ashgate/internal/config"
)

func boolPtr(v bool) *bool { return &v }

func TestCheckHeadlessSupport(t *testing.T) {
	t.Run("nil config allowed", func(t *testing.T) {
		if err := CheckHeadlessSupport(nil); err != nil {
			t.Fatalf("unexpected error for nil config: %v", err)
		}
	})

	t.Run("static proxies without kill switch allowed", func(t *testing.T) {
		cfg := config.Default()
		cfg.Proxies = []config.Proxy{
			{Name: "s5", Type: "socks5", Address: "127.0.0.1:1080"},
			{Name: "hp", Type: "http", Address: "127.0.0.1:8080"},
			{Name: "vl", Type: "vless", Address: "1.2.3.4:443", Link: "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?type=tcp#test"},
		}
		cfg.Rules = []config.Rule{
			{Enabled: boolPtr(true), Process: "curl.exe", Action: "proxy", Proxy: "s5"},
		}
		if err := CheckHeadlessSupport(cfg); err != nil {
			t.Fatalf("expected static config to be allowed, got: %v", err)
		}
	})

	t.Run("subscription rejected", func(t *testing.T) {
		cfg := config.Default()
		cfg.Proxies = []config.Proxy{
			{
				Name: "sub-1",
				Type: "vless",
				Sub:  &config.Subscription{Sealed: "opaque", Count: 3, Host: "panel.example.com"},
			},
		}
		err := CheckHeadlessSupport(cfg)
		if err == nil {
			t.Fatal("expected subscription config to be rejected")
		}
		if !strings.Contains(err.Error(), "3x-ui") {
			t.Fatalf("error should mention 3x-ui subscription, got: %v", err)
		}
	})

	t.Run("global kill switch rejected", func(t *testing.T) {
		cfg := config.Default()
		cfg.KillSwitch = true
		cfg.Proxies = []config.Proxy{
			{Name: "s5", Type: "socks5", Address: "127.0.0.1:1080"},
		}
		err := CheckHeadlessSupport(cfg)
		if err == nil {
			t.Fatal("expected global kill switch config to be rejected")
		}
		if !strings.Contains(err.Error(), "Kill Switch") {
			t.Fatalf("error should mention Kill Switch, got: %v", err)
		}
	})

	t.Run("per-rule kill switch on enabled proxy rule rejected", func(t *testing.T) {
		cfg := config.Default()
		cfg.Proxies = []config.Proxy{
			{Name: "s5", Type: "socks5", Address: "127.0.0.1:1080"},
		}
		cfg.Rules = []config.Rule{
			{
				Enabled:    boolPtr(true),
				Process:    "firefox.exe",
				Action:     "proxy",
				Proxy:      "s5",
				KillSwitch: boolPtr(true),
			},
		}
		err := CheckHeadlessSupport(cfg)
		if err == nil {
			t.Fatal("expected per-rule kill switch on enabled proxy rule to be rejected")
		}
		if !strings.Contains(err.Error(), "Kill Switch") {
			t.Fatalf("error should mention Kill Switch, got: %v", err)
		}
	})

	t.Run("per-rule kill switch on grouped proxy rule rejected", func(t *testing.T) {
		cfg := config.Default()
		cfg.Proxies = []config.Proxy{
			{Name: "s5", Type: "socks5", Address: "127.0.0.1:1080"},
		}
		cfg.Groups = []config.Group{
			{Name: "Browsers", Enabled: boolPtr(true), Action: "proxy", Proxy: "s5"},
		}
		cfg.Rules = []config.Rule{
			{
				Enabled:    boolPtr(true),
				Process:    "firefox.exe",
				Group:      "Browsers",
				KillSwitch: boolPtr(true),
			},
		}
		if err := CheckHeadlessSupport(cfg); err == nil {
			t.Fatal("expected grouped enabled proxy rule with kill switch to be rejected")
		}
	})

	t.Run("disabled rule with kill switch allowed", func(t *testing.T) {
		cfg := config.Default()
		cfg.Proxies = []config.Proxy{
			{Name: "s5", Type: "socks5", Address: "127.0.0.1:1080"},
		}
		cfg.Rules = []config.Rule{
			{
				Enabled:    boolPtr(false),
				Process:    "firefox.exe",
				Action:     "proxy",
				Proxy:      "s5",
				KillSwitch: boolPtr(true),
			},
		}
		if err := CheckHeadlessSupport(cfg); err != nil {
			t.Fatalf("expected disabled rule with kill switch to be allowed, got: %v", err)
		}
	})

	t.Run("disabled group rule with kill switch allowed", func(t *testing.T) {
		cfg := config.Default()
		cfg.Proxies = []config.Proxy{
			{Name: "s5", Type: "socks5", Address: "127.0.0.1:1080"},
		}
		cfg.Groups = []config.Group{
			{Name: "Browsers", Enabled: boolPtr(false), Action: "proxy", Proxy: "s5"},
		}
		cfg.Rules = []config.Rule{
			{
				Enabled:    boolPtr(true),
				Process:    "firefox.exe",
				Group:      "Browsers",
				KillSwitch: boolPtr(true),
			},
		}
		if err := CheckHeadlessSupport(cfg); err != nil {
			t.Fatalf("expected rule in disabled group with kill switch to be allowed, got: %v", err)
		}
	})
}
