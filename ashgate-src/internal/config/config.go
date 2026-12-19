// Package config loads and stores the Ashgate JSON configuration.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"

	"ashgate/internal/atomicfile"
	"ashgate/internal/rubypass"
	"ashgate/internal/secret"
	"ashgate/internal/vless"
)

// MaskedSecret is the UI placeholder sentinel for redacted secret fields.
// Validate rejects it so the sentinel can never be persisted to config.json.
const MaskedSecret = "••••••••"

// Config is the on-disk configuration.
type Config struct {
	// GlobalProxy is the fallback route. Empty preserves selected-app routing.
	GlobalProxy    string `json:"globalProxy,omitempty"`
	Version        int    `json:"version"`
	Relay          Relay  `json:"relay"`
	DNS            DNS    `json:"dns"`
	BypassPrivate  bool   `json:"bypassPrivate"`
	UDPUnsupported string `json:"udpUnsupported"`
	// KillSwitch keeps proxied applications off the direct network: while
	// capture runs nothing of theirs bypasses the proxy, and while it is
	// stopped Windows Firewall blocks them.
	KillSwitch bool `json:"killSwitch,omitempty"`
	// AllowLocalTests writes %LOCALAPPDATA%\Ashgate\test-api.json with the
	// loopback API address and ephemeral token for local automated tests.
	// Disabled by default and removed when turned off or on exit.
	AllowLocalTests bool    `json:"allowLocalTests,omitempty"`
	Log             Log     `json:"log"`
	UI              UI      `json:"ui,omitempty"`
	Proxies         []Proxy `json:"proxies"`
	Rules           []Rule  `json:"rules"`
	// Groups bundle rules under one switch and one route; see Rule.Group.
	Groups []Group `json:"groups,omitempty"`
	// DirectDomains go direct even when an app's rule sends it through
	// VLESS (Xray domain routing), and resolve with the system resolver.
	// Entries are kept as typed (госуслуги.рф); BypassDomains gives the DNS
	// spelling. Missing in the file means the starter list; an empty list
	// is kept.
	DirectDomains []string `json:"directDomains"`
	// RUProtection sends traffic of Russian IP ranges and domains directly
	// instead of through the tunnel. Missing or true means on.
	RUProtection *bool `json:"ruProtection,omitempty"`
	// RUProtectPublished applies the same protection to the published
	// SOCKS5/HTTP port (socksPort) when RUProtection is on. Missing or true
	// means on.
	RUProtectPublished *bool `json:"ruProtectPublished,omitempty"`
	// RUBypassExclude lists user exclusions (domains, IPs or CIDRs) that keep
	// their traffic on the proxy even when RU protection would send it direct.
	RUBypassExclude []string `json:"ruBypassExclude,omitempty"`
	// Revision counts the one-time upgrades applied to the file. 1 (0.9.3):
	// the zones .ru, .рф and .su, always direct before, became entries of
	// DirectDomains, so deleting them sticks. The window posts it back
	// with the rest of the config.
	Revision int `json:"revision,omitempty"`
	// Extra keeps JSON keys this version does not understand, such as the
	// Dolphin block from 0.4.x. Saving the file must not drop them.
	Extra map[string]json.RawMessage `json:"-"`
}

// UI holds window preferences. Empty fields keep the 0.1.0 meaning.
type UI struct {
	Theme string `json:"theme,omitempty"`
}

// Relay is the local TCP endpoint used as the transparent-proxy target.
type Relay struct {
	TCP4 string `json:"tcp4"`
	TCP6 string `json:"tcp6"`
}

// DNS controls how port-53 traffic of proxied applications is forwarded.
type DNS struct {
	// Mode is "proxy" (send queries to Servers through the rule's proxy)
	// or "original" (send them to the destination the application chose).
	Mode    string   `json:"mode"`
	Servers []string `json:"servers"`
	// SystemResolver decides the lookups of the Windows DNS client
	// (svchost.exe), which resolves for every program that calls
	// getaddrinfo, and DNS packets whose program is unknown. Ashgate cannot
	// tell which program asked, so "tunnel" (also the empty value) sends
	// them through SystemResolverProxy, except bypass names, which go to
	// the provider's DNS unchanged. "direct" leaves them alone.
	// 0.9.1 and older had includeSystemResolver, off by default; it is no
	// longer read.
	SystemResolver string `json:"systemResolver,omitempty"`
	// SystemResolverProxy carries those lookups. Empty picks the proxy of
	// the first enabled proxy rule, VLESS first.
	SystemResolverProxy string `json:"systemResolverProxy"`
	// Bootstrap lists DoH URLs for Ashgate's own lookups (proxy servers,
	// the subscription host), so the provider's DNS never sees them. Each
	// URL names an IP. Empty means public resolvers; tests point it at a
	// fake one on loopback, the only place plain http is allowed.
	Bootstrap []string `json:"bootstrap,omitempty"`
}

// SystemTunnel reports whether system lookups go through a proxy.
func (d DNS) SystemTunnel() bool { return d.SystemResolver != "direct" }

// Log selects the optional JSON-lines connection log and structured log level.
type Log struct {
	File       string            `json:"file,omitempty"`
	Level      string            `json:"level,omitempty"`
	Components map[string]string `json:"components,omitempty"`
}

// Proxy is one upstream proxy.
// Local is the SOCKS address of a running VLESS bridge. It is not saved.
// SOCKSPort, when set on a VLESS proxy, publishes that bridge on
// 127.0.0.1:SOCKSPort for other applications. Zero keeps a random port.
// LocalUser and LocalPass authenticate that published inbound.
type Proxy struct {
	Name      string        `json:"name"`
	Type      string        `json:"type"`
	Address   string        `json:"address"`
	Username  string        `json:"username,omitempty"`
	Password  string        `json:"password,omitempty"`
	Link      string        `json:"link,omitempty"`
	VLESS     *vless.Params `json:"vless,omitempty"`
	SOCKSPort int           `json:"socksPort,omitempty"`
	LocalUser string        `json:"localUser,omitempty"`
	LocalPass string        `json:"localPass,omitempty"`
	Local     string        `json:"-"`
	// LocalAuthUser and LocalAuthPass log in to the bridge's private
	// inbound at Local. They are made up on every start and never saved.
	LocalAuthUser string `json:"-"`
	LocalAuthPass string `json:"-"`
	// Sub, when set, makes this VLESS proxy a failover group fed by a
	// 3x-ui subscription. VLESS and Address then come from the active
	// entry at run time and are empty in the file.
	Sub *Subscription `json:"subscription,omitempty"`
}

// Subscription is the stored state of a 3x-ui subscription. Its URL and
// links are sealed (DPAPI on Windows); the rest is shown in the window.
type Subscription struct {
	Sealed    string    `json:"sealed"`
	Count     int       `json:"count"`
	Host      string    `json:"host,omitempty"` // URL host only, for display
	UpdatedAt time.Time `json:"updatedAt,omitempty"`
	CheckedAt time.Time `json:"checkedAt,omitempty"`
	Error     string    `json:"error,omitempty"`
}

// DefaultDirectDomains is the starter list of domains that go direct: the
// zones .ru, .рф and .su (Russian sites see the real address and get local
// CDN answers), Russian state services, major banks, Yandex, VK and MAX.
var DefaultDirectDomains = []string{
	"ru", "рф", "su",
	"gosuslugi.ru", "nalog.gov.ru",
	"sberbank.ru", "sber.ru", "vtb.ru", "tbank.ru", "tinkoff.ru", "alfabank.ru",
	"gazprombank.ru", "raiffeisen.ru", "sovcombank.ru", "pochtabank.ru", "psbank.ru",
	"rshb.ru", "open.ru", "mkb.ru",
	"yandex.ru", "ya.ru", "vk.com", "max.ru",
}

// DefaultDNSServers carry proxied DNS when dns.servers is empty.
var DefaultDNSServers = []string{"1.1.1.1:53", "8.8.8.8:53"}

// ProxyDNSServers is where proxied queries go: dns.servers, or the defaults
// when "original" mode left it empty (system DNS and VLESS still need one).
func (d DNS) ProxyDNSServers() []string {
	if len(d.Servers) == 0 {
		return append([]string(nil), DefaultDNSServers...)
	}
	return append([]string(nil), d.Servers...)
}

// currentRevision is the newest one-time upgrade; see Config.Revision.
const currentRevision = 1

// russianZones were always direct before 0.9.3; see upgradeDirect.
var russianZones = []string{"ru", "рф", "su"}

// BypassDomains is every name that goes direct: DirectDomains, subdomains
// included, spelled as DNS and Xray see them (рф is xn--p1ai).
func (c *Config) BypassDomains() []string {
	out := make([]string, 0, len(c.DirectDomains))
	for _, d := range c.DirectDomains {
		if a, ok := asciiDomain(d); ok {
			out = append(out, a)
		}
	}
	return out
}

// asciiDomain is d in lower-case ASCII (punycode for other scripts).
func asciiDomain(d string) (string, bool) {
	a, err := idna.Lookup.ToASCII(strings.Trim(d, "."))
	if err != nil || a == "" {
		return "", false
	}
	return strings.ToLower(a), true
}

// RUProtectionEnabled reports whether Russian IP ranges and domains bypass the
// tunnel. A missing flag means on.
func (c *Config) RUProtectionEnabled() bool {
	return c == nil || c.RUProtection == nil || *c.RUProtection
}

// RUProtectPublishedEnabled reports whether RU protection also applies to the
// published SOCKS5/HTTP port. A missing flag means on while RU protection is on.
func (c *Config) RUProtectPublishedEnabled() bool {
	if !c.RUProtectionEnabled() {
		return false
	}
	return c == nil || c.RUProtectPublished == nil || *c.RUProtectPublished
}

// EffectiveBypassDomains is the deduplicated ASCII domain list that goes
// direct: the built-in Russian preset (while RU protection is on), the user's
// DirectDomains, minus exact matches in RUBypassExclude. Suffix excludes such
// as example.ru are left to ExcludedBypassDomains so the engine can check
// them first and let a broader zone (ru) keep bypassing.
func (c *Config) EffectiveBypassDomains() []string {
	var out []string
	seen := make(map[string]bool)
	add := func(d string) {
		if d == "" || seen[d] {
			return
		}
		seen[d] = true
		out = append(out, d)
	}
	if c.RUProtectionEnabled() {
		for _, d := range rubypass.BuiltinDomainsASCII() {
			add(d)
		}
	}
	if c != nil {
		for _, d := range c.BypassDomains() {
			add(d)
		}
	}
	if c != nil {
		excluded := c.ExcludedBypassDomains()
		if len(excluded) > 0 {
			skip := make(map[string]bool, len(excluded))
			for _, d := range excluded {
				skip[d] = true
			}
			kept := out[:0]
			for _, d := range out {
				if !skip[d] {
					kept = append(kept, d)
				}
			}
			out = kept
		}
	}
	return out
}

// ExcludedBypassDomains returns the domain entries of RUBypassExclude in
// lower-case ASCII / punycode.
func (c *Config) ExcludedBypassDomains() []string {
	if c == nil {
		return nil
	}
	domains, _ := rubypass.SplitExcludes(c.RUBypassExclude)
	return domains
}

// ExcludedBypassPrefixes returns the IP and CIDR entries of RUBypassExclude as
// masked prefixes.
func (c *Config) ExcludedBypassPrefixes() []netip.Prefix {
	if c == nil {
		return nil
	}
	_, prefixes := rubypass.SplitExcludes(c.RUBypassExclude)
	return prefixes
}

// upgradeDirect is the 0.9.3 upgrade of a list from an older file: the
// zones that used to be always direct become entries, and xn-- names
// (which the window used to save) read as typed.
func upgradeDirect(list []string) []string {
	out := make([]string, 0, len(list)+len(russianZones))
	seen := map[string]bool{}
	for _, d := range list {
		if u, err := idna.Lookup.ToUnicode(d); err == nil && strings.Contains(d, "xn--") {
			d = u
		}
		if a, ok := asciiDomain(d); ok {
			if seen[a] {
				continue
			}
			seen[a] = true
		}
		out = append(out, d)
	}
	var zones []string
	for _, z := range russianZones {
		if a, _ := asciiDomain(z); !seen[a] {
			zones = append(zones, z)
		}
	}
	return append(zones, out...)
}

// Rule maps one application to a proxy, a direct connection, or a drop.
type Rule struct {
	Enabled *bool  `json:"enabled,omitempty"`
	Name    string `json:"name,omitempty"`
	Process string `json:"process"`
	Action  string `json:"action"`
	Proxy   string `json:"proxy,omitempty"`
	// Children, when not false, applies the rule to processes the
	// application starts, at any depth. A missing flag means true.
	Children *bool `json:"children,omitempty"`
	// KillSwitch overrides Config.KillSwitch for this rule; nil follows it.
	KillSwitch *bool `json:"killSwitch,omitempty"`
	// TCPOnly drops the application's UDP instead of proxying it, so
	// QUIC and similar fall back to TCP through the proxy.
	TCPOnly bool `json:"tcpOnly,omitempty"`
	// Group names the group this rule belongs to. The group's switch and
	// route (action and proxy) apply to all its rules.
	Group string `json:"group,omitempty"`
	// Companions are extra executables, paths, or glob masks attached to the
	// same application rule (for example, a service-started VM process outside
	// the app's process tree and install folder).
	Companions []string `json:"companions,omitempty"`
	// ExcludeCompanions are executables, paths, or glob masks that must not be
	// picked up as companions of this rule by its install folder.
	ExcludeCompanions []string `json:"exclude_companions,omitempty"`
}

// Group is a named set of rules with one switch and one route.
type Group struct {
	Name      string `json:"name"`
	Enabled   *bool  `json:"enabled,omitempty"`
	Action    string `json:"action"`
	Proxy     string `json:"proxy,omitempty"`
	Collapsed bool   `json:"collapsed,omitempty"`
}

// IsEnabled reports whether the group is on. A missing flag means on.
func (g Group) IsEnabled() bool { return g.Enabled == nil || *g.Enabled }

// EffectiveRules returns the rules as the engine applies them: a grouped
// rule takes its group's switch and route, and every rule's KillSwitch is
// set (rule override or the global default). The slice keeps the configured
// order because rules.Decision.RuleIndex indexes it; matching itself is by
// specificity and does not depend on that order.
func (c *Config) EffectiveRules() []Rule {
	groups := make(map[string]Group, len(c.Groups))
	for _, g := range c.Groups {
		groups[g.Name] = g
	}
	out := make([]Rule, len(c.Rules))
	for i, r := range c.Rules {
		if g, ok := groups[r.Group]; ok && r.Group != "" {
			on := r.IsEnabled() && g.IsEnabled()
			r.Enabled = &on
			r.Action, r.Proxy = g.Action, g.Proxy
		}
		ks := c.KillSwitch
		if r.KillSwitch != nil {
			ks = *r.KillSwitch
		}
		r.KillSwitch = &ks
		r.Companions = cloneStrings(r.Companions)
		r.ExcludeCompanions = cloneStrings(r.ExcludeCompanions)
		out[i] = r
	}
	return out
}

// RuleKillSwitch reports the kill switch in effect for r.
func (r Rule) RuleKillSwitch() bool { return r.KillSwitch != nil && *r.KillSwitch }

// IsEnabled reports whether the rule is active. A missing flag means enabled.
func (r Rule) IsEnabled() bool {
	return r.Enabled == nil || *r.Enabled
}

// CoversChildren reports whether child processes inherit the rule.
func (r Rule) CoversChildren() bool {
	return r.Children == nil || *r.Children
}

// Default returns a config with the built-in defaults and no rules.
func Default() *Config {
	cfg := &Config{}
	cfg.ApplyDefaults()
	return cfg
}

// ApplyDefaults fills zero-valued fields. Explicit values are kept.
func (c *Config) ApplyDefaults() {
	if c.Version == 0 {
		c.Version = 1
	}
	if c.Relay.TCP4 == "" {
		c.Relay.TCP4 = "127.0.0.1:34010"
	}
	if c.Relay.TCP6 == "" {
		c.Relay.TCP6 = "[::1]:34010"
	}
	if c.DNS.Mode == "" {
		c.DNS.Mode = "proxy"
	}
	if c.DNS.Mode == "proxy" && len(c.DNS.Servers) == 0 {
		c.DNS.Servers = append([]string(nil), DefaultDNSServers...)
	}
	if c.UDPUnsupported == "" {
		c.UDPUnsupported = "block"
	}
	if c.Log.Level == "" {
		c.Log.Level = "info"
	}
	if c.UI.Theme == "light" {
		c.UI.Theme = "dark"
	}
	if c.Proxies == nil {
		c.Proxies = []Proxy{}
	}
	if c.Rules == nil {
		c.Rules = []Rule{}
	}
	if c.DirectDomains == nil {
		c.DirectDomains = append([]string(nil), DefaultDirectDomains...)
	} else if c.Revision < 1 {
		c.DirectDomains = upgradeDirect(c.DirectDomains)
	}
	if c.Revision < currentRevision {
		c.Revision = currentRevision
	}
	if c.DNS.SystemResolverProxy != "" {
		// A deleted proxy left behind (0.9.1 kept the name while the
		// switch was off) means the automatic choice, not a broken file.
		if _, ok := c.ProxyByName(c.DNS.SystemResolverProxy); !ok {
			c.DNS.SystemResolverProxy = ""
		}
	}
	for i := range c.Rules {
		if c.Rules[i].Enabled == nil {
			v := true
			c.Rules[i].Enabled = &v
		}
	}
}

// Validate checks the config after defaults have been applied.
func (c *Config) Validate() error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported config version %d", c.Version)
	}
	if err := loopbackRelay(c.Relay.TCP4, false); err != nil {
		return fmt.Errorf("relay.tcp4: %w", err)
	}
	if err := loopbackRelay(c.Relay.TCP6, true); err != nil {
		return fmt.Errorf("relay.tcp6: %w", err)
	}
	switch c.DNS.Mode {
	case "proxy", "original":
	default:
		return fmt.Errorf("dns.mode must be proxy or original, got %q", c.DNS.Mode)
	}
	if c.DNS.Mode == "proxy" && len(c.DNS.Servers) == 0 {
		return errors.New("dns.servers is required when dns.mode is proxy")
	}
	for _, s := range c.DNS.Servers {
		if _, _, err := splitAddr(s); err != nil {
			return fmt.Errorf("dns server %q: %w", s, err)
		}
	}
	switch c.UDPUnsupported {
	case "block", "direct":
	default:
		return fmt.Errorf("udpUnsupported must be block or direct, got %q", c.UDPUnsupported)
	}
	if err := validateLogFile(c.Log.File); err != nil {
		return fmt.Errorf("log.file: %w", err)
	}
	switch strings.ToLower(c.Log.Level) {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("log.level must be debug, info, warn or error, got %q", c.Log.Level)
	}
	for comp, lvl := range c.Log.Components {
		if strings.TrimSpace(comp) == "" {
			return errors.New("log.components: empty component name")
		}
		switch strings.ToLower(strings.TrimSpace(lvl)) {
		case "debug", "info", "warn", "error":
		default:
			return fmt.Errorf("log.components[%q]: invalid level %q", comp, lvl)
		}
	}
	switch c.UI.Theme {
	case "", "dark", "light":
	default:
		return fmt.Errorf("ui.theme must be dark or light, got %q", c.UI.Theme)
	}

	names := make(map[string]struct{}, len(c.Proxies))
	for i, p := range c.Proxies {
		if !validName(p.Name) {
			return fmt.Errorf("proxies[%d]: invalid name %q", i, p.Name)
		}
		if _, ok := names[p.Name]; ok {
			return fmt.Errorf("proxies[%d]: duplicate name %q", i, p.Name)
		}
		names[p.Name] = struct{}{}
		if hasMaskedSecret(&c.Proxies[i]) {
			return fmt.Errorf("proxies[%d]: masked secret placeholder cannot be saved", i)
		}
		switch c.Proxies[i].Type {
		case "socks5", "http", "vless":
		default:
			return fmt.Errorf("proxies[%d]: type must be socks5, http or vless, got %q", i, c.Proxies[i].Type)
		}
		if p.Sub != nil {
			if p.Type != "vless" || p.Sub.Sealed == "" {
				return fmt.Errorf("proxies[%d]: subscription must be a vless proxy with stored links", i)
			}
			if p.VLESS == nil {
				// The file form: servers come from the subscription.
				continue
			}
		}
		if c.Proxies[i].Type == "vless" {
			if err := c.Proxies[i].Prepare(); err != nil {
				return fmt.Errorf("proxies[%d]: %w", i, err)
			}
		}
		if _, _, err := splitAddr(c.Proxies[i].Address); err != nil {
			return fmt.Errorf("proxies[%d] address: %w", i, err)
		}
		if len(p.Username) > 255 || len(p.Password) > 255 {
			return fmt.Errorf("proxies[%d]: username and password must be at most 255 bytes", i)
		}
	}
	if err := validateLocalPorts(c); err != nil {
		return err
	}
	for i, d := range c.DirectDomains {
		if !validDomain(d) {
			return fmt.Errorf("directDomains[%d]: invalid domain %q", i, d)
		}
	}
	for i, e := range c.RUBypassExclude {
		s := strings.TrimSpace(e)
		if validDomain(e) {
			continue
		}
		if _, err := netip.ParseAddr(s); err == nil {
			continue
		}
		if _, err := netip.ParsePrefix(s); err == nil {
			continue
		}
		return fmt.Errorf("ruBypassExclude[%d]: invalid domain, IP or CIDR %q", i, e)
	}

	switch c.DNS.SystemResolver {
	case "", "tunnel", "direct":
	default:
		return fmt.Errorf("dns.systemResolver must be tunnel or direct, got %q", c.DNS.SystemResolver)
	}
	if c.GlobalProxy != "" {
		if _, ok := names[c.GlobalProxy]; !ok {
			return fmt.Errorf("Прокси для всего компьютера %q не найден", c.GlobalProxy)
		}
	}
	if c.DNS.SystemResolverProxy != "" {
		if _, ok := names[c.DNS.SystemResolverProxy]; !ok {
			return fmt.Errorf("dns.systemResolverProxy %q is not a configured proxy", c.DNS.SystemResolverProxy)
		}
	}
	for i, u := range c.DNS.Bootstrap {
		if err := checkBootstrap(u); err != nil {
			return fmt.Errorf("dns.bootstrap[%d]: %w", i, err)
		}
	}

	groups := map[string]bool{}
	for i, g := range c.Groups {
		name := strings.TrimSpace(g.Name)
		if name == "" || len(name) > 64 || name != g.Name {
			return fmt.Errorf("groups[%d]: invalid name %q", i, g.Name)
		}
		if groups[name] {
			return fmt.Errorf("groups[%d]: duplicate group %q", i, name)
		}
		groups[name] = true
		if err := checkRoute(g.Action, g.Proxy, names); err != nil {
			return fmt.Errorf("groups[%d]: %w", i, err)
		}
	}
	for i, r := range c.Rules {
		if r.Group != "" && !groups[r.Group] {
			return fmt.Errorf("rules[%d]: unknown group %q", i, r.Group)
		}
		if strings.TrimSpace(r.Process) == "" {
			return fmt.Errorf("rules[%d]: process is required", i)
		}
		if matchesEverything(r.Process) {
			return fmt.Errorf("rules[%d]: mask %q matches every program", i, r.Process)
		}
		if maskBase(r.Process) == "svchost.exe" {
			return fmt.Errorf("rules[%d]: do not match svchost.exe; system DNS follows dns.systemResolver", i)
		}
		if err := validateCompanionList("companions", r.Companions); err != nil {
			return fmt.Errorf("rules[%d]: %w", i, err)
		}
		if err := validateCompanionList("exclude_companions", r.ExcludeCompanions); err != nil {
			return fmt.Errorf("rules[%d]: %w", i, err)
		}
		if r.Group != "" {
			continue // the group's route applies and is checked above
		}
		if err := checkRoute(r.Action, r.Proxy, names); err != nil {
			return fmt.Errorf("rules[%d]: %w", i, err)
		}
	}
	return nil
}

// loopbackRelay requires the engine's relay to listen on loopback: on any
// other address the network could reach it and ride proxied flows.
func loopbackRelay(addr string, v6 bool) error {
	host, _, err := splitAddr(addr)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() || (ip.To4() == nil) != v6 {
		if v6 {
			return fmt.Errorf("must be [::1]:port, got %q", addr)
		}
		return fmt.Errorf("must be a 127.0.0.0/8 address, got %q", addr)
	}
	return nil
}

func checkRoute(action, proxy string, names map[string]struct{}) error {
	switch action {
	case "proxy":
		if proxy == "" {
			return errors.New("proxy is required when action is proxy")
		}
		if _, ok := names[proxy]; !ok {
			return fmt.Errorf("unknown proxy %q", proxy)
		}
	case "direct", "block":
		if proxy != "" {
			return errors.New("proxy must be empty when action is direct or block")
		}
	default:
		return fmt.Errorf("action must be proxy, direct or block, got %q", action)
	}
	return nil
}

// validateCompanionList checks the entries of a rule's companions or
// exclude_companions list: each must name something specific.
func validateCompanionList(field string, list []string) error {
	for j, comp := range list {
		c := strings.Trim(strings.TrimSpace(comp), `"`)
		if c == "" {
			return fmt.Errorf("%s[%d] is empty", field, j)
		}
		if matchesEverything(c) {
			return fmt.Errorf("%s[%d]: mask %q matches every program", field, j, comp)
		}
		if maskBase(c) == "svchost.exe" {
			return fmt.Errorf("%s[%d]: do not match svchost.exe; system DNS follows dns.systemResolver", field, j)
		}
	}
	return nil
}

// checkBootstrap accepts a DoH URL that needs no lookup itself: https to an
// IP, or plain http to loopback (a test resolver).
func checkBootstrap(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil {
		return fmt.Errorf("%q must name an IP address", raw)
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && ip.IsLoopback():
	default:
		return fmt.Errorf("%q must be https (http only on loopback)", raw)
	}
	return nil
}

// CheckDNSServers reports a DNS server given as a host name. The engine sends
// queries to an IP, so a name is ignored at run time. Validate still accepts
// it so older files keep loading; the window refuses to save a new one.
func (c *Config) CheckDNSServers() error {
	if c.DNS.Mode != "proxy" {
		return nil
	}
	for _, s := range c.DNS.Servers {
		host, _, err := splitAddr(s)
		if err != nil {
			return fmt.Errorf("dns server %q: %w", s, err)
		}
		if net.ParseIP(host) == nil {
			return fmt.Errorf("dns server %q: must be an IP address", s)
		}
	}
	return nil
}

// Prepare fills a VLESS proxy from its share link when the structured
// fields are still empty. A parsed struct is kept, so manual edits win.
func (p *Proxy) Prepare() error {
	if p == nil || p.Type != "vless" {
		return nil
	}
	if p.VLESS == nil || strings.TrimSpace(p.VLESS.UUID) == "" {
		if strings.TrimSpace(p.Link) == "" {
			return errors.New("Не удалось разобрать ссылку VLESS")
		}
		parsed, err := vless.ParseLink(p.Link)
		if err != nil {
			return err
		}
		cp := parsed.Params
		p.VLESS = &cp
		if strings.TrimSpace(p.Address) == "" {
			p.Address = parsed.Address
		}
		return nil
	}
	return p.VLESS.Normalize()
}

// ProxyByName returns the named proxy.
func (c *Config) ProxyByName(name string) (Proxy, bool) {
	for _, p := range c.Proxies {
		if p.Name == name {
			return p, true
		}
	}
	return Proxy{}, false
}

// knownConfigKeys are the fields this version reads. Anything else is kept
// verbatim so a newer or older file can round-trip.
var knownConfigKeys = map[string]bool{
	"version": true, "relay": true, "dns": true, "bypassPrivate": true,
	"globalProxy": true, "udpUnsupported": true, "killSwitch": true, "allowLocalTests": true, "log": true, "ui": true, "proxies": true, "rules": true,
	"groups": true, "directDomains": true, "revision": true,
	"ruProtection": true, "ruProtectPublished": true, "ruBypassExclude": true,
}

// Load reads a config file, applies defaults, and validates it.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	cfg.Extra = map[string]json.RawMessage{}
	for k, v := range doc {
		if !knownConfigKeys[k] {
			cfg.Extra[k] = append(json.RawMessage(nil), v...)
		}
	}
	if err := unsealProxies(&cfg); err != nil {
		return nil, err
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// LoadOrInit loads the file or writes the defaults when it does not exist.
func LoadOrInit(path string) (*Config, error) {
	// The window, "run" and the service all start here: ensure and lock down
	// the shared folder before reading anything from it.
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if err := secureDir(dir); err != nil {
		return nil, err
	}
	cfg, err := Load(path)
	if err == nil {
		return cfg, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	cfg = Default()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if err := Save(path, cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Save writes the config atomically with mode 0600.
func Save(path string, cfg *Config) error {
	if cfg == nil {
		return errors.New("nil config")
	}
	cp := deepCopy(cfg)
	cp.ApplyDefaults()
	if err := cp.Validate(); err != nil {
		return err
	}
	if err := sealProxies(&cp); err != nil {
		return err
	}
	data, err := cp.marshal()
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := secureDir(dir); err != nil {
		return err
	}
	return atomicfile.Write(path, data)
}

func cloneStrings(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

// DeepCopy returns an independent copy of cfg, or nil if cfg is nil.
func DeepCopy(cfg *Config) *Config {
	if cfg == nil {
		return nil
	}
	cp := deepCopy(cfg)
	return &cp
}

type secretField struct {
	name string
	ptr  *string
}

func proxySecretFields(p *Proxy) []secretField {
	fields := []secretField{
		{"password", &p.Password},
		{"localPass", &p.LocalPass},
		{"link", &p.Link},
	}
	if p.VLESS != nil {
		fields = append(fields,
			secretField{"vless.uuid", &p.VLESS.UUID},
			secretField{"vless.pbk", &p.VLESS.PublicKey},
			secretField{"vless.sid", &p.VLESS.ShortID},
		)
	}
	return fields
}

func hasMaskedSecret(p *Proxy) bool {
	for _, f := range proxySecretFields(p) {
		if *f.ptr == MaskedSecret {
			return true
		}
	}
	return p.Sub != nil && p.Sub.Sealed == MaskedSecret
}

func unsealProxies(cfg *Config) error {
	for i := range cfg.Proxies {
		p := &cfg.Proxies[i]
		for _, f := range proxySecretFields(p) {
			if *f.ptr == "" || !secret.IsSealed(*f.ptr) {
				continue
			}
			plain, err := secret.Open(*f.ptr)
			if err != nil {
				return fmt.Errorf("proxies[%d] (%s) %s: %w", i, p.Name, f.name, err)
			}
			*f.ptr = string(plain)
		}
	}
	return nil
}

func sealProxies(cfg *Config) error {
	for i := range cfg.Proxies {
		p := &cfg.Proxies[i]
		for _, f := range proxySecretFields(p) {
			if *f.ptr == "" {
				continue
			}
			sealed, err := secret.SealMachine([]byte(*f.ptr))
			if err != nil {
				return fmt.Errorf("proxies[%d] (%s) %s: %w", i, p.Name, f.name, err)
			}
			*f.ptr = sealed
		}
	}
	return nil
}

func deepCopy(cfg *Config) Config {
	cp := *cfg
	if cfg.Log.Components != nil {
		cp.Log.Components = make(map[string]string, len(cfg.Log.Components))
		for k, v := range cfg.Log.Components {
			cp.Log.Components[k] = v
		}
	}
	cp.DNS.Servers = cloneStrings(cfg.DNS.Servers)
	cp.DNS.Bootstrap = cloneStrings(cfg.DNS.Bootstrap)
	cp.DirectDomains = cloneStrings(cfg.DirectDomains)
	cp.RUBypassExclude = cloneStrings(cfg.RUBypassExclude)
	if cfg.RUProtection != nil {
		v := *cfg.RUProtection
		cp.RUProtection = &v
	}
	if cfg.RUProtectPublished != nil {
		v := *cfg.RUProtectPublished
		cp.RUProtectPublished = &v
	}
	if cfg.Proxies != nil {
		cp.Proxies = make([]Proxy, len(cfg.Proxies))
		for i, p := range cfg.Proxies {
			if p.VLESS != nil {
				v := *p.VLESS
				if v.Extra != nil {
					v.Extra = append(json.RawMessage(nil), v.Extra...)
				}
				p.VLESS = &v
			}
			if p.Sub != nil {
				s := *p.Sub
				p.Sub = &s
			}
			cp.Proxies[i] = p
		}
	}
	if cfg.Rules != nil {
		cp.Rules = make([]Rule, len(cfg.Rules))
		for i, r := range cfg.Rules {
			if r.Enabled != nil {
				v := *r.Enabled
				r.Enabled = &v
			}
			if r.Children != nil {
				v := *r.Children
				r.Children = &v
			}
			if r.KillSwitch != nil {
				v := *r.KillSwitch
				r.KillSwitch = &v
			}
			r.Companions = cloneStrings(r.Companions)
			r.ExcludeCompanions = cloneStrings(r.ExcludeCompanions)
			cp.Rules[i] = r
		}
	}
	if cfg.Groups != nil {
		cp.Groups = make([]Group, len(cfg.Groups))
		for i, g := range cfg.Groups {
			if g.Enabled != nil {
				v := *g.Enabled
				g.Enabled = &v
			}
			cp.Groups[i] = g
		}
	}
	cp.Extra = CloneExtra(cfg.Extra)
	return cp
}

// validateLogFile rejects UNC shares, Windows device namespaces, and ".."
// traversal segments in log.file.
func validateLogFile(p string) error {
	if p == "" {
		return nil
	}
	if strings.ContainsAny(p, "\x00\r\n") {
		return errors.New("invalid characters in path")
	}
	norm := strings.ReplaceAll(strings.TrimSpace(p), "/", `\`)
	if strings.HasPrefix(norm, `\\`) {
		return fmt.Errorf("UNC or device path %q is not allowed", p)
	}
	for _, seg := range strings.Split(norm, `\`) {
		if seg == ".." {
			return fmt.Errorf("path traversal %q is not allowed", p)
		}
	}
	return nil
}

func (c *Config) marshal() ([]byte, error) {
	if len(c.Extra) == 0 {
		return json.MarshalIndent(c, "", "  ")
	}
	body, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	for k, v := range c.Extra {
		if knownConfigKeys[k] {
			continue
		}
		doc[k] = append(json.RawMessage(nil), v...)
	}
	return json.MarshalIndent(doc, "", "  ")
}

// CloneExtra copies preserved JSON keys.
func CloneExtra(in map[string]json.RawMessage) map[string]json.RawMessage {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]json.RawMessage, len(in))
	for k, v := range in {
		out[k] = append(json.RawMessage(nil), v...)
	}
	return out
}

func validateLocalPorts(c *Config) error {
	relay4, _ := portOf(c.Relay.TCP4)
	relay6, _ := portOf(c.Relay.TCP6)
	used := map[int]string{}
	for _, p := range c.Proxies {
		if p.Type != "vless" {
			continue
		}
		if p.LocalPass != "" && strings.TrimSpace(p.LocalUser) == "" {
			return fmt.Errorf("прокси %s: укажите логин локального SOCKS5", p.Name)
		}
		if len(p.LocalUser) > 255 || len(p.LocalPass) > 255 {
			return fmt.Errorf("прокси %s: логин и пароль локального SOCKS5 не длиннее 255 байт", p.Name)
		}
		if p.SOCKSPort == 0 {
			continue
		}
		if p.SOCKSPort < 1 || p.SOCKSPort > 65535 {
			return fmt.Errorf("прокси %s: локальный SOCKS5-порт должен быть от 1 до 65535", p.Name)
		}
		if p.SOCKSPort == relay4 || p.SOCKSPort == relay6 {
			return fmt.Errorf("прокси %s: локальный SOCKS5-порт %d занят приёмником Ashgate", p.Name, p.SOCKSPort)
		}
		if prev, ok := used[p.SOCKSPort]; ok {
			return fmt.Errorf("локальный SOCKS5-порт %d указан у прокси %s и %s", p.SOCKSPort, prev, p.Name)
		}
		used[p.SOCKSPort] = p.Name
		if p.SOCKSPort == 65535 {
			continue
		}
		httpPort := p.SOCKSPort + 1
		if httpPort == relay4 || httpPort == relay6 {
			return fmt.Errorf("прокси %s: HTTP-порт %d занят приёмником Ashgate", p.Name, httpPort)
		}
		if prev, ok := used[httpPort]; ok {
			return fmt.Errorf("прокси %s: HTTP-порт %d совпадает с локальным портом прокси %s", p.Name, httpPort, prev)
		}
		used[httpPort] = p.Name
	}
	return nil
}

func portOf(addr string) (int, error) {
	_, p, err := splitAddr(addr)
	if err != nil {
		return 0, err
	}
	return int(p), nil
}

// validName accepts a proxy name: letters and digits of any script (so a
// 3x-ui remark such as "Швеция 1" works), spaces, '.', '_' and '-', up to 64
// characters, starting with a letter or digit and without a trailing space.
// Names are only labels and keys for rules, groups and DNS; nothing parses
// them. app.js (validProxyName) mirrors this rule.
func validName(name string) bool {
	if name == "" || utf8.RuneCountInString(name) > 64 || strings.TrimSpace(name) != name {
		return false
	}
	for i, r := range name {
		switch {
		case unicode.IsLetter(r), unicode.IsDigit(r):
		case (r == ' ' || r == '_' || r == '.' || r == '-') && i > 0:
		default:
			return false
		}
	}
	return true
}

// PathFromArgs returns the -config path from args, or DefaultPath when absent.
// Unknown tokens are ignored so a service command line such as
// "run -config C:\\path" still yields the path.
func PathFromArgs(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-config" || a == "--config":
			if i+1 < len(args) {
				return args[i+1]
			}
		case strings.HasPrefix(a, "-config="):
			return strings.TrimPrefix(a, "-config=")
		case strings.HasPrefix(a, "--config="):
			return strings.TrimPrefix(a, "--config=")
		}
	}
	return DefaultPath()
}

func splitAddr(addr string) (string, uint16, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, err
	}
	if host == "" {
		return "", 0, errors.New("missing host")
	}
	port, err := net.LookupPort("tcp", portStr)
	if err != nil {
		return "", 0, err
	}
	if port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("port %d out of range", port)
	}
	return host, uint16(port), nil
}

// validDomain accepts a lower-case host name or zone such as
// "gosuslugi.ru", "госуслуги.рф" or "su": in DNS spelling letters, digits,
// '-' and dots between labels.
func validDomain(d string) bool {
	if d != strings.ToLower(d) {
		return false
	}
	d, err := idna.Lookup.ToASCII(d)
	if err != nil || d == "" || len(d) > 253 {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// matchesEverything reports a process mask made only of wildcards, such as
// "*", "*.exe", or "C:\*": it would route every program on the PC or drive.
func matchesEverything(process string) bool {
	p := strings.ToLower(strings.Trim(strings.TrimSpace(process), `"`))
	if !strings.ContainsAny(p, "*?") {
		return false
	}
	// Strip an optional drive prefix (C:, ?:, etc.) so "C:\*" and "?:\*.exe"
	// are recognized as matching everything on the drive.
	if len(p) >= 2 && p[1] == ':' && ((p[0] >= 'a' && p[0] <= 'z') || p[0] == '?' || p[0] == '*') {
		p = p[2:]
	}
	p = strings.NewReplacer("*", "", "?", "", ".exe", "", `\`, "", "/", "", ".", "").Replace(p)
	return p == ""
}

// maskBase is the lower-case file name at the end of a process mask, so a
// full path and a bare name (with or without .exe) are checked the same way.
func maskBase(process string) string {
	base := strings.ToLower(strings.Trim(strings.TrimSpace(process), `"`))
	base = strings.ReplaceAll(base, "/", `\`)
	if idx := strings.LastIndex(base, `\`); idx >= 0 {
		base = base[idx+1:]
	}
	if base != "" && !strings.Contains(base, ".") && !strings.HasSuffix(base, "*") {
		base += ".exe"
	}
	return base
}
