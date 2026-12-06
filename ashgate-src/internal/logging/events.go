package logging

import "log/slog"

// Event codes are stable machine-readable identifiers. They are written to the
// "event" field of every log record and must not be renamed without a schema
// version bump: dashboards, tests and support tooling match on them.
//
// Lifecycle.
const (
	EventAppStart                   = "app.start"
	EventAppStop                    = "app.stop"
	EventAppSingleInstance          = "app.single_instance.handoff"
	EventConfigLoadStart            = "config.load.start"
	EventConfigLoadEnd              = "config.load.end"
	EventConfigSaveStart            = "config.save.start"
	EventConfigSaveEnd              = "config.save.end"
	EventConfigDiff                 = "config.diff"
	EventDriverStart                = "driver.start"
	EventDriverStop                 = "driver.stop"
	EventDriverError                = "driver.error"
	EventServiceStart               = "service.start"
	EventServiceStop                = "service.stop"
	EventServiceCommand             = "service.command"
	EventKillSwitchEnable           = "killswitch.enable"
	EventKillSwitchDisable          = "killswitch.disable"
	EventKillSwitchSync             = "killswitch.sync"
	EventKillSwitchGuardStart       = "killswitch.guard.start"
	EventKillSwitchGuardStop        = "killswitch.guard.stop"
	EventKillSwitchGuardTriggered   = "killswitch.guard.triggered"
	EventKillSwitchGuardDied        = "killswitch.guard.died"
	EventKillSwitchFirewallDisabled = "killswitch.firewall.disabled"
	EventUpdateCheckStart           = "update.check.start"
	EventUpdateCheckEnd             = "update.check.end"
	EventUpdateOpen                 = "update.open"
	EventTestAPIEnabled             = "test_api.enabled"
	EventTestAPIDisabled            = "test_api.disabled"
)

// UI.
const (
	EventUIWindowOpen     = "ui.window.open"
	EventUIWindowClose    = "ui.window.close"
	EventUIWindowHide     = "ui.window.hide"
	EventUIWindowShow     = "ui.window.show"
	EventUITabSwitch      = "ui.tab.switch"
	EventUIDialogOpen     = "ui.dialog.open"
	EventUIDialogClose    = "ui.dialog.close"
	EventUIButtonClick    = "ui.button.click"
	EventUIToggleChange   = "ui.toggle.change"
	EventUIMenuClick      = "ui.menu.click"
	EventUISettingChange  = "ui.setting.change"
	EventUIRuleChange     = "ui.rule.change"
	EventUIProxyChange    = "ui.proxy.change"
	EventUIFilterChange   = "ui.filter.change"
	EventUISortChange     = "ui.sort.change"
	EventUIErrorUnhandled = "ui.error.unhandled"
)

// Routing and process discovery.
const (
	EventProcessDiscover           = "process.discover"
	EventProcessUnknownDrop        = "process.unknown.drop"
	EventRoutingRuleMatch          = "routing.rule.match"
	EventRoutingRuleAutoMatch      = "routing.rule.auto_match"
	EventRoutingRuleChildInherit   = "routing.rule.child_inherit"
	EventRoutingRuleCompanion      = "routing.rule.companion"
	EventRoutingDecision           = "routing.decision"
	EventRoutingDecisionSummary    = "routing.decision.summary"
	EventRoutingConfigApply        = "routing.config.apply"
	EventRoutingRUViaProxy         = "routing.ru_via_proxy"
	EventRoutingRUBypassed         = "routing.ru_bypassed"
	EventRoutingRUIPConflict       = "routing.ru_ip_conflict"
	EventRoutingChildDownloadBlock = "routing.rule.child_download_skip"
)

// Tunnels, VLESS, failover and subscriptions.
const (
	EventTunnelSessionStart       = "tunnel.session.start"
	EventTunnelSessionStop        = "tunnel.session.stop"
	EventTunnelConnectStart       = "tunnel.connect.start"
	EventTunnelConnectEnd         = "tunnel.connect.end"
	EventTunnelConnectFailed      = "tunnel.connect.failed"
	EventTunnelHandshakeEnd       = "tunnel.handshake.end"
	EventTunnelDisconnect         = "tunnel.disconnect"
	EventTunnelTimeout            = "tunnel.timeout"
	EventTunnelTrafficStats       = "tunnel.traffic.stats"
	EventVLESSBridgeStart         = "vless.bridge.start"
	EventVLESSBridgeStop          = "vless.bridge.stop"
	EventVLESSBridgeRestart       = "vless.bridge.restart"
	EventVLESSBridgeFailed        = "vless.bridge.failed"
	EventVLESSXHTTPRotate         = "vless.xhttp.rotate"
	EventFailoverSuspect          = "failover.suspect"
	EventFailoverCheckStart       = "failover.check.start"
	EventFailoverCheckEnd         = "failover.check.end"
	EventFailoverReconnectAttempt = "failover.reconnect.attempt"
	EventFailoverServerSwitch     = "failover.server.switch"
	EventFailoverProbeStart       = "failover.probe.start"
	EventFailoverProbeEnd         = "failover.probe.end"
	EventFailoverServerReturn     = "failover.server.return"
	EventSubsFetchStart           = "subs.fetch.start"
	EventSubsFetchEnd             = "subs.fetch.end"
	EventSubsUpdateApplied        = "subs.update.applied"
)

// Network, DNS and system.
const (
	EventNetAdapterChange   = "net.adapter.change"
	EventNetRouteChange     = "net.route.change"
	EventDNSBootstrapStart  = "dns.bootstrap.start"
	EventDNSBootstrapEnd    = "dns.bootstrap.end"
	EventDNSQueryProxy      = "dns.query.proxy"
	EventDNSQueryDirect     = "dns.query.direct"
	EventDNSQueryFailed     = "dns.query.failed"
	EventDNSSystemRoute     = "dns.system.route"
	EventDNSRedirected      = "dns.redirected"
	EventSysPowerSuspend    = "sys.power.suspend"
	EventSysPowerResume     = "sys.power.resume"
	EventSysPrivilegeDenied = "sys.privilege.denied"
	EventSysWinAPIError     = "sys.winapi.error"
)

// Errors, watchdog, performance, storage and diagnostics.
const (
	EventRuntimePanic             = "runtime.panic"
	EventRuntimeCrashWritten      = "runtime.crash.written"
	EventWatchdogOpSlow           = "watchdog.op.slow"
	EventWatchdogGoroutineStalled = "watchdog.goroutine.stalled"
	EventPerfSnapshot             = "perf.snapshot"
	EventPerfAnomaly              = "perf.anomaly"
	EventLogLevelChange           = "log.level.change"
	EventLogRotate                = "log.rotate"
	EventLogBufferDropped         = "log.buffer.dropped"
	EventDiagExportStart          = "diag.export.start"
	EventDiagExportEnd            = "diag.export.end"
)

// EventDef describes one stable event code.
type EventDef struct {
	Code         string
	Component    string
	DefaultLevel slog.Level
	Description  string
}

// Catalog lists every known event code. LookupEvent is the supported way to
// inspect a code at run time; the catalog itself is a slice for diagnostics
// and documentation.
var Catalog = []EventDef{
	// Lifecycle.
	{EventAppStart, "app", slog.LevelInfo, "application started"},
	{EventAppStop, "app", slog.LevelInfo, "application stopping"},
	{EventAppSingleInstance, "app", slog.LevelInfo, "a second instance handed over to the running one"},
	{EventConfigLoadStart, "config", slog.LevelInfo, "configuration load started"},
	{EventConfigLoadEnd, "config", slog.LevelInfo, "configuration load finished"},
	{EventConfigSaveStart, "config", slog.LevelInfo, "configuration save started"},
	{EventConfigSaveEnd, "config", slog.LevelInfo, "configuration save finished"},
	{EventConfigDiff, "config", slog.LevelInfo, "configuration changed"},
	{EventDriverStart, "windivert", slog.LevelInfo, "WinDivert driver started"},
	{EventDriverStop, "windivert", slog.LevelInfo, "WinDivert driver stopped"},
	{EventDriverError, "windivert", slog.LevelError, "WinDivert driver failure"},
	{EventServiceStart, "service", slog.LevelInfo, "Windows service started"},
	{EventServiceStop, "service", slog.LevelInfo, "Windows service stopped"},
	{EventServiceCommand, "service", slog.LevelInfo, "Windows service control command"},
	{EventKillSwitchEnable, "killswitch", slog.LevelInfo, "kill switch enabled"},
	{EventKillSwitchDisable, "killswitch", slog.LevelInfo, "kill switch disabled"},
	{EventKillSwitchSync, "killswitch", slog.LevelInfo, "kill switch rules synchronised"},
	{EventKillSwitchGuardStart, "killswitch", slog.LevelInfo, "kill switch guard started"},
	{EventKillSwitchGuardStop, "killswitch", slog.LevelInfo, "kill switch guard stopped"},
	{EventKillSwitchGuardTriggered, "killswitch", slog.LevelWarn, "kill switch guard blocked traffic after the parent exited"},
	{EventKillSwitchGuardDied, "killswitch", slog.LevelWarn, "kill switch guard exited unexpectedly while capture was running"},
	{EventKillSwitchFirewallDisabled, "killswitch", slog.LevelWarn, "Windows Base Filtering Engine (BFE) is stopped while kill switch is enabled"},
	{EventUpdateCheckStart, "update", slog.LevelInfo, "update check started"},
	{EventUpdateCheckEnd, "update", slog.LevelInfo, "update check finished"},
	{EventUpdateOpen, "update", slog.LevelInfo, "update page opened"},
	{EventTestAPIEnabled, "app", slog.LevelInfo, "local test API discovery file enabled"},
	{EventTestAPIDisabled, "app", slog.LevelInfo, "local test API discovery file disabled"},

	// UI.
	{EventUIWindowOpen, "ui", slog.LevelInfo, "window opened"},
	{EventUIWindowClose, "ui", slog.LevelInfo, "window closed"},
	{EventUIWindowHide, "ui", slog.LevelInfo, "window hidden"},
	{EventUIWindowShow, "ui", slog.LevelInfo, "window shown"},
	{EventUITabSwitch, "ui", slog.LevelDebug, "tab switched"},
	{EventUIDialogOpen, "ui", slog.LevelInfo, "dialog opened"},
	{EventUIDialogClose, "ui", slog.LevelInfo, "dialog closed"},
	{EventUIButtonClick, "ui", slog.LevelDebug, "button clicked"},
	{EventUIToggleChange, "ui", slog.LevelInfo, "toggle changed"},
	{EventUIMenuClick, "ui", slog.LevelDebug, "menu item clicked"},
	{EventUISettingChange, "ui", slog.LevelInfo, "setting changed"},
	{EventUIRuleChange, "ui", slog.LevelInfo, "rule changed in the UI"},
	{EventUIProxyChange, "ui", slog.LevelInfo, "proxy setting changed"},
	{EventUIFilterChange, "ui", slog.LevelDebug, "list filter changed"},
	{EventUISortChange, "ui", slog.LevelDebug, "list sort changed"},
	{EventUIErrorUnhandled, "ui", slog.LevelError, "unhandled UI error"},

	// Routing and process discovery.
	{EventProcessDiscover, "process", slog.LevelDebug, "process discovered"},
	{EventProcessUnknownDrop, "process", slog.LevelInfo, "packet dropped for an unknown process (WARN for a burst)"},
	{EventRoutingRuleMatch, "routing", slog.LevelDebug, "routing rule matched"},
	{EventRoutingRuleAutoMatch, "routing", slog.LevelDebug, "automatic routing rule matched"},
	{EventRoutingRuleChildInherit, "routing", slog.LevelDebug, "child process inherited a routing rule"},
	{EventRoutingRuleCompanion, "routing", slog.LevelDebug, "companion process routed with its parent"},
	{EventRoutingDecision, "routing", slog.LevelDebug, "routing decision made"},
	{EventRoutingDecisionSummary, "routing", slog.LevelInfo, "suppressed routing decisions summarised"},
	{EventRoutingConfigApply, "routing", slog.LevelInfo, "routing configuration applied"},
	{EventRoutingRUViaProxy, "routing", slog.LevelWarn, "Russian IP or domain routed through a proxy"},
	{EventRoutingRUBypassed, "routing", slog.LevelDebug, "Russian IP or domain bypassed directly by RU protection"},
	{EventRoutingRUIPConflict, "routing", slog.LevelDebug, "IP resolved for both Russian and non-Russian domains; skipping RU IP cache bypass"},
	{EventRoutingChildDownloadBlock, "routing", slog.LevelInfo, "process from Downloads/Temp skipped browser proxy inheritance"},

	// Tunnels, VLESS, failover and subscriptions.
	{EventTunnelSessionStart, "tunnel", slog.LevelInfo, "tunnel session started"},
	{EventTunnelSessionStop, "tunnel", slog.LevelInfo, "tunnel session stopped"},
	{EventTunnelConnectStart, "tunnel", slog.LevelDebug, "tunnel connection started"},
	{EventTunnelConnectEnd, "tunnel", slog.LevelInfo, "tunnel connection finished"},
	{EventTunnelConnectFailed, "tunnel", slog.LevelError, "tunnel connection failed"},
	{EventTunnelHandshakeEnd, "tunnel", slog.LevelDebug, "tunnel handshake finished"},
	{EventTunnelDisconnect, "tunnel", slog.LevelInfo, "tunnel disconnected"},
	{EventTunnelTimeout, "tunnel", slog.LevelWarn, "tunnel operation timed out"},
	{EventTunnelTrafficStats, "tunnel", slog.LevelDebug, "tunnel traffic statistics"},
	{EventVLESSBridgeStart, "vless", slog.LevelInfo, "VLESS bridge started"},
	{EventVLESSBridgeStop, "vless", slog.LevelInfo, "VLESS bridge stopped"},
	{EventVLESSBridgeRestart, "vless", slog.LevelInfo, "VLESS bridge restarting due to configuration change"},
	{EventVLESSBridgeFailed, "vless", slog.LevelError, "VLESS bridge failure"},
	{EventVLESSXHTTPRotate, "vless", slog.LevelDebug, "XHTTP transport connection rotated or scaled"},
	{EventFailoverSuspect, "failover", slog.LevelWarn, "server suspected unhealthy"},
	{EventFailoverCheckStart, "failover", slog.LevelDebug, "failover check started (INFO after a suspicion)"},
	{EventFailoverCheckEnd, "failover", slog.LevelDebug, "failover check finished (INFO after a suspicion)"},
	{EventFailoverReconnectAttempt, "failover", slog.LevelWarn, "reconnect attempt"},
	{EventFailoverServerSwitch, "failover", slog.LevelWarn, "switched to another server"},
	{EventFailoverProbeStart, "failover", slog.LevelDebug, "probe started"},
	{EventFailoverProbeEnd, "failover", slog.LevelDebug, "probe finished"},
	{EventFailoverServerReturn, "failover", slog.LevelInfo, "returned to the preferred server"},
	{EventSubsFetchStart, "subs", slog.LevelDebug, "subscription fetch started"},
	{EventSubsFetchEnd, "subs", slog.LevelDebug, "subscription fetch finished"},
	{EventSubsUpdateApplied, "subs", slog.LevelInfo, "subscription update applied"},

	// Network, DNS and system.
	{EventNetAdapterChange, "network", slog.LevelInfo, "network adapter changed"},
	{EventNetRouteChange, "network", slog.LevelDebug, "system route changed"},
	{EventDNSBootstrapStart, "dns", slog.LevelInfo, "DNS bootstrap started"},
	{EventDNSBootstrapEnd, "dns", slog.LevelInfo, "DNS bootstrap finished"},
	{EventDNSQueryProxy, "dns", slog.LevelDebug, "DNS query sent through the tunnel"},
	{EventDNSQueryDirect, "dns", slog.LevelDebug, "DNS query sent directly"},
	{EventDNSQueryFailed, "dns", slog.LevelWarn, "DNS query failed"},
	{EventDNSSystemRoute, "dns", slog.LevelDebug, "DNS query took the system path"},
	{EventDNSRedirected, "dns", slog.LevelInfo, "DNS query to a Russian resolver redirected to a foreign tunnel resolver"},
	{EventSysPowerSuspend, "diag", slog.LevelInfo, "system is suspending"},
	{EventSysPowerResume, "diag", slog.LevelInfo, "system resumed"},
	{EventSysPrivilegeDenied, "diag", slog.LevelWarn, "privilege denied"},
	{EventSysWinAPIError, "diag", slog.LevelWarn, "Windows API call failed"},

	// Errors, watchdog, performance, storage and diagnostics.
	{EventRuntimePanic, "diag", slog.LevelError, "recovered panic"},
	{EventRuntimeCrashWritten, "diag", slog.LevelInfo, "crash record written"},
	{EventWatchdogOpSlow, "watchdog", slog.LevelWarn, "operation is taking too long"},
	{EventWatchdogGoroutineStalled, "watchdog", slog.LevelError, "goroutine appears stalled"},
	{EventPerfSnapshot, "perf", slog.LevelInfo, "periodic resource snapshot"},
	{EventPerfAnomaly, "perf", slog.LevelWarn, "resource usage anomaly"},
	{EventLogLevelChange, "diag", slog.LevelInfo, "log level changed"},
	{EventLogRotate, "diag", slog.LevelInfo, "log file rotated"},
	{EventLogBufferDropped, "diag", slog.LevelWarn, "log records dropped because the buffer was full"},
	{EventDiagExportStart, "diag", slog.LevelInfo, "diagnostics export started"},
	{EventDiagExportEnd, "diag", slog.LevelInfo, "diagnostics export finished"},
}

var eventIndex = func() map[string]EventDef {
	m := make(map[string]EventDef, len(Catalog))
	for _, d := range Catalog {
		m[d.Code] = d
	}
	return m
}()

// LookupEvent returns the catalog entry for code.
func LookupEvent(code string) (EventDef, bool) {
	d, ok := eventIndex[code]
	return d, ok
}

// EventComponent returns the component that owns code, or "app" when the code
// is not catalogued.
func EventComponent(code string) string {
	if d, ok := LookupEvent(code); ok {
		return d.Component
	}
	return defaultComponent
}

// EventLevel returns the default level for code, or INFO when the code is not
// catalogued.
func EventLevel(code string) slog.Level {
	if d, ok := LookupEvent(code); ok {
		return d.DefaultLevel
	}
	return slog.LevelInfo
}
