package logging

import "log/slog"

// Android-only event codes. They extend the shared catalog below without
// touching events.go: the desktop core never emits them, but the schema
// (component, level and machine-readable code) is the same one every log
// record uses.
//
// The file is deliberately not named events_android.go: Go reads an "_android"
// filename suffix as an implicit GOOS=android build constraint, and this
// catalog must also compile on the desktop and in the Linux CI tests.
const (
	EventAppForeground   = "app.foreground"
	EventAppBackground   = "app.background"
	EventAppConfigChange = "app.config.change"
	EventAppExitPrevious = "app.exit.previous"

	EventConfigStoreUnavailable = "config.store.unavailable"
	EventConfigStoreWiped       = "config.store.wiped"

	EventUIScreenLifecycle    = "ui.screen.lifecycle"
	EventUIProfileImportStart = "ui.profile.import.start"
	EventUIProfileImportEnd   = "ui.profile.import.end"
	EventUIProfileDeleteStart = "ui.profile.delete.start"
	EventUIProfileDeleteEnd   = "ui.profile.delete.end"
	EventUIQrScanStart        = "ui.qr.scan.start"
	EventUIQrScanEnd          = "ui.qr.scan.end"
	EventUIQrGenerateStart    = "ui.qr.generate.start"
	EventUIQrGenerateEnd      = "ui.qr.generate.end"

	EventTunnelStateChange      = "tunnel.state.change"
	EventTunnelTunEstablish     = "tunnel.tun.establish"
	EventTunnelPermissionResult = "tunnel.permission.result"
	EventTunnelPermissionRevoke = "tunnel.permission.revoke"

	EventVLESSXrayLog = "vless.xray.log"

	EventRoutingPackageChange = "routing.package.change"

	EventNetCapabilitiesChange = "net.capabilities.change"
	EventNetDNSChange          = "net.dns.change"
	EventNetLost               = "net.lost"

	EventSysMemoryTrim        = "sys.memory.trim"
	EventSysMemoryLow         = "sys.memory.low"
	EventSysPowerIdle         = "sys.power.idle"
	EventSysPowerSave         = "sys.power.save"
	EventSysPermissionRequest = "sys.permission.request"
	EventSysPermissionResult  = "sys.permission.result"
	EventSysGeodataCopy       = "sys.geodata.copy"
	EventSysCameraError       = "sys.camera.error"

	EventLogClearStart = "log.clear.start"
	EventLogClearEnd   = "log.clear.end"
)

// AndroidCatalog lists the Android-only event codes with their owning
// component and default level.
var AndroidCatalog = []EventDef{
	{EventAppForeground, "app", slog.LevelInfo, "application entered the foreground"},
	{EventAppBackground, "app", slog.LevelInfo, "application moved to the background"},
	{EventAppConfigChange, "app", slog.LevelInfo, "application configuration changed"},
	{EventAppExitPrevious, "app", slog.LevelInfo, "previous application instance exited"},

	{EventConfigStoreUnavailable, "config", slog.LevelWarn, "configuration store is unavailable"},
	{EventConfigStoreWiped, "config", slog.LevelError, "configuration store was wiped"},

	{EventUIScreenLifecycle, "ui", slog.LevelDebug, "screen lifecycle event"},
	{EventUIProfileImportStart, "ui", slog.LevelInfo, "profile import started"},
	{EventUIProfileImportEnd, "ui", slog.LevelInfo, "profile import finished"},
	{EventUIProfileDeleteStart, "ui", slog.LevelInfo, "profile delete started"},
	{EventUIProfileDeleteEnd, "ui", slog.LevelInfo, "profile delete finished"},
	{EventUIQrScanStart, "ui", slog.LevelInfo, "QR scan started"},
	{EventUIQrScanEnd, "ui", slog.LevelInfo, "QR scan finished"},
	{EventUIQrGenerateStart, "ui", slog.LevelDebug, "QR generation started"},
	{EventUIQrGenerateEnd, "ui", slog.LevelInfo, "QR generation finished"},

	{EventTunnelStateChange, "tunnel", slog.LevelInfo, "tunnel state changed"},
	{EventTunnelTunEstablish, "tunnel", slog.LevelInfo, "TUN interface established"},
	{EventTunnelPermissionResult, "tunnel", slog.LevelInfo, "VPN permission result"},
	{EventTunnelPermissionRevoke, "tunnel", slog.LevelWarn, "VPN permission revoked"},

	{EventVLESSXrayLog, "vless", slog.LevelDebug, "Xray log message"},

	{EventRoutingPackageChange, "routing", slog.LevelInfo, "per-app routing package set changed"},

	{EventNetCapabilitiesChange, "network", slog.LevelInfo, "network capabilities changed"},
	{EventNetDNSChange, "network", slog.LevelInfo, "network DNS servers changed"},
	{EventNetLost, "network", slog.LevelWarn, "network connection lost"},

	{EventSysMemoryTrim, "diag", slog.LevelWarn, "system memory trim request"},
	{EventSysMemoryLow, "diag", slog.LevelError, "system memory is low"},
	{EventSysPowerIdle, "diag", slog.LevelInfo, "device entered idle mode"},
	{EventSysPowerSave, "diag", slog.LevelInfo, "device entered power saving mode"},
	{EventSysPermissionRequest, "diag", slog.LevelInfo, "runtime permission requested"},
	{EventSysPermissionResult, "diag", slog.LevelInfo, "runtime permission result"},
	{EventSysGeodataCopy, "diag", slog.LevelInfo, "geodata asset copied"},
	{EventSysCameraError, "diag", slog.LevelError, "camera error"},

	{EventLogClearStart, "diag", slog.LevelInfo, "log clear started"},
	{EventLogClearEnd, "diag", slog.LevelInfo, "log clear finished"},
}

// init merges the Android catalog into the shared one. Package-level variable
// initializers (Catalog and eventIndex in events.go) run before any init
// function, so both the slice and the lookup index are ready here.
func init() {
	for _, d := range AndroidCatalog {
		Catalog = append(Catalog, d)
		eventIndex[d.Code] = d
	}
}
