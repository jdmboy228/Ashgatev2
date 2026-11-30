package logging

import "log/slog"

// Android-only event codes of the physical-network monitor. They extend the
// shared catalog without touching events.go or events_android_catalog.go; the
// schema (component, level and machine-readable code) is the same one every
// log record uses.
//
// The file deliberately does not end in "_android.go": Go would read that
// suffix as an implicit GOOS=android build constraint, and this catalog must
// also compile on the desktop and in the Linux CI tests.
const (
	// EventNetWatch reports registration and unregistration of the physical
	// network callback of TunnelService, plus the network it selected.
	EventNetWatch = "net.watch"

	// EventNetVpnIgnored reports a VPN (the app's own TUN) callback dropped by
	// the physical-network monitor before it could look like a network change.
	EventNetVpnIgnored = "net.vpn.ignored"
)

// androidNetCatalog lists the new codes with their owning component and
// default level.
var androidNetCatalog = []EventDef{
	{EventNetWatch, "network", slog.LevelInfo, "physical network watch registration"},
	{EventNetVpnIgnored, "network", slog.LevelDebug, "VPN network ignored by the physical network monitor"},
}

// init merges the codes into the shared catalog. The package-level Catalog and
// eventIndex in events.go are initialised before any init function, so both
// are ready here. Only Catalog and eventIndex are extended; AndroidCatalog is
// left to its owner file, which keeps the merge free of duplicates regardless
// of init order.
func init() {
	for _, d := range androidNetCatalog {
		Catalog = append(Catalog, d)
		eventIndex[d.Code] = d
	}
}
