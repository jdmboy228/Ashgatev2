package io.ashgate.android

/**
 * Stable, machine-readable event codes of Schema v1.
 *
 * Every value matches a constant in `ashgate-src/internal/logging/events.go`,
 * `events_android_catalog.go` or `events_android_net.go` and must not be renamed
 * without a schema version bump: dashboards, tests and support tooling match on
 * them.
 *
 * Pure Kotlin: no `android.*` imports, so it runs in plain JVM tests.
 */
object LogEvents {
    // ---- Shared with the desktop core (events.go) ----

    /** Generic free-form message; the default `event` of a record. */
    const val LOG_MESSAGE = "log.message"

    // Lifecycle.
    const val APP_START = "app.start"
    const val APP_STOP = "app.stop"
    const val CONFIG_LOAD_START = "config.load.start"
    const val CONFIG_LOAD_END = "config.load.end"
    const val CONFIG_SAVE_START = "config.save.start"
    const val CONFIG_SAVE_END = "config.save.end"
    const val SERVICE_START = "service.start"
    const val SERVICE_STOP = "service.stop"
    const val SERVICE_COMMAND = "service.command"

    // UI.
    const val UI_WINDOW_OPEN = "ui.window.open"
    const val UI_WINDOW_CLOSE = "ui.window.close"
    const val UI_DIALOG_OPEN = "ui.dialog.open"
    const val UI_DIALOG_CLOSE = "ui.dialog.close"
    const val UI_BUTTON_CLICK = "ui.button.click"
    const val UI_TOGGLE_CHANGE = "ui.toggle.change"
    const val UI_SETTING_CHANGE = "ui.setting.change"
    const val UI_RULE_CHANGE = "ui.rule.change"
    const val UI_PROXY_CHANGE = "ui.proxy.change"
    const val UI_FILTER_CHANGE = "ui.filter.change"
    const val UI_ERROR_UNHANDLED = "ui.error.unhandled"

    // Routing.
    const val ROUTING_DECISION = "routing.decision"
    const val ROUTING_CONFIG_APPLY = "routing.config.apply"
    const val ROUTING_RU_VIA_PROXY = "routing.ru_via_proxy"
    const val ROUTING_RU_IP_CONFLICT = "routing.ru_ip_conflict"

    // Tunnels, VLESS, failover and subscriptions.
    const val TUNNEL_SESSION_START = "tunnel.session.start"
    const val TUNNEL_SESSION_STOP = "tunnel.session.stop"
    const val TUNNEL_CONNECT_START = "tunnel.connect.start"
    const val TUNNEL_CONNECT_END = "tunnel.connect.end"
    const val TUNNEL_CONNECT_FAILED = "tunnel.connect.failed"
    const val TUNNEL_DISCONNECT = "tunnel.disconnect"
    const val VLESS_BRIDGE_START = "vless.bridge.start"
    const val VLESS_BRIDGE_STOP = "vless.bridge.stop"
    const val VLESS_BRIDGE_FAILED = "vless.bridge.failed"
    const val VLESS_XHTTP_ROTATE = "vless.xhttp.rotate"
    const val FAILOVER_SUSPECT = "failover.suspect"
    const val FAILOVER_CHECK_START = "failover.check.start"
    const val FAILOVER_CHECK_END = "failover.check.end"
    const val FAILOVER_RECONNECT_ATTEMPT = "failover.reconnect.attempt"
    const val FAILOVER_SERVER_SWITCH = "failover.server.switch"
    const val FAILOVER_PROBE_START = "failover.probe.start"
    const val FAILOVER_PROBE_END = "failover.probe.end"
    const val FAILOVER_SERVER_RETURN = "failover.server.return"
    const val SUBS_FETCH_START = "subs.fetch.start"
    const val SUBS_FETCH_END = "subs.fetch.end"
    const val SUBS_UPDATE_APPLIED = "subs.update.applied"

    // Network, DNS and system.
    const val NET_ADAPTER_CHANGE = "net.adapter.change"
    const val DNS_BOOTSTRAP_START = "dns.bootstrap.start"
    const val DNS_BOOTSTRAP_END = "dns.bootstrap.end"
    const val DNS_QUERY_PROXY = "dns.query.proxy"
    const val DNS_QUERY_FAILED = "dns.query.failed"
    const val SYS_PRIVILEGE_DENIED = "sys.privilege.denied"

    // Errors, watchdog, performance and diagnostics.
    const val RUNTIME_PANIC = "runtime.panic"
    const val WATCHDOG_GOROUTINE_STALLED = "watchdog.goroutine.stalled"
    const val LOG_LEVEL_CHANGE = "log.level.change"
    const val LOG_ROTATE = "log.rotate"
    const val LOG_BUFFER_DROPPED = "log.buffer.dropped"
    const val DIAG_EXPORT_START = "diag.export.start"
    const val DIAG_EXPORT_END = "diag.export.end"

    // ---- Android-only (events_android_catalog.go) ----

    // Lifecycle.
    const val APP_FOREGROUND = "app.foreground"
    const val APP_BACKGROUND = "app.background"
    const val APP_CONFIG_CHANGE = "app.config.change"
    const val APP_EXIT_PREVIOUS = "app.exit.previous"
    const val CONFIG_STORE_UNAVAILABLE = "config.store.unavailable"
    const val CONFIG_STORE_WIPED = "config.store.wiped"

    // UI.
    const val UI_SCREEN_LIFECYCLE = "ui.screen.lifecycle"
    const val UI_PROFILE_IMPORT_START = "ui.profile.import.start"
    const val UI_PROFILE_IMPORT_END = "ui.profile.import.end"
    const val UI_PROFILE_DELETE_START = "ui.profile.delete.start"
    const val UI_PROFILE_DELETE_END = "ui.profile.delete.end"
    const val UI_QR_SCAN_START = "ui.qr.scan.start"
    const val UI_QR_SCAN_END = "ui.qr.scan.end"
    const val UI_QR_GENERATE_START = "ui.qr.generate.start"
    const val UI_QR_GENERATE_END = "ui.qr.generate.end"

    // Tunnel and VLESS.
    const val TUNNEL_STATE_CHANGE = "tunnel.state.change"
    const val TUNNEL_TUN_ESTABLISH = "tunnel.tun.establish"
    const val TUNNEL_PERMISSION_RESULT = "tunnel.permission.result"
    const val TUNNEL_PERMISSION_REVOKE = "tunnel.permission.revoke"
    const val VLESS_XRAY_LOG = "vless.xray.log"

    // Routing.
    const val ROUTING_PACKAGE_CHANGE = "routing.package.change"

    // Network and DNS.
    const val NET_CAPABILITIES_CHANGE = "net.capabilities.change"
    const val NET_DNS_CHANGE = "net.dns.change"
    const val NET_LOST = "net.lost"
    const val NET_WATCH = "net.watch"
    const val NET_VPN_IGNORED = "net.vpn.ignored"

    // System and permissions.
    const val SYS_MEMORY_TRIM = "sys.memory.trim"
    const val SYS_MEMORY_LOW = "sys.memory.low"
    const val SYS_POWER_IDLE = "sys.power.idle"
    const val SYS_POWER_SAVE = "sys.power.save"
    const val SYS_PERMISSION_REQUEST = "sys.permission.request"
    const val SYS_PERMISSION_RESULT = "sys.permission.result"
    const val SYS_GEODATA_COPY = "sys.geodata.copy"
    const val SYS_CAMERA_ERROR = "sys.camera.error"

    // Log maintenance.
    const val LOG_CLEAR_START = "log.clear.start"
    const val LOG_CLEAR_END = "log.clear.end"
}
