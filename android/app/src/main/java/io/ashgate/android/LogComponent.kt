package io.ashgate.android

import java.util.Locale

/**
 * Subsystem that owns a Schema v1 log record, matching the `component` values
 * of `ashgate-src/internal/logging/events.go` and `events_android_catalog.go`.
 *
 * [wireName] is the exact string written to the `component` field: lowercase
 * and stable, because dashboards and support tooling match on it.
 *
 * Pure Kotlin: no `android.*` imports, so it runs in plain JVM tests.
 */
enum class LogComponent(val wireName: String) {
    APP("app"),
    CONFIG("config"),
    UI("ui"),
    SERVICE("service"),
    ROUTING("routing"),
    TUNNEL("tunnel"),
    VLESS("vless"),
    FAILOVER("failover"),
    SUBS("subs"),
    NETWORK("network"),
    DNS("dns"),
    DIAG("diag"),
    WATCHDOG("watchdog"),
    PERF("perf");

    companion object {
        /**
         * Parses a component name case-insensitively, accepting both the
         * Schema v1 wire name (`network`) and the enum name (`NETWORK`).
         *
         * The 0.1.2 categories of PR #9 are accepted as aliases so records
         * written by an older build still map onto Schema v1:
         * `LIFECYCLE` -> [APP], `VPN` -> [TUNNEL], `NET` -> [NETWORK],
         * `SYSTEM`/`ERROR` -> [DIAG].
         *
         * Returns null when the name is unknown.
         */
        fun fromName(name: String?): LogComponent? {
            val trimmed = name?.trim() ?: return null
            if (trimmed.isEmpty()) return null
            for (component in LogComponent.entries) {
                if (component.wireName.equals(trimmed, ignoreCase = true)) return component
                if (component.name.equals(trimmed, ignoreCase = true)) return component
            }
            return when (trimmed.uppercase(Locale.ROOT)) {
                "LIFECYCLE" -> LogComponent.APP
                "VPN" -> LogComponent.TUNNEL
                "NET" -> LogComponent.NETWORK
                "ROUTE" -> LogComponent.ROUTING
                "SYSTEM" -> LogComponent.DIAG
                "ERROR" -> LogComponent.DIAG
                else -> null
            }
        }

        /** True when [name] is a known component or legacy alias. */
        fun isKnown(name: String?): Boolean = fromName(name) != null
    }
}
