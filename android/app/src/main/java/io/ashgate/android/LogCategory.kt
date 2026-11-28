package io.ashgate.android

/**
 * Subsystem that produced a log record.
 *
 * Pure Kotlin: no `android.*` imports, so it runs in plain JVM tests.
 */
enum class LogCategory {
    LIFECYCLE,
    UI,
    VPN,
    NET,
    ROUTING,
    ERROR,
    SYSTEM;

    companion object {
        /** Parses a category name; a few common aliases are accepted. */
        fun fromName(name: String?): LogCategory? {
            val trimmed = name?.trim() ?: return null
            if (trimmed.isEmpty()) return null
            for (category in LogCategory.entries) {
                if (category.name.equals(trimmed, ignoreCase = true)) return category
            }
            return when {
                "NETWORK".equals(trimmed, ignoreCase = true) -> NET
                "ROUTE".equals(trimmed, ignoreCase = true) -> ROUTING
                "TUNNEL".equals(trimmed, ignoreCase = true) -> VPN
                "APP".equals(trimmed, ignoreCase = true) -> LIFECYCLE
                else -> null
            }
        }
    }
}
