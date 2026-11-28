package io.ashgate.android

/**
 * Severity of a structured log record. [priority] grows with severity, so a
 * record passes a minimum when `record.level.priority >= minLevel.priority`.
 *
 * Pure Kotlin: no `android.*` imports, so it runs in plain JVM tests.
 */
enum class LogLevel(val priority: Int, val shortName: String) {
    VERBOSE(0, "VERBOSE"),
    DEBUG(1, "DEBUG"),
    INFO(2, "INFO"),
    WARN(3, "WARN"),
    ERROR(4, "ERROR");

    companion object {
        /** Parses a level name ("info", "WARNING", "WARN", ...); null when unknown. */
        fun fromName(name: String?): LogLevel? {
            val trimmed = name?.trim() ?: return null
            if (trimmed.isEmpty()) return null
            for (level in LogLevel.entries) {
                if (level.name.equals(trimmed, ignoreCase = true)) return level
                if (level.shortName.equals(trimmed, ignoreCase = true)) return level
            }
            if ("WARNING".equals(trimmed, ignoreCase = true)) return WARN
            return null
        }
    }
}
