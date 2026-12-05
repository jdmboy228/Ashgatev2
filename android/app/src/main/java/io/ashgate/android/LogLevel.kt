package io.ashgate.android

/**
 * Severity of a structured log record, Schema v1.
 *
 * Schema v1 has exactly four levels — DEBUG, INFO, WARN and ERROR — the same
 * names `ashgate-src/internal/logging/levels.go` writes. [priority] grows with
 * severity, so a record passes a minimum when
 * `record.level.priority >= minLevel.priority`.
 *
 * Pure Kotlin: no `android.*` imports, so it runs in plain JVM tests.
 */
enum class LogLevel(val priority: Int, val shortName: String) {
    DEBUG(0, "DEBUG"),
    INFO(1, "INFO"),
    WARN(2, "WARN"),
    ERROR(3, "ERROR");

    companion object {
        /**
         * Parses a Schema v1 level name in any case. The 0.1.2 name
         * `VERBOSE` (and `V`) is accepted as an alias of [DEBUG] so a level
         * saved by an older build keeps working; `TRACE`, `INFORMATION`,
         * `WARNING` and `ERR` follow the core's parser.
         *
         * Returns null when the name is unknown.
         */
        fun fromName(name: String?): LogLevel? {
            val trimmed = name?.trim() ?: return null
            if (trimmed.isEmpty()) return null
            return when {
                trimmed.equals("DEBUG", ignoreCase = true) -> LogLevel.DEBUG
                trimmed.equals("TRACE", ignoreCase = true) -> LogLevel.DEBUG
                trimmed.equals("VERBOSE", ignoreCase = true) -> LogLevel.DEBUG
                trimmed.equals("V", ignoreCase = true) -> LogLevel.DEBUG
                trimmed.equals("INFO", ignoreCase = true) -> LogLevel.INFO
                trimmed.equals("INFORMATION", ignoreCase = true) -> LogLevel.INFO
                trimmed.equals("WARN", ignoreCase = true) -> LogLevel.WARN
                trimmed.equals("WARNING", ignoreCase = true) -> LogLevel.WARN
                trimmed.equals("ERROR", ignoreCase = true) -> LogLevel.ERROR
                trimmed.equals("ERR", ignoreCase = true) -> LogLevel.ERROR
                else -> LogLevel.entries.firstOrNull {
                    it.name.equals(trimmed, ignoreCase = true)
                }
            }
        }
    }
}
