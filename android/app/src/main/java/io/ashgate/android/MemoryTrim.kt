package io.ashgate.android

/**
 * Severity of an `onTrimMemory` callback.
 *
 * The levels are the numeric values of `ComponentCallbacks2`, copied here so
 * the mapping is pure Kotlin and runs in plain JVM tests. A hidden UI or a
 * routine background trim is not a warning: it is the system doing its job.
 * Only `RUNNING_CRITICAL` and `COMPLETE` mean memory pressure worth an ERROR;
 * every other non-critical level stays a WARN.
 */
object MemoryTrim {
    const val RUNNING_MODERATE = 5
    const val RUNNING_LOW = 10
    const val RUNNING_CRITICAL = 15
    const val UI_HIDDEN = 20
    const val BACKGROUND = 40
    const val MODERATE = 60
    const val COMPLETE = 80

    /** INFO for ordinary trims, ERROR for critical pressure, WARN otherwise. */
    fun levelFor(trimLevel: Int): LogLevel = when (trimLevel) {
        UI_HIDDEN, RUNNING_MODERATE, BACKGROUND -> LogLevel.INFO
        RUNNING_CRITICAL, COMPLETE -> LogLevel.ERROR
        else -> LogLevel.WARN
    }

    /** `sys.memory.low` for critical pressure, `sys.memory.trim` otherwise. */
    fun eventFor(trimLevel: Int): String =
        if (levelFor(trimLevel) == LogLevel.ERROR) {
            LogEvents.SYS_MEMORY_LOW
        } else {
            LogEvents.SYS_MEMORY_TRIM
        }
}
