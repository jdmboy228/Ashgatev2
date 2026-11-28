package io.ashgate.android

/**
 * Per-key limiter that allows at most [maxPerWindow] events in a window of
 * [windowMs] and reports how many events were dropped since the last allowed
 * one, so the writer can record a single "suppressed N" line instead of N.
 *
 * Bounded by [maxKeys]: expired quiet keys are dropped first, then the least
 * recently seen key. Pure Kotlin, thread-safe.
 */
class LogRateLimiter(
    private val maxPerWindow: Int = 5,
    private val windowMs: Long = 1000L,
    private val maxKeys: Int = 256,
    private val clock: () -> Long = { System.currentTimeMillis() },
) {
    data class Decision(val allowed: Boolean, val suppressedSinceLast: Int)

    private class Entry(
        var windowStart: Long,
        var count: Int,
        var suppressed: Int,
        var lastSeen: Long,
    )

    private val lock = Any()
    private val entries = LinkedHashMap<String, Entry>()

    init {
        require(maxPerWindow >= 1) { "maxPerWindow must be at least 1" }
        require(windowMs > 0) { "windowMs must be positive" }
        require(maxKeys >= 1) { "maxKeys must be at least 1" }
    }

    fun check(key: String): Decision = synchronized(lock) {
        val now = clock()
        val entry = entries[key]
        when {
            entry == null -> {
                if (entries.size >= maxKeys) {
                    evictLocked(now)
                }
                entries[key] = Entry(windowStart = now, count = 1, suppressed = 0, lastSeen = now)
                Decision(allowed = true, suppressedSinceLast = 0)
            }

            now - entry.windowStart >= windowMs -> {
                val suppressed = entry.suppressed
                entry.windowStart = now
                entry.count = 1
                entry.suppressed = 0
                entry.lastSeen = now
                Decision(allowed = true, suppressedSinceLast = suppressed)
            }

            entry.count < maxPerWindow -> {
                entry.count++
                entry.lastSeen = now
                Decision(allowed = true, suppressedSinceLast = 0)
            }

            else -> {
                entry.suppressed++
                entry.lastSeen = now
                Decision(allowed = false, suppressedSinceLast = 0)
            }
        }
    }

    private fun evictLocked(now: Long) {
        val iterator = entries.entries.iterator()
        while (iterator.hasNext()) {
            val entry = iterator.next().value
            if (entry.suppressed == 0 && now - entry.windowStart >= windowMs) {
                iterator.remove()
            }
        }
        if (entries.size < maxKeys) return
        var oldestKey: String? = null
        var oldestSeen = Long.MAX_VALUE
        for ((key, entry) in entries) {
            if (entry.lastSeen < oldestSeen) {
                oldestSeen = entry.lastSeen
                oldestKey = key
            }
        }
        if (oldestKey != null) entries.remove(oldestKey)
    }
}
