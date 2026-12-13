package app.ashgate.stress.checks

import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Tracks tunnel hiccups (consecutive probe failures >= [failureThreshold])
 * and records the maximum observed recovery duration in milliseconds.
 *
 * Pure Kotlin and thread-safe; time is injectable for deterministic JVM tests.
 */
internal class RecoveryTracker(private val failureThreshold: Int = 3) {
    private val hiccupStartMs = AtomicLong(0L)
    private val maxRecoveryMs = AtomicLong(0L)
    private val consecutiveFailures = AtomicInteger(0)

    fun recordOutcome(success: Boolean, nowMs: Long = System.currentTimeMillis()) {
        if (success) {
            consecutiveFailures.set(0)
            val hStart = hiccupStartMs.getAndSet(0L)
            if (hStart > 0L) {
                val rec = (nowMs - hStart).coerceAtLeast(0L)
                while (true) {
                    val prev = maxRecoveryMs.get()
                    if (rec <= prev || maxRecoveryMs.compareAndSet(prev, rec)) break
                }
            }
        } else {
            val fails = consecutiveFailures.incrementAndGet()
            if (fails >= failureThreshold) {
                hiccupStartMs.compareAndSet(0L, nowMs)
            }
        }
    }

    fun maxRecoveryMs(): Long? = maxRecoveryMs.get().takeIf { it > 0L }
}
