package app.ashgate.stress.net

import kotlin.math.ceil

/**
 * Pure-Kotlin latency and throughput calculations used by the load stress test.
 */
object MetricsMath {

    /**
     * Computes the [p]-th percentile (`0.0..100.0`) using nearest-rank ordering.
     * Returns `0L` if [values] is empty.
     */
    fun percentile(values: List<Long>, p: Double): Long {
        if (values.isEmpty()) return 0L
        require(p in 0.0..100.0) { "Percentile p must be in 0.0..100.0, got $p" }
        val sorted = values.sorted()
        if (p == 0.0) return sorted.first()
        val index = ceil((p / 100.0) * sorted.size).toInt().coerceIn(1, sorted.size) - 1
        return sorted[index]
    }

    /**
     * Converts [bytes] transferred over [durationMs] into megabits per second (Mbps).
     */
    fun mbps(bytes: Long, durationMs: Long): Double {
        if (bytes <= 0L || durationMs <= 0L) return 0.0
        return (bytes.toDouble() * 8.0) / (durationMs.toDouble() / 1000.0) / 1_000_000.0
    }

    /**
     * Computes error ratio in `0.0..1.0`, returning `0.0` when [total] <= 0.
     */
    fun errorRate(errors: Int, total: Int): Double {
        if (total <= 0) return 0.0
        return errors.coerceIn(0, total).toDouble() / total.toDouble()
    }
}
