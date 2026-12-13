package io.ashgate.android

import java.util.Locale

internal class EventCount(val event: String, val component: String) {
    var errors = 0
    var warns = 0
    val total: Int get() = errors + warns
}

internal class FailoverCount(val server: String) {
    var switches = 0
    var attempts = 0
    var failures = 0
    var returns = 0
    val total: Int get() = switches + attempts + failures + returns
}

internal class AnomalyCount {
    var count = 0
    var latest: LogRecord? = null
}

internal data class AccumulatedSummary(
    val stats: SummaryStats,
    val eventRows: Map<String, EventCount>,
    val lastErrors: List<LogRecord>,
    val failoverRows: Map<String, FailoverCount>,
    val lastCrashes: List<LogRecord>,
    val slowest: List<LogRecord>,
    val anomalyKinds: List<String>,
    val anomalyRows: Map<String, AnomalyCount>,
)

/**
 * Single-pass streaming accumulator for [LogSummary], keeping heap usage O(1)
 * even on large rotated log archives.
 */
internal class SummaryAccumulator(
    private val lastErrorsLimit: Int,
    private val lastCrashesLimit: Int,
    private val slowestLimit: Int,
) {
    private var totalRecords = 0
    private var firstTs: String? = null
    private var lastTs: String? = null
    private var errorCount = 0
    private var warnCount = 0

    private val eventRows = LinkedHashMap<String, EventCount>()
    private val lastErrors = ArrayDeque<LogRecord>(lastErrorsLimit + 1)
    private val failoverRows = LinkedHashMap<String, FailoverCount>()
    private val seenFailures = HashSet<String>()
    private val lastCrashes = ArrayDeque<LogRecord>(lastCrashesLimit + 1)
    private val slowest = ArrayList<Pair<Int, LogRecord>>(slowestLimit + 1)
    private val anomalyKinds = listOf(
        LogEvents.WATCHDOG_GOROUTINE_STALLED,
        LogEvents.LOG_BUFFER_DROPPED,
        LogEvents.SYS_MEMORY_LOW,
        LogEvents.SYS_MEMORY_TRIM,
    )
    private val anomalyRows = LinkedHashMap<String, AnomalyCount>(anomalyKinds.size).apply {
        for (kind in anomalyKinds) put(kind, AnomalyCount())
    }

    fun add(record: LogRecord) {
        val seq = totalRecords++
        val ts = record.ts.takeIf { it.isNotEmpty() }
        if (seq == 0) firstTs = ts
        lastTs = ts

        recordErrorOrWarn(record)
        recordFailover(record)
        recordCrash(record)
        recordSlowest(seq, record)
        recordAnomaly(record)
    }

    fun snapshot(filesAnalyzed: Int, corruptLines: Int): AccumulatedSummary {
        val stats = SummaryStats(
            totalRecords = totalRecords,
            filesAnalyzed = filesAnalyzed,
            corruptLines = corruptLines,
            firstTs = firstTs,
            lastTs = lastTs,
            errorCount = errorCount,
            warnCount = warnCount,
        )
        slowest.sortWith { a, b ->
            val da = a.second.durationMs ?: 0L
            val db = b.second.durationMs ?: 0L
            when {
                da != db -> db.compareTo(da)
                else -> a.first.compareTo(b.first)
            }
        }
        return AccumulatedSummary(
            stats = stats,
            eventRows = eventRows,
            lastErrors = lastErrors.toList(),
            failoverRows = failoverRows,
            lastCrashes = lastCrashes.toList(),
            slowest = slowest.map { it.second },
            anomalyKinds = anomalyKinds,
            anomalyRows = anomalyRows,
        )
    }

    private fun recordErrorOrWarn(record: LogRecord) {
        val isError = record.level == LogLevel.ERROR
        val isWarn = record.level == LogLevel.WARN
        if (!isError && !isWarn) return

        if (isError) {
            errorCount++
            if (lastErrors.size >= lastErrorsLimit) lastErrors.removeFirst()
            lastErrors.addLast(record)
        } else {
            warnCount++
        }
        val key = record.event + "\u0000" + record.component
        val row = eventRows.getOrPut(key) { EventCount(record.event, record.component) }
        if (isError) row.errors++ else row.warns++
    }

    private fun recordFailover(record: LogRecord) {
        val failedByCheck = record.event == LogEvents.FAILOVER_CHECK_END &&
            (record.result ?: "").lowercase(Locale.ROOT) in FAILOVER_FAILURE_RESULTS
        val failed = record.event == LogEvents.TUNNEL_CONNECT_FAILED || failedByCheck
        val attempt = record.event == LogEvents.FAILOVER_RECONNECT_ATTEMPT
        val switched = record.event == LogEvents.FAILOVER_SERVER_SWITCH
        val returned = record.event == LogEvents.FAILOVER_SERVER_RETURN
        val scheduled = attempt &&
            (stringField(record, "phase") ?: "").lowercase(Locale.ROOT) == "scheduled"
        if (scheduled || !(failed || attempt || switched || returned)) return

        val uniqueFailure = failed && seenFailures.add(failureKey(record))
        if (!(uniqueFailure || attempt || switched || returned)) return

        val server = serverOf(record)
        val row = failoverRows.getOrPut(server) { FailoverCount(server) }
        if (uniqueFailure) row.failures++
        if (attempt) row.attempts++
        if (switched) row.switches++
        if (returned) row.returns++
    }

    private fun recordCrash(record: LogRecord) {
        val isPanic = record.event == LogEvents.RUNTIME_PANIC
        val isBadExit = record.event == LogEvents.APP_EXIT_PREVIOUS &&
            isBadExitReason(stringField(record, "reason") ?: stringField(record, "exit_reason"))
        if (!isPanic && !isBadExit) return

        if (lastCrashes.size >= lastCrashesLimit) lastCrashes.removeFirst()
        lastCrashes.addLast(record)
    }

    private fun recordSlowest(seq: Int, record: LogRecord) {
        if (record.durationMs == null) return
        if (slowest.size < slowestLimit) {
            slowest.add(seq to record)
            return
        }
        var worstIdx = 0
        for (i in 1 until slowest.size) {
            if (slowestBeats(slowest[worstIdx], slowest[i])) {
                worstIdx = i
            }
        }
        val cand = seq to record
        if (slowestBeats(cand, slowest[worstIdx])) {
            slowest[worstIdx] = cand
        }
    }

    private fun recordAnomaly(record: LogRecord) {
        val anom = anomalyRows[record.event] ?: return
        if (record.event == LogEvents.SYS_MEMORY_TRIM && record.level.priority < LogLevel.WARN.priority) return
        anom.count++
        anom.latest = record
    }

    private fun slowestBeats(a: Pair<Int, LogRecord>, b: Pair<Int, LogRecord>): Boolean {
        val da = a.second.durationMs ?: 0L
        val db = b.second.durationMs ?: 0L
        if (da != db) return da > db
        return a.first < b.first
    }

    private companion object {
        const val UNKNOWN_SERVER = "(unknown)"
        val FAILOVER_FAILURE_RESULTS = setOf("error", "timeout", "cancelled")
        val BAD_EXIT_REASONS = setOf("crash", "crash_native", "anr", "low_memory")

        fun failureKey(record: LogRecord): String {
            val conn = record.connId
            if (!conn.isNullOrEmpty()) return "conn:" + conn
            return record.event + "|" + (record.opId ?: "") + "|" + record.ts
        }

        fun isBadExitReason(reason: String?): Boolean {
            if (reason == null) return false
            return reason.trim().lowercase(Locale.ROOT) in BAD_EXIT_REASONS
        }

        fun serverOf(record: LogRecord): String {
            val raw = stringField(record, "server")
                ?: stringField(record, "host")
                ?: stringField(record, "address")
                ?: return UNKNOWN_SERVER
            val sanitized = LogSanitizer.sanitizeText(raw).trim()
            if (sanitized.isEmpty()) return UNKNOWN_SERVER
            if (sanitized.contains('*') || sanitized.startsWith("[REDACTED")) return sanitized
            return LogSanitizer.maskServerAddr(sanitized)
        }

        fun stringField(record: LogRecord, key: String): String? =
            record.fields[key]?.toString()?.takeIf { it.isNotBlank() }
    }
}
