package io.ashgate.android

import java.io.File
import java.io.IOException
import java.util.Locale

/** What produced the log bundle: the app, the device and this run. */
data class SummaryMeta(
    val appVersion: String,
    val versionCode: Long,
    val androidVersion: String,
    val sdkInt: Int,
    val abi: String,
    val deviceModel: String,
    val manufacturer: String,
    val runId: String,
    val logLevel: String,
    val collectedAt: String,
)

/** What one summary run looked at and found. */
data class SummaryStats(
    val totalRecords: Int,
    val filesAnalyzed: Int,
    val corruptLines: Int,
    val firstTs: String?,
    val lastTs: String?,
    val errorCount: Int,
    val warnCount: Int,
)

/** The rendered `summary.md` and the numbers that produced it. */
data class SummaryResult(
    val markdown: String,
    val stats: SummaryStats,
)

/**
 * Builds `summary.md` — the first file an AI agent or an engineer should read
 * in a diagnostic bundle.
 *
 * The section order and table shapes mirror `ashgate-src/internal/diag/summary.go`
 * so the desktop and Android bundles read alike. Every dynamic value goes
 * through [LogSanitizer.sanitizeText] and then [cell], so a secret never
 * reaches the Markdown and a value can never break a table.
 *
 * Pure Kotlin: no `android.*` and no `org.json.*` imports, so it runs in plain
 * JVM tests.
 */
object LogSummary {
    private const val DASH = "—"

    /** Same cap as the desktop header rows. */
    private const val HEADER_MAX = 300

    private const val UNKNOWN_SERVER = "(unknown)"

    private val FAILOVER_FAILURE_RESULTS = setOf("error", "timeout", "cancelled")
    private val BAD_EXIT_REASONS = setOf("crash", "crash_native", "anr", "low_memory")

    private val ANOMALY_KEYS = listOf(
        "anomaly",
        "dropped_count",
        "dropped_total",
        "operation",
        "elapsed_ms",
        "goroutines",
        "heap_alloc_bytes",
    )

    private const val LAST_ERRORS_LIMIT = 20
    private const val LAST_CRASHES_LIMIT = 10
    private const val SLOWEST_LIMIT = 10

    /**
     * Reads every file in [filesOldestFirst] (chronological order) and renders
     * the summary in a single streaming pass so even 25 MB of rotated logs keep
     * heap usage O(1) instead of retaining every parsed [LogRecord] in RAM. A
     * blank line is skipped; a line that is not a Schema v1 record counts as
     * corrupt; a vanished or rotating file keeps whatever was read so far
     * instead of failing the export.
     */
    fun generate(filesOldestFirst: List<File>, meta: SummaryMeta): SummaryResult {
        val acc = SummaryAccumulator()
        var filesAnalyzed = 0
        var corruptLines = 0
        for (file in filesOldestFirst) {
            if (!file.isFile) continue
            filesAnalyzed++
            try {
                file.bufferedReader(Charsets.UTF_8).use { reader ->
                    while (true) {
                        val line = reader.readLine() ?: break
                        if (line.isBlank()) continue
                        val record = LogFormatter.parseJsonLine(line)
                        if (record == null) corruptLines++ else acc.add(record)
                    }
                }
            } catch (_: IOException) {
                // The store may rotate or delete a file while it is read.
            }
        }
        return acc.finish(meta, filesAnalyzed, corruptLines)
    }

    /**
     * Renders the summary from already parsed [records]. Kept separate from
     * [generate] so plain JVM tests need no files.
     */
    fun generateFromRecords(
        records: List<LogRecord>,
        meta: SummaryMeta,
        filesAnalyzed: Int = 0,
        corruptLines: Int = 0,
    ): SummaryResult {
        val acc = SummaryAccumulator()
        for (record in records) {
            acc.add(record)
        }
        return acc.finish(meta, filesAnalyzed, corruptLines)
    }

    private class SummaryAccumulator {
        private var totalRecords = 0
        private var firstTs: String? = null
        private var lastTs: String? = null
        private var errorCount = 0
        private var warnCount = 0

        private val eventRows = LinkedHashMap<String, EventCount>()
        private val lastErrors = ArrayDeque<LogRecord>(LAST_ERRORS_LIMIT + 1)
        private val failoverRows = LinkedHashMap<String, FailoverCount>()
        private val seenFailures = HashSet<String>()
        private val lastCrashes = ArrayDeque<LogRecord>(LAST_CRASHES_LIMIT + 1)
        private val slowest = ArrayList<Pair<Int, LogRecord>>(SLOWEST_LIMIT + 1)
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
            if (seq == 0) {
                firstTs = record.ts.takeIf { it.isNotEmpty() }
            }
            lastTs = record.ts.takeIf { it.isNotEmpty() }

            // 1. Errors and warnings by event + last N errors.
            val isError = record.level == LogLevel.ERROR
            val isWarn = record.level == LogLevel.WARN
            if (isError) {
                errorCount++
                if (lastErrors.size >= LAST_ERRORS_LIMIT) lastErrors.removeFirst()
                lastErrors.addLast(record)
            } else if (isWarn) {
                warnCount++
            }
            if (isError || isWarn) {
                val key = record.event + "\u0000" + record.component
                val row = eventRows.getOrPut(key) { EventCount(record.event, record.component) }
                if (isError) row.errors++ else row.warns++
            }

            // 2. Failover and reconnects by server.
            val failedByCheck = record.event == LogEvents.FAILOVER_CHECK_END &&
                (record.result ?: "").lowercase(Locale.ROOT) in FAILOVER_FAILURE_RESULTS
            val failed = record.event == LogEvents.TUNNEL_CONNECT_FAILED || failedByCheck
            val attempt = record.event == LogEvents.FAILOVER_RECONNECT_ATTEMPT
            val switched = record.event == LogEvents.FAILOVER_SERVER_SWITCH
            val returned = record.event == LogEvents.FAILOVER_SERVER_RETURN
            val scheduled = attempt &&
                (stringField(record, "phase") ?: "").lowercase(Locale.ROOT) == "scheduled"
            if (!scheduled && (failed || attempt || switched || returned)) {
                val uniqueFailure = failed && seenFailures.add(failureKey(record))
                if (uniqueFailure || attempt || switched || returned) {
                    val row = failoverRow(failoverRows, record)
                    if (uniqueFailure) row.failures++
                    if (attempt) row.attempts++
                    if (switched) row.switches++
                    if (returned) row.returns++
                }
            }

            // 3. Panics and abnormal exits (bounded tail of 10).
            if (record.event == LogEvents.RUNTIME_PANIC ||
                (
                    record.event == LogEvents.APP_EXIT_PREVIOUS &&
                        isBadExitReason(stringField(record, "reason") ?: stringField(record, "exit_reason"))
                    )
            ) {
                if (lastCrashes.size >= LAST_CRASHES_LIMIT) lastCrashes.removeFirst()
                lastCrashes.addLast(record)
            }

            // 4. Slowest operations (bounded top 10, stable tie-break by seq).
            val dur = record.durationMs
            if (dur != null) {
                if (slowest.size < SLOWEST_LIMIT) {
                    slowest.add(seq to record)
                } else {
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
            }

            // 5. Performance and buffer anomalies.
            val anom = anomalyRows[record.event]
            if (anom != null &&
                !(record.event == LogEvents.SYS_MEMORY_TRIM && record.level.priority < LogLevel.WARN.priority)
            ) {
                anom.count++
                anom.latest = record
            }
        }

        private fun slowestBeats(a: Pair<Int, LogRecord>, b: Pair<Int, LogRecord>): Boolean {
            val da = a.second.durationMs ?: 0L
            val db = b.second.durationMs ?: 0L
            if (da != db) return da > db
            return a.first < b.first
        }

        fun finish(meta: SummaryMeta, filesAnalyzed: Int, corruptLines: Int): SummaryResult {
            val stats = SummaryStats(
                totalRecords = totalRecords,
                filesAnalyzed = filesAnalyzed,
                corruptLines = corruptLines,
                firstTs = firstTs,
                lastTs = lastTs,
                errorCount = errorCount,
                warnCount = warnCount,
            )
            val out = StringBuilder(4096)
            writeHeader(out, meta, stats)
            writeEventTable(out, eventRows)
            writeLastErrors(out, lastErrors, LAST_ERRORS_LIMIT)
            writeFailoverTable(out, failoverRows)
            writePanics(out, lastCrashes)
            slowest.sortWith { a, b ->
                val da = a.second.durationMs ?: 0L
                val db = b.second.durationMs ?: 0L
                when {
                    da != db -> db.compareTo(da)
                    else -> a.first.compareTo(b.first)
                }
            }
            writeSlowest(out, slowest.map { it.second }, SLOWEST_LIMIT)
            writeAnomalies(out, anomalyKinds, anomalyRows)
            return SummaryResult(out.toString(), stats)
        }
    }

    private fun writeHeader(out: StringBuilder, meta: SummaryMeta, stats: SummaryStats) {
        out.append("# Ashgate diagnostic summary\n\n")
        out.append("Read the error table first, then the failover table, then the slowest operations.\n\n")
        out.append("| Field | Value |\n")
        out.append("| --- | --- |\n")
        row(out, "Ashgate", orDash(meta.appVersion) + " (code " + meta.versionCode + ")")
        row(
            out,
            "Platform",
            "Android " + meta.androidVersion + " (API " + meta.sdkInt + ") · " +
                meta.abi + " · " + meta.manufacturer + " " + meta.deviceModel,
        )
        val period = if (stats.firstTs != null || stats.lastTs != null) {
            orDash(stats.firstTs) + " → " + orDash(stats.lastTs)
        } else {
            DASH
        }
        row(out, "Period", period)
        row(
            out,
            "Records",
            stats.totalRecords.toString() + " from " + stats.filesAnalyzed +
                " file(s), " + stats.corruptLines + " corrupt/skipped line(s)",
        )
        row(out, "Run ID", orDash(meta.runId))
        row(out, "Log level", orDash(meta.logLevel))
        row(out, "Collected", orDash(meta.collectedAt))
        out.append('\n')
    }

    private fun row(out: StringBuilder, key: String, value: String) {
        out.append("| ").append(key).append(" | ").append(cell(value, HEADER_MAX)).append(" |\n")
    }

    // -----------------------------------------------------------------------
    // Errors and warnings
    // -----------------------------------------------------------------------

    private class EventCount(val event: String, val component: String) {
        var errors = 0
        var warns = 0
        val total: Int get() = errors + warns
    }

    private fun writeEventTable(out: StringBuilder, rows: Map<String, EventCount>) {
        out.append("## Errors and warnings by event\n\n")
        if (rows.isEmpty()) {
            out.append("No warnings or errors were recorded.\n\n")
            return
        }
        val sorted = rows.values.sortedWith(
            compareByDescending<EventCount> { it.total }
                .thenBy { it.event }
                .thenBy { it.component },
        )
        out.append("| Event | Component | ERROR | WARN | Total |\n")
        out.append("| --- | --- | ---: | ---: | ---: |\n")
        for (row in sorted) {
            out.append("| ").append(cell(row.event, 80))
                .append(" | ").append(cell(row.component, 40))
                .append(" | ").append(row.errors)
                .append(" | ").append(row.warns)
                .append(" | ").append(row.total)
                .append(" |\n")
        }
        out.append('\n')
    }

    private fun writeLastErrors(out: StringBuilder, tail: Collection<LogRecord>, limit: Int) {
        out.append("## Last ").append(limit).append(" errors\n\n")
        if (tail.isEmpty()) {
            out.append("No errors were recorded.\n\n")
            return
        }
        out.append("| TS | Event | Component | op_id | conn_id | err_code | Error |\n")
        out.append("| --- | --- | --- | --- | --- | --- | --- |\n")
        for (record in tail) {
            val text = record.err?.takeIf { it.isNotEmpty() } ?: record.msg
            out.append("| ").append(cell(record.ts, 40))
                .append(" | ").append(cell(record.event, 60))
                .append(" | ").append(cell(record.component, 30))
                .append(" | ").append(code(record.opId))
                .append(" | ").append(code(record.connId))
                .append(" | ").append(code(record.errCode))
                .append(" | ").append(cell(text, 200))
                .append(" |\n")
        }
        out.append('\n')
    }

    // -----------------------------------------------------------------------
    // Failover
    // -----------------------------------------------------------------------

    private class FailoverCount(val server: String) {
        var switches = 0
        var attempts = 0
        var failures = 0
        var returns = 0
        val total: Int get() = switches + attempts + failures + returns
    }

    private fun writeFailoverTable(out: StringBuilder, rows: Map<String, FailoverCount>) {
        out.append("## Failover and reconnects by server\n\n")
        if (rows.isEmpty()) {
            out.append("No failover activity was recorded.\n\n")
            return
        }
        val sorted = rows.values.sortedWith(
            compareByDescending<FailoverCount> { it.total }.thenBy { it.server },
        )
        out.append("| Server | Switches | Reconnect attempts | Failures | Returns |\n")
        out.append("| --- | ---: | ---: | ---: | ---: |\n")
        for (row in sorted) {
            out.append("| ").append(cell(row.server, 120))
                .append(" | ").append(row.switches)
                .append(" | ").append(row.attempts)
                .append(" | ").append(row.failures)
                .append(" | ").append(row.returns)
                .append(" |\n")
        }
        out.append('\n')
    }

    private fun failoverRow(rows: MutableMap<String, FailoverCount>, record: LogRecord): FailoverCount {
        val server = serverOf(record)
        return rows.getOrPut(server) { FailoverCount(server) }
    }

    /** Identity of one failure: its session, or the record itself without one. */
    private fun failureKey(record: LogRecord): String {
        val conn = record.connId
        if (!conn.isNullOrEmpty()) return "conn:" + conn
        return record.event + "|" + (record.opId ?: "") + "|" + record.ts
    }

    // -----------------------------------------------------------------------
    // Panics and abnormal exits
    // -----------------------------------------------------------------------

    private fun writePanics(out: StringBuilder, tail: Collection<LogRecord>) {
        out.append("## Panics and crashes\n\n")
        if (tail.isEmpty()) {
            out.append("No panics or abnormal exits were recorded.\n\n")
            return
        }
        out.append("| TS | Event | Thread | Detail |\n")
        out.append("| --- | --- | --- | --- |\n")
        for (record in tail) {
            val detail = record.err?.takeIf { it.isNotEmpty() } ?: record.msg
            out.append("| ").append(cell(record.ts, 40))
                .append(" | ").append(cell(record.event, 40))
                .append(" | ").append(cell(orDash(record.thread), 40))
                .append(" | ").append(cell(detail, 200))
                .append(" |\n")
        }
        out.append('\n')
    }

    private fun isBadExitReason(reason: String?): Boolean {
        if (reason == null) return false
        return reason.trim().lowercase(Locale.ROOT) in BAD_EXIT_REASONS
    }

    // -----------------------------------------------------------------------
    // Slowest operations
    // -----------------------------------------------------------------------

    private fun writeSlowest(out: StringBuilder, top: List<LogRecord>, limit: Int) {
        out.append("## Slowest operations (top ").append(limit).append(")\n\n")
        if (top.isEmpty()) {
            out.append("No timed operations were recorded.\n\n")
            return
        }
        out.append("| Duration, ms | Event | Component | Result | op_id | conn_id | Message |\n")
        out.append("| ---: | --- | --- | --- | --- | --- | --- |\n")
        for (record in top) {
            out.append("| ").append(record.durationMs ?: 0L)
                .append(" | ").append(cell(record.event, 60))
                .append(" | ").append(cell(record.component, 30))
                .append(" | ").append(cell(orDash(record.result), 20))
                .append(" | ").append(code(record.opId))
                .append(" | ").append(code(record.connId))
                .append(" | ").append(cell(record.msg, 120))
                .append(" |\n")
        }
        out.append('\n')
    }

    // -----------------------------------------------------------------------
    // Performance keys
    // -----------------------------------------------------------------------

    private class AnomalyCount {
        var count = 0
        var latest: LogRecord? = null
    }

    private fun writeAnomalies(
        out: StringBuilder,
        kinds: List<String>,
        rows: Map<String, AnomalyCount>,
    ) {
        out.append("## Performance and buffer anomalies\n\n")
        var total = 0
        for (row in rows.values) total += row.count
        if (total == 0) {
            out.append("No performance anomalies recorded.\n\n")
            return
        }
        out.append("| Kind | Count | Latest |\n")
        out.append("| --- | ---: | --- |\n")
        for (kind in kinds) {
            val row = rows.getValue(kind)
            val latestRecord = row.latest
            val latest = if (latestRecord == null) DASH else latestRecord.ts + " " + anomalyDetail(latestRecord)
            out.append("| ").append(cell(kind, 60))
                .append(" | ").append(row.count)
                .append(" | ").append(cell(latest, 200))
                .append(" |\n")
        }
        out.append('\n')
    }

    private fun anomalyDetail(record: LogRecord): String {
        val parts = ArrayList<String>(ANOMALY_KEYS.size + 1)
        if (record.msg.isNotEmpty()) parts.add(record.msg)
        for (key in ANOMALY_KEYS) {
            val value = record.fields[key] ?: continue
            parts.add(key + "=" + value)
        }
        return parts.joinToString(" ")
    }

    // -----------------------------------------------------------------------
    // Cells and values
    // -----------------------------------------------------------------------

    /**
     * One Markdown table cell: sanitized, collapsed to a single line, pipes
     * escaped, and cut to [maxLen] code points with an ellipsis.
     */
    private fun cell(value: String?, maxLen: Int): String {
        var text = LogSanitizer.sanitizeText(value ?: "")
        text = text.replace("\r\n", " ")
            .replace('\r', ' ')
            .replace('\n', ' ')
            .replace('\t', ' ')
            .trim()
        text = text.replace("|", "\\|")
        if (maxLen <= 0) return text
        return truncateCodePoints(text, maxLen)
    }

    /** Truncates on a code-point boundary, as the desktop `cell` does with runes. */
    private fun truncateCodePoints(text: String, maxLen: Int): String {
        var count = 0
        var index = 0
        while (index < text.length && count < maxLen) {
            val codePoint = Character.codePointAt(text, index)
            index += Character.charCount(codePoint)
            count++
        }
        return if (index < text.length) text.substring(0, index) + "…" else text
    }

    /** An id in inline code; `—` when absent. */
    private fun code(value: String?): String {
        if (value.isNullOrEmpty()) return DASH
        return "`" + cell(value, 80).replace("`", "") + "`"
    }

    private fun orDash(value: String?): String = if (value.isNullOrBlank()) DASH else value

    private fun serverOf(record: LogRecord): String {
        val raw = stringField(record, "server")
            ?: stringField(record, "host")
            ?: stringField(record, "address")
            ?: return UNKNOWN_SERVER
        val sanitized = LogSanitizer.sanitizeText(raw).trim()
        if (sanitized.isEmpty()) return UNKNOWN_SERVER
        if (sanitized.contains('*') || sanitized.startsWith("[REDACTED")) return sanitized
        return LogSanitizer.maskServerAddr(sanitized)
    }

    private fun stringField(record: LogRecord, key: String): String? =
        record.fields[key]?.toString()?.takeIf { it.isNotBlank() }
}
