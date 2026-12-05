package io.ashgate.android

import java.io.File
import java.util.Locale
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * `summary.md` rendering: section set, table contents, corrupt-line counting
 * and the guarantee that no secret reaches the Markdown or breaks a table.
 * Mirrors `ashgate-src/internal/diag/summary.go` section shapes.
 */
class LogSummaryTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val meta = SummaryMeta(
        appVersion = "0.1.3",
        versionCode = 4L,
        androidVersion = "14",
        sdkInt = 34,
        abi = "arm64-v8a",
        deviceModel = "Pixel 8",
        manufacturer = "Google",
        runId = "run-1",
        logLevel = "DEBUG",
        collectedAt = "2026-11-28T10:00:00.000Z",
    )

    private fun ts(index: Int): String = String.format(
        Locale.ROOT,
        "2026-11-28T%02d:%02d:%02d.000Z",
        10 + index / 3600,
        (index / 60) % 60,
        index % 60,
    )

    private fun rec(
        ts: String,
        level: LogLevel,
        event: String = LogEvents.LOG_MESSAGE,
        component: String = LogComponent.APP.wireName,
        msg: String = "m",
        opId: String? = null,
        connId: String? = null,
        durationMs: Long? = null,
        result: String? = null,
        err: String? = null,
        errCode: String? = null,
        thread: String? = null,
        fields: Map<String, Any?> = emptyMap(),
    ): LogRecord = LogRecord(
        ts = ts,
        tsLocal = ts,
        level = level,
        event = event,
        component = component,
        msg = msg,
        runId = "run-1",
        opId = opId,
        connId = connId,
        durationMs = durationMs,
        result = result,
        err = err,
        errCode = errCode,
        thread = thread,
        fields = fields,
    )

    @Test
    fun generatesAllSectionsForPopulatedLog() {
        val records = ArrayList<LogRecord>()
        var i = 0

        // 25 errors: the "Last 20 errors" tail and the biggest event row.
        repeat(25) { n ->
            records.add(
                rec(
                    ts(i++), LogLevel.ERROR, LogEvents.TUNNEL_CONNECT_FAILED,
                    LogComponent.TUNNEL.wireName,
                    msg = "connect failed $n",
                    opId = "op-$n",
                    connId = "conn-$n",
                    err = "timeout",
                    errCode = "net:timeout",
                    fields = mapOf("server" to "203.0.113.10:443"),
                ),
            )
        }
        // 3 failed failover checks with a timeout result.
        repeat(3) {
            records.add(
                rec(
                    ts(i++), LogLevel.WARN, LogEvents.FAILOVER_CHECK_END,
                    LogComponent.FAILOVER.wireName,
                    msg = "check failed",
                    result = "timeout",
                    fields = mapOf("server" to "vpn-node1.example.com:443"),
                ),
            )
        }
        // 4 reconnect attempts on the same server.
        repeat(4) {
            records.add(
                rec(
                    ts(i++), LogLevel.INFO, LogEvents.FAILOVER_RECONNECT_ATTEMPT,
                    LogComponent.FAILOVER.wireName,
                    msg = "reconnect",
                    fields = mapOf("server" to "vpn-node1.example.com:443"),
                ),
            )
        }
        records.add(
            rec(
                ts(i++), LogLevel.ERROR, LogEvents.RUNTIME_PANIC, LogComponent.APP.wireName,
                msg = "panic: boom", err = "panic: boom", thread = "main",
            ),
        )
        records.add(
            rec(
                ts(i++), LogLevel.WARN, LogEvents.APP_EXIT_PREVIOUS, LogComponent.APP.wireName,
                msg = "previous exit", fields = mapOf("reason" to "anr"),
            ),
        )
        // 12 timed operations, top 10 of which must be the slowest.
        for (step in 1..12) {
            records.add(
                rec(
                    ts(i++), LogLevel.INFO, LogEvents.TUNNEL_CONNECT_END,
                    LogComponent.TUNNEL.wireName,
                    msg = "connected in ${step * 100}ms",
                    durationMs = step * 100L,
                    result = "ok",
                ),
            )
        }
        repeat(2) {
            records.add(
                rec(
                    ts(i++), LogLevel.WARN, LogEvents.WATCHDOG_GOROUTINE_STALLED,
                    LogComponent.WATCHDOG.wireName,
                    msg = "stalled", fields = mapOf("goroutines" to 42),
                ),
            )
        }
        records.add(
            rec(
                ts(i++), LogLevel.WARN, LogEvents.LOG_BUFFER_DROPPED, LogComponent.DIAG.wireName,
                msg = "dropped", fields = mapOf("dropped_count" to 7),
            ),
        )
        repeat(3) {
            records.add(
                rec(
                    ts(i++), LogLevel.WARN, LogEvents.SYS_MEMORY_LOW, LogComponent.DIAG.wireName,
                    msg = "memory low",
                ),
            )
        }
        repeat(2) {
            records.add(
                rec(ts(i++), LogLevel.INFO, LogEvents.LOG_MESSAGE, LogComponent.APP.wireName, msg = "hello"),
            )
        }

        val result = LogSummary.generateFromRecords(records, meta)
        val markdown = result.markdown

        // Statistics cover the whole batch in chronological order.
        assertEquals(54, result.stats.totalRecords)
        assertEquals(26, result.stats.errorCount)
        assertEquals(10, result.stats.warnCount)
        assertEquals("2026-11-28T10:00:00.000Z", result.stats.firstTs)
        assertEquals("2026-11-28T10:00:53.000Z", result.stats.lastTs)
        assertEquals(0, result.stats.filesAnalyzed)
        assertEquals(0, result.stats.corruptLines)

        // Every section is present.
        assertTrue(markdown.contains("# Ashgate diagnostic summary"))
        assertTrue(markdown.contains("## Errors and warnings by event"))
        assertTrue(markdown.contains("## Last 20 errors"))
        assertTrue(markdown.contains("## Failover and reconnects by server"))
        assertTrue(markdown.contains("## Panics and crashes"))
        assertTrue(markdown.contains("## Slowest operations (top 10)"))
        assertTrue(markdown.contains("## Performance and buffer anomalies"))

        // Event table: counts and sorting (total desc, then event name).
        val connectRow = "| tunnel.connect.failed | tunnel | 25 | 0 | 25 |"
        val checkRow = "| failover.check.end | failover | 0 | 3 | 3 |"
        val memoryRow = "| sys.memory.low | diag | 0 | 3 | 3 |"
        val watchdogRow = "| watchdog.goroutine.stalled | watchdog | 0 | 2 | 2 |"
        val appExitRow = "| app.exit.previous | app | 0 | 1 | 1 |"
        val logDropRow = "| log.buffer.dropped | diag | 0 | 1 | 1 |"
        val panicRow = "| runtime.panic | app | 1 | 0 | 1 |"
        for (row in listOf(connectRow, checkRow, memoryRow, watchdogRow, appExitRow, logDropRow, panicRow)) {
            assertTrue("missing event row: $row", markdown.contains(row))
        }
        assertTrue(markdown.indexOf(connectRow) < markdown.indexOf(checkRow))
        assertTrue(markdown.indexOf(checkRow) < markdown.indexOf(memoryRow))
        assertTrue(markdown.indexOf(memoryRow) < markdown.indexOf(watchdogRow))
        assertTrue(markdown.indexOf(watchdogRow) < markdown.indexOf(appExitRow))
        assertTrue(markdown.indexOf(appExitRow) < markdown.indexOf(logDropRow))
        assertTrue(markdown.indexOf(logDropRow) < markdown.indexOf(panicRow))

        // Last errors: only the final 20 are kept (op-0..op-5 dropped).
        assertTrue(markdown.contains("`op-6`"))
        assertTrue(markdown.contains("`op-24`"))
        assertFalse(markdown.contains("`op-0`"))
        assertFalse(markdown.contains("`op-5`"))
        assertTrue(markdown.contains("panic: boom"))

        // Failover: servers are masked and grouped.
        val publicRow = "| 203.0.*.*:443 | 0 | 0 | 25 | 0 |"
        val hostRow = "| v***.example.com:443 | 0 | 4 | 3 | 0 |"
        assertTrue(markdown.contains(publicRow))
        assertTrue(markdown.contains(hostRow))
        assertTrue(markdown.indexOf(publicRow) < markdown.indexOf(hostRow))

        // Panics include both the panic and the abnormal previous exit.
        assertTrue(markdown.contains("| runtime.panic |"))
        assertTrue(markdown.contains("| app.exit.previous |"))

        // Slowest operations: top 10 by descending duration.
        assertTrue(markdown.contains("| 1200 |"))
        assertTrue(markdown.contains("| 300 |"))
        assertFalse(markdown.contains("| 200 |"))
        assertFalse(markdown.contains("| 100 |"))
        assertTrue(markdown.indexOf("| 1200 |") < markdown.indexOf("| 1100 |"))
        assertTrue(markdown.indexOf("| 1100 |") < markdown.indexOf("| 300 |"))

        // Performance and buffer anomalies are counted per kind.
        assertTrue(markdown.contains("| watchdog.goroutine.stalled | 2 |"))
        assertTrue(markdown.contains("| log.buffer.dropped | 1 |"))
        assertTrue(markdown.contains("| sys.memory.low | 3 |"))
        assertTrue(markdown.contains("| sys.memory.trim | 0 |"))
    }

    @Test
    fun ignoresRoutineInfoMemoryTrims() {
        // A hidden UI or a background trim is INFO and normal lifecycle, so
        // it is not a performance anomaly.
        val records = listOf(
            rec(
                ts(0), LogLevel.INFO, LogEvents.SYS_MEMORY_TRIM, LogComponent.DIAG.wireName,
                msg = "memory trim", fields = mapOf("trim_level" to MemoryTrim.UI_HIDDEN),
            ),
            rec(
                ts(1), LogLevel.INFO, LogEvents.SYS_MEMORY_TRIM, LogComponent.DIAG.wireName,
                msg = "memory trim", fields = mapOf("trim_level" to MemoryTrim.BACKGROUND),
            ),
        )

        val markdown = LogSummary.generateFromRecords(records, meta).markdown

        assertTrue(markdown.contains("No performance anomalies recorded."))
        assertFalse(markdown.contains("| sys.memory.trim |"))
    }

    @Test
    fun countsWarnAndErrorMemoryTrimsAsAnomalies() {
        val records = listOf(
            rec(
                ts(0), LogLevel.WARN, LogEvents.SYS_MEMORY_TRIM, LogComponent.DIAG.wireName,
                msg = "memory trim", fields = mapOf("trim_level" to 60),
            ),
            rec(
                ts(1), LogLevel.ERROR, LogEvents.SYS_MEMORY_TRIM, LogComponent.DIAG.wireName,
                msg = "memory trim", fields = mapOf("trim_level" to MemoryTrim.COMPLETE),
            ),
            // An INFO trim in the same batch is still not counted.
            rec(
                ts(2), LogLevel.INFO, LogEvents.SYS_MEMORY_TRIM, LogComponent.DIAG.wireName,
                msg = "memory trim", fields = mapOf("trim_level" to MemoryTrim.UI_HIDDEN),
            ),
        )

        val markdown = LogSummary.generateFromRecords(records, meta).markdown

        assertTrue(markdown.contains("| sys.memory.trim | 2 |"))
        assertFalse(markdown.contains("No performance anomalies recorded."))
    }

    @Test
    fun countsOneFailurePerConnection() {
        val records = listOf(
            // One session: the connect failure and the failed probe are the
            // same fact.
            rec(
                ts(0), LogLevel.ERROR, LogEvents.TUNNEL_CONNECT_FAILED,
                LogComponent.TUNNEL.wireName,
                connId = "conn-a",
                result = "error",
                fields = mapOf("server" to "203.0.113.10:443"),
            ),
            rec(
                ts(1), LogLevel.WARN, LogEvents.FAILOVER_CHECK_END,
                LogComponent.FAILOVER.wireName,
                connId = "conn-a",
                result = "timeout",
                fields = mapOf("server" to "203.0.113.10:443"),
            ),
            // A second session is a second failure.
            rec(
                ts(2), LogLevel.ERROR, LogEvents.TUNNEL_CONNECT_FAILED,
                LogComponent.TUNNEL.wireName,
                connId = "conn-b",
                result = "error",
                fields = mapOf("server" to "203.0.113.10:443"),
            ),
        )

        val markdown = LogSummary.generateFromRecords(records, meta).markdown

        assertTrue(
            markdown.contains("| 203.0.*.*:443 | 0 | 0 | 2 | 0 |"),
        )
    }

    @Test
    fun countsOnlyExecutedReconnects() {
        val records = listOf(
            rec(
                ts(0), LogLevel.DEBUG, LogEvents.FAILOVER_RECONNECT_ATTEMPT,
                LogComponent.FAILOVER.wireName,
                msg = "scheduled",
                fields = mapOf(
                    "server" to "vpn-node1.example.com:443",
                    "phase" to "scheduled",
                ),
            ),
            rec(
                ts(1), LogLevel.INFO, LogEvents.FAILOVER_RECONNECT_ATTEMPT,
                LogComponent.FAILOVER.wireName,
                msg = "executed",
                fields = mapOf(
                    "server" to "vpn-node1.example.com:443",
                    "phase" to "executed",
                ),
            ),
            // An old record without phase is an executed attempt.
            rec(
                ts(2), LogLevel.INFO, LogEvents.FAILOVER_RECONNECT_ATTEMPT,
                LogComponent.FAILOVER.wireName,
                msg = "old",
                fields = mapOf("server" to "vpn-node1.example.com:443"),
            ),
        )

        val markdown = LogSummary.generateFromRecords(records, meta).markdown

        assertTrue(
            markdown.contains("| v***.example.com:443 | 0 | 2 | 0 | 0 |"),
        )
    }

    @Test
    fun groupsFailoverByServerAndUsesUnknownOnlyWhenAbsent() {
        val records = listOf(
            rec(
                ts(0), LogLevel.INFO, LogEvents.FAILOVER_RECONNECT_ATTEMPT,
                LogComponent.FAILOVER.wireName,
                msg = "with server",
                fields = mapOf(
                    "server" to "vpn-node1.example.com:443",
                    "phase" to "executed",
                ),
            ),
            rec(
                ts(1), LogLevel.INFO, LogEvents.FAILOVER_RECONNECT_ATTEMPT,
                LogComponent.FAILOVER.wireName,
                msg = "no server",
                fields = mapOf("phase" to "executed"),
            ),
        )

        val markdown = LogSummary.generateFromRecords(records, meta).markdown

        assertTrue(
            markdown.contains("| v***.example.com:443 | 0 | 1 | 0 | 0 |"),
        )
        assertTrue(
            markdown.contains("| (unknown) | 0 | 1 | 0 | 0 |"),
        )
    }

    @Test
    fun readsFilesAndCountsCorruptLines() {
        val first = File(tmp.root, "ashgate.1.jsonl")
        first.writeText(
            LogFormatter.toJsonLine(rec("2026-11-28T10:00:00.000Z", LogLevel.INFO, msg = "a")) + "\n" +
                "\n" +
                "not json at all\n" +
                LogFormatter.toJsonLine(rec("2026-11-28T10:00:01.000Z", LogLevel.WARN, msg = "b")) + "\n",
            Charsets.UTF_8,
        )
        val second = File(tmp.root, "ashgate.jsonl")
        second.writeText(
            LogFormatter.toJsonLine(
                rec("2026-11-28T10:00:02.000Z", LogLevel.ERROR, msg = "c", err = "boom"),
            ) + "\n",
            Charsets.UTF_8,
        )
        val missing = File(tmp.root, "missing.jsonl")

        val result = LogSummary.generate(listOf(first, missing, second), meta)

        assertEquals(2, result.stats.filesAnalyzed)
        assertEquals(3, result.stats.totalRecords)
        assertEquals(1, result.stats.corruptLines)
        assertEquals("2026-11-28T10:00:00.000Z", result.stats.firstTs)
        assertEquals("2026-11-28T10:00:02.000Z", result.stats.lastTs)
        assertTrue(
            result.markdown.contains("3 from 2 file(s), 1 corrupt/skipped line(s)"),
        )
    }

    @Test
    fun handlesEmptyLogsCleanly() {
        val result = LogSummary.generateFromRecords(emptyList(), meta)
        val markdown = result.markdown

        assertEquals(0, result.stats.totalRecords)
        assertEquals(0, result.stats.errorCount)
        assertEquals(0, result.stats.warnCount)
        assertNull(result.stats.firstTs)
        assertNull(result.stats.lastTs)

        assertTrue(markdown.contains("# Ashgate diagnostic summary"))
        assertTrue(markdown.contains("| Period | — |"))
        assertTrue(markdown.contains("No warnings or errors were recorded."))
        assertTrue(markdown.contains("No errors were recorded."))
        assertTrue(markdown.contains("No failover activity was recorded."))
        assertTrue(markdown.contains("No panics or abnormal exits were recorded."))
        assertTrue(markdown.contains("No timed operations were recorded."))
        assertTrue(markdown.contains("No performance anomalies recorded."))
    }

    @Test
    fun neverLeaksSecretsInSummary() {
        val uuid = "11111111-2222-4333-8444-555555555555"
        val proxyLink = "vless://$uuid@secret.example.com:443?pbk=SUPERSECRETKEY&sid=deadbeef"
        val subUrl = "https://panel.example.com/sub/MySecretSubToken123"

        val records = listOf(
            rec(
                "2026-11-28T10:00:00.000Z", LogLevel.ERROR, LogEvents.TUNNEL_CONNECT_FAILED,
                LogComponent.TUNNEL.wireName,
                msg = "boom",
                err = "$proxyLink password=hunter2 line a|b\nnext line",
                errCode = "net:timeout",
                fields = mapOf("server" to proxyLink),
            ),
            rec(
                "2026-11-28T10:00:01.000Z", LogLevel.INFO, LogEvents.LOG_MESSAGE,
                LogComponent.APP.wireName,
                msg = "plain",
            ),
        )

        val result = LogSummary.generateFromRecords(records, meta.copy(deviceModel = subUrl))
        val markdown = result.markdown

        val secrets = listOf(
            uuid,
            "SUPERSECRETKEY",
            "deadbeef",
            "MySecretSubToken123",
            "hunter2",
            "secret.example.com",
            "panel.example.com",
        )
        for (secret in secrets) {
            assertFalse("summary leaked $secret", markdown.contains(secret))
        }

        // Redaction markers appear and the pipe/newline do not break a table.
        assertTrue(markdown.contains(LogSanitizer.REDACTED_PROXY_LINK))
        assertTrue(markdown.contains(LogSanitizer.REDACTED_SUB_URL))
        assertTrue(markdown.contains("a\\|b"))

        for (line in markdown.split("\n")) {
            if (line.startsWith("|")) {
                assertTrue("broken table row: $line", line.endsWith("|"))
            }
        }
    }
}
