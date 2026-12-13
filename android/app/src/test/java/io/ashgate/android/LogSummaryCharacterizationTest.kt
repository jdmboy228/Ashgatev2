package io.ashgate.android

import java.util.Locale
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Characterization tests for [LogSummary] accumulator edge cases prior to
 * decomposing `SummaryAccumulator.add` in S1.
 */
class LogSummaryCharacterizationTest {

    private val meta = SummaryMeta(
        appVersion = "0.1.10",
        versionCode = 9L,
        androidVersion = "14",
        sdkInt = 34,
        abi = "arm64-v8a",
        deviceModel = "Pixel",
        manufacturer = "Test",
        runId = "run-char",
        logLevel = "INFO",
        collectedAt = "2026-12-13T10:00:00.000Z",
    )

    private fun rec(
        ts: String,
        level: LogLevel = LogLevel.INFO,
        event: String = LogEvents.LOG_MESSAGE,
        component: String = LogComponent.APP.wireName,
        msg: String = "msg",
        opId: String? = null,
        connId: String? = null,
        durationMs: Long? = null,
        result: String? = null,
        err: String? = null,
        thread: String? = null,
        fields: Map<String, Any?> = emptyMap(),
    ) = LogRecord(
        ts = ts,
        tsLocal = ts,
        level = level,
        event = event,
        component = component,
        msg = msg,
        runId = "run-char",
        opId = opId,
        connId = connId,
        durationMs = durationMs,
        result = result,
        err = err,
        thread = thread,
        fields = fields,
    )

    @Test
    fun failoverDeduplicatesByConnIdAndIgnoresScheduledAttemptsAndOkChecks() {
        val records = listOf(
            // Same connId -> counts as 1 failure total
            rec("2026-12-13T10:00:01.000Z", LogLevel.ERROR, LogEvents.TUNNEL_CONNECT_FAILED, connId = "c1", fields = mapOf("server" to "198.51.100.7:443")),
            rec("2026-12-13T10:00:02.000Z", LogLevel.WARN, LogEvents.FAILOVER_CHECK_END, connId = "c1", result = "timeout", fields = mapOf("server" to "198.51.100.7:443")),
            // OK check -> not counted
            rec("2026-12-13T10:00:03.000Z", LogLevel.INFO, LogEvents.FAILOVER_CHECK_END, connId = "c2", result = "ok", fields = mapOf("server" to "198.51.100.7:443")),
            // Scheduled reconnect -> ignored
            rec("2026-12-13T10:00:04.000Z", LogLevel.INFO, LogEvents.FAILOVER_RECONNECT_ATTEMPT, fields = mapOf("server" to "198.51.100.7:443", "phase" to "SCHEDULED")),
            // Actual reconnect attempt, switch, and return -> each counted once
            rec("2026-12-13T10:00:05.000Z", LogLevel.INFO, LogEvents.FAILOVER_RECONNECT_ATTEMPT, fields = mapOf("server" to "198.51.100.7:443", "phase" to "running")),
            rec("2026-12-13T10:00:06.000Z", LogLevel.INFO, LogEvents.FAILOVER_SERVER_SWITCH, fields = mapOf("host" to "198.51.100.7:443")),
            rec("2026-12-13T10:00:07.000Z", LogLevel.INFO, LogEvents.FAILOVER_SERVER_RETURN, fields = mapOf("address" to "198.51.100.7:443")),
        )

        val summary = LogSummary.generateFromRecords(records, meta)
        // Masked server has 1 switch, 1 attempt, 1 failure, 1 return.
        assertTrue(summary.markdown.contains("| 198.51.*.*:443 | 1 | 1 | 1 | 1 |"))
    }

    @Test
    fun slowestTopTenBreaksTiesByEarliestSequenceNumber() {
        val records = (1..15).map { idx ->
            rec(
                ts = String.format(Locale.ROOT, "2026-12-13T10:00:%02d.000Z", idx),
                event = "op.timed",
                msg = "op-$idx",
                durationMs = 500L,
            )
        }
        val md = LogSummary.generateFromRecords(records, meta).markdown
        // First 10 equal-duration records must win over 11..15.
        for (i in 1..10) {
            assertTrue("Expected op-$i in top 10", md.contains("| op-$i |"))
        }
        for (i in 11..15) {
            assertFalse("Unexpected op-$i in top 10", md.contains("| op-$i |"))
        }
    }

    @Test
    fun badExitReasonsAndMemoryTrimLevelFiltering() {
        val records = listOf(
            rec("2026-12-13T10:00:01.000Z", LogLevel.INFO, LogEvents.APP_EXIT_PREVIOUS, msg = "normal", fields = mapOf("reason" to "user_requested")),
            rec("2026-12-13T10:00:02.000Z", LogLevel.WARN, LogEvents.APP_EXIT_PREVIOUS, msg = "anr exit", fields = mapOf("exit_reason" to " ANR ")),
            rec("2026-12-13T10:00:03.000Z", LogLevel.INFO, LogEvents.SYS_MEMORY_TRIM, msg = "routine trim"),
            rec("2026-12-13T10:00:04.000Z", LogLevel.WARN, LogEvents.SYS_MEMORY_TRIM, msg = "critical trim", fields = mapOf("anomaly" to "low_mem")),
        )

        val md = LogSummary.generateFromRecords(records, meta).markdown
        assertFalse(md.contains("normal"))
        assertTrue(md.contains("anr exit"))
        assertTrue(md.contains("| sys.memory.trim | 1 | 2026-12-13T10:00:04.000Z critical trim anomaly=low_mem |"))
    }

    @Test
    fun pipeEscapingAndUnicodeCodePointTruncationPreserveSurrogatePairs() {
        val emojiMsg = "pipe|char " + "\uD83D\uDE00".repeat(130)
        val records = listOf(
            rec("2026-12-13T10:00:01.000Z", LogLevel.INFO, "op.slow", msg = emojiMsg, durationMs = 100L),
        )
        val md = LogSummary.generateFromRecords(records, meta).markdown
        assertTrue(md.contains("pipe\\|char"))
        assertTrue(md.contains("…"))
        // Ensure no lone high surrogate exists anywhere in output.
        for (i in md.indices) {
            if (Character.isHighSurrogate(md[i])) {
                assertTrue(i + 1 < md.length && Character.isLowSurrogate(md[i + 1]))
            }
        }
        assertEquals(0, LogSummary.generateFromRecords(emptyList(), meta).stats.totalRecords)
    }
}
