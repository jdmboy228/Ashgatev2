package io.ashgate.android

import java.util.TimeZone
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** Unit tests for pure-Kotlin [LogDisplayFormatter] extracted from [LogsActivity]. */
class LogDisplayFormatterTest {

    @Test
    fun formatSizeCoversBytesKilobytesAndMegabytes() {
        assertEquals("0 Б", LogDisplayFormatter.formatSize(0L, "Б", "КБ", "МБ"))
        assertEquals("512 Б", LogDisplayFormatter.formatSize(512L, "Б", "КБ", "МБ"))
        assertEquals("1023 Б", LogDisplayFormatter.formatSize(1023L, "Б", "КБ", "МБ"))
        assertEquals("1.0 КБ", LogDisplayFormatter.formatSize(1024L, "Б", "КБ", "МБ"))
        assertEquals("12.5 КБ", LogDisplayFormatter.formatSize(12 * 1024L + 512L, "Б", "КБ", "МБ"))
        assertEquals("1.0 МБ", LogDisplayFormatter.formatSize(1024L * 1024L, "Б", "КБ", "МБ"))
        assertEquals("3.5 МБ", LogDisplayFormatter.formatSize((3.5 * 1024 * 1024).toLong(), "Б", "КБ", "МБ"))
    }

    @Test
    fun shortLocalTimeAndDisplayTimeFallback() {
        assertEquals("13:20:30.123", LogDisplayFormatter.shortLocalTime("2026-12-13T13:20:30.123+03:00"))
        assertEquals("10:20:30.123", LogDisplayFormatter.shortLocalTime("2026-12-13T10:20:30.123Z"))
        assertNull(LogDisplayFormatter.shortLocalTime(""))
        assertNull(LogDisplayFormatter.shortLocalTime("2026-12-13 13:20:30.123"))
        assertNull(LogDisplayFormatter.shortLocalTime("2026-12-13T13-20-30.123Z"))

        val msk = TimeZone.getTimeZone("GMT+03:00")
        val withLocal = LogRecord(
            ts = "2026-12-13T10:20:30.123Z",
            tsLocal = "2026-12-13T15:20:30.123+05:00",
            level = LogLevel.INFO,
            msg = "m",
            runId = "r1",
        )
        assertEquals("15:20:30.123", LogDisplayFormatter.displayTime(withLocal, msk))

        val utcOnly = withLocal.copy(tsLocal = "")
        assertEquals("13:20:30.123", LogDisplayFormatter.displayTime(utcOnly, msk))

        val malformed = withLocal.copy(ts = "not-a-timestamp", tsLocal = "")
        assertEquals("not-a-timestamp", LogDisplayFormatter.displayTime(malformed, msk))
    }

    @Test
    fun flatValueAndContextLineFormatting() {
        assertEquals("null", LogDisplayFormatter.flatValue(null))
        assertEquals("a b c d", LogDisplayFormatter.flatValue("a\rb\nc\td"))

        val full = LogRecord(
            ts = "2026-12-13T10:00:00.000Z",
            level = LogLevel.ERROR,
            event = LogEvents.TUNNEL_CONNECT_FAILED,
            msg = "failed",
            runId = "r1",
            opId = "op-1",
            connId = "conn-1",
            durationMs = 250L,
            result = "error",
            err = "timeout",
            errType = "IOException",
            errCode = "net:timeout",
            fields = linkedMapOf("host" to "a\nb"),
        )
        assertEquals(
            "event=tunnel.connect.failed  duration_ms=250  result=error  op_id=op-1  err_code=net:timeout  host=a b  err=timeout",
            LogDisplayFormatter.contextLine(full),
        )

        // Default log.message event is omitted; without connId, opId is not duplicated; errType used if err is null.
        val minimal = LogRecord(
            ts = "2026-12-13T10:00:00.000Z",
            level = LogLevel.INFO,
            event = LogEvents.LOG_MESSAGE,
            msg = "ok",
            runId = "r1",
            opId = "op-2",
            errType = "IllegalStateException",
        )
        assertEquals("err=IllegalStateException", LogDisplayFormatter.contextLine(minimal))
    }
}
