package io.ashgate.android

import java.util.TimeZone
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Characterization tests for [LogFormatter] and its embedded JSON codec
 * prior to extracting `SimpleJson.kt` in S1.
 */
class LogFormatterCharacterizationTest {

    @Test
    fun formatTimestampsUtcAndLocalOffsets() {
        val epoch = 1_764_325_230_123L // 2025-11-28T10:20:30.123Z
        assertEquals("2025-11-28T10:20:30.123Z", LogFormatter.formatTimestamp(epoch))
        assertEquals(
            "2025-11-28T10:20:30.123+00:00",
            LogFormatter.formatLocalTimestamp(epoch, TimeZone.getTimeZone("UTC")),
        )
        assertEquals(
            "2025-11-28T13:20:30.123+03:00",
            LogFormatter.formatLocalTimestamp(epoch, TimeZone.getTimeZone("GMT+03:00")),
        )
        assertEquals(
            "2025-11-28T06:50:30.123-03:30",
            LogFormatter.formatLocalTimestamp(epoch, TimeZone.getTimeZone("GMT-03:30")),
        )
    }

    @Test
    fun roundTripFullSchemaV1RecordWithEscapesAndCollections() {
        val original = LogRecord(
            ts = "2026-11-28T10:20:30.123Z",
            tsLocal = "2026-11-28T13:20:30.123+03:00",
            level = LogLevel.ERROR,
            event = LogEvents.TUNNEL_CONNECT_FAILED,
            component = LogComponent.TUNNEL.wireName,
            msg = "line1\nline2\t\"quoted\"\\slash\b\u000C\u0001",
            runId = "run-42",
            pid = 1234,
            opId = "op-7",
            connId = "conn-9",
            parentId = "op-6",
            thread = "ashgate-worker",
            durationMs = 456L,
            result = "error",
            err = "dial timeout",
            errType = "SocketTimeoutException",
            errCode = "net:timeout",
            errChain = listOf("outer", "inner"),
            stack = "at Foo.bar(Foo.kt:10)",
            fields = linkedMapOf(
                "count" to 7,
                "big" to 5_000_000_000L,
                "ratio" to 1.25,
                "flag" to true,
                "nil" to null,
                "nested" to mapOf("k" to "v"),
                "list" to listOf("a", 2, false),
                "arr" to arrayOf("x", "y"),
                "nan" to Double.NaN,
                "inf" to Float.POSITIVE_INFINITY,
            ),
        )

        val line = LogFormatter.toJsonLine(original)
        assertTrue("JSON line must not contain raw newlines", !line.contains('\n') && !line.contains('\r'))
        assertTrue(line.contains("""\u0001"""))
        assertTrue(line.contains(""""nan":"NaN""""))
        assertTrue(line.contains(""""inf":"Infinity""""))

        val parsed = LogFormatter.parseJsonLine(line)!!
        assertEquals(original.ts, parsed.ts)
        assertEquals(original.tsLocal, parsed.tsLocal)
        assertEquals(original.level, parsed.level)
        assertEquals(original.event, parsed.event)
        assertEquals(original.component, parsed.component)
        assertEquals(original.msg, parsed.msg)
        assertEquals(original.runId, parsed.runId)
        assertEquals(original.pid, parsed.pid)
        assertEquals(original.opId, parsed.opId)
        assertEquals(original.connId, parsed.connId)
        assertEquals(original.parentId, parsed.parentId)
        assertEquals(original.thread, parsed.thread)
        assertEquals(original.durationMs, parsed.durationMs)
        assertEquals(original.result, parsed.result)
        assertEquals(original.err, parsed.err)
        assertEquals(original.errType, parsed.errType)
        assertEquals(original.errCode, parsed.errCode)
        assertEquals(original.errChain, parsed.errChain)
        assertEquals(original.stack, parsed.stack)
        assertEquals(7, parsed.fields["count"])
        assertEquals(5_000_000_000L, parsed.fields["big"])
        assertEquals(1.25, parsed.fields["ratio"])
        assertEquals(true, parsed.fields["flag"])
        assertNull(parsed.fields["nil"])
        assertEquals(mapOf("k" to "v"), parsed.fields["nested"])
        assertEquals(listOf("a", 2, false), parsed.fields["list"])
        assertEquals(listOf("x", "y"), parsed.fields["arr"])
    }

    @Test
    fun freeKeyResolvesReservedAndDuplicateCollisionsDeterministically() {
        val record = LogRecord(
            ts = "2026-11-28T10:00:00.000Z",
            level = LogLevel.INFO,
            event = "test.event",
            msg = "hello",
            runId = "r1",
            fields = linkedMapOf(
                "event" to "first",
                "attr_event" to "second",
                "" to "empty-key",
                "recovered" to true,
            ),
        )

        val raw = LogFormatter.parseSimpleJsonObject(LogFormatter.toJsonLine(record))
        assertEquals("test.event", raw["event"])
        assertEquals("first", raw["attr_event"])
        assertEquals("second", raw["attr_event_2"])
        assertEquals("empty-key", raw["attr_empty"])
        assertEquals(true, raw["attr_recovered"])
    }

    @Test
    fun parseLegacy012LineAndStringErrChain() {
        val legacy = """{"ts":"2026-11-28T10:00:00.000Z","lvl":"WARNING","cat":"vpn","message":"old msg","sid":"s1","cid":"c1","thr":"t1","ctx":{"k":"v","from_ctx":1},"err":{"msg":"boom","type":"IO","stack":"st"},"err_chain":"single","extra":"kept"}"""
        val rec = LogFormatter.parseJsonLine(legacy)!!
        assertEquals(LogLevel.WARN, rec.level)
        assertEquals("old msg", rec.msg)
        assertEquals("s1", rec.runId)
        assertEquals("c1", rec.connId)
        assertEquals("t1", rec.thread)
        assertEquals("boom", rec.err)
        assertEquals("IO", rec.errType)
        assertEquals("st", rec.stack)
        assertEquals(listOf("single"), rec.errChain)
        assertEquals("v", rec.fields["k"])
        assertEquals(1, rec.fields["from_ctx"])
        assertEquals("kept", rec.fields["extra"])
    }

    @Test
    fun parseSimpleJsonObjectHandlesEdgeCasesAndRejectsMalformedInput() {
        val parsed = LogFormatter.parseSimpleJsonObject(
            """  {"unicode":"\u041f\u0440\u0438\u0432\u0435\u0442","slash":"a\/b","neg":-42,"sci":1.5e2,"emptyObj":{},"emptyArr":[]}  """,
        )
        assertEquals("Привет", parsed["unicode"])
        assertEquals("a/b", parsed["slash"])
        assertEquals(-42, parsed["neg"])
        assertEquals(150.0, parsed["sci"])
        assertEquals(emptyMap<String, Any?>(), parsed["emptyObj"])
        assertEquals(emptyList<Any?>(), parsed["emptyArr"])

        // Malformed / rejected inputs
        assertEquals(emptyMap<String, Any?>(), LogFormatter.parseSimpleJsonObject(null))
        assertEquals(emptyMap<String, Any?>(), LogFormatter.parseSimpleJsonObject("   "))
        assertEquals(emptyMap<String, Any?>(), LogFormatter.parseSimpleJsonObject("[1,2,3]"))
        assertEquals(emptyMap<String, Any?>(), LogFormatter.parseSimpleJsonObject("""{"a":1} trailing"""))
        assertEquals(emptyMap<String, Any?>(), LogFormatter.parseSimpleJsonObject("{\"a\":\"raw\nnewline\"}"))
        assertEquals(emptyMap<String, Any?>(), LogFormatter.parseSimpleJsonObject("""{"a":"\uZZZZ"}"""))
        assertEquals(emptyMap<String, Any?>(), LogFormatter.parseSimpleJsonObject("""{"a":-}"""))
        assertNull(LogFormatter.parseJsonLine("""{"ts":"2026-11-28T10:00:00.000Z"}"""))

        // Depth boundary: 64 nested objects allowed, 65 rejected.
        val depth64 = "{\"a\":".repeat(63) + "{}" + "}".repeat(63)
        val depth65 = "{\"a\":".repeat(64) + "{}" + "}".repeat(64)
        assertTrue(LogFormatter.parseSimpleJsonObject(depth64).isNotEmpty())
        assertTrue(LogFormatter.parseSimpleJsonObject(depth65).isEmpty())
    }
}
