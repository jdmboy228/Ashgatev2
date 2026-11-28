package io.ashgate.android

import java.util.Calendar
import java.util.GregorianCalendar
import java.util.TimeZone
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class RotatingLogStoreTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private fun line(level: LogLevel, category: LogCategory, message: String): String =
        LogFormatter.toJsonLine(
            LogRecord(
                ts = LogFormatter.formatTimestamp(0L),
                level = level,
                category = category,
                thread = "t",
                sessionId = "s",
                message = message,
            )
        )

    @Test
    fun rotatesAndKeepsAtMostMaxFiles() {
        val store = RotatingLogStore(tmp.root, maxFileBytes = 300, maxFiles = 5)
        repeat(200) { index -> store.appendLine(line(LogLevel.INFO, LogCategory.NET, "m$index")) }

        val oldestFirst = store.listFilesOldestFirst()
        assertEquals(5, oldestFirst.size)
        assertEquals(
            listOf(
                "ashgate.4.jsonl",
                "ashgate.3.jsonl",
                "ashgate.2.jsonl",
                "ashgate.1.jsonl",
                "ashgate.jsonl",
            ),
            oldestFirst.map { it.name },
        )
        assertEquals(
            oldestFirst.reversed().map { it.name },
            store.listFilesNewestFirst().map { it.name },
        )

        val recent = store.readRecent(maxLines = 10_000)
        assertTrue(recent.size < 200)
        assertFalse(recent.any { it.message == "m0" })
        assertEquals("m199", recent.first().message)
    }

    @Test
    fun readRecentFiltersAndLimits() {
        val store = RotatingLogStore(tmp.root, maxFileBytes = 1_000_000, maxFiles = 2)
        store.appendLine(line(LogLevel.INFO, LogCategory.NET, "i-net"))
        store.appendLine(line(LogLevel.WARN, LogCategory.NET, "w-net"))
        store.appendLine(line(LogLevel.ERROR, LogCategory.VPN, "e-vpn"))
        store.appendLine(line(LogLevel.ERROR, LogCategory.NET, "e-net"))

        assertEquals(
            listOf("e-net", "e-vpn", "w-net", "i-net"),
            store.readRecent().map { it.message },
        )
        assertEquals(
            listOf("e-net", "e-vpn"),
            store.readRecent(exactLevel = LogLevel.ERROR).map { it.message },
        )
        assertEquals(
            listOf("e-net", "e-vpn", "w-net"),
            store.readRecent(minLevel = LogLevel.WARN).map { it.message },
        )
        assertEquals(
            listOf("e-net", "w-net", "i-net"),
            store.readRecent(category = LogCategory.NET).map { it.message },
        )
        assertEquals(
            listOf("e-net"),
            store.readRecent(minLevel = LogLevel.ERROR, category = LogCategory.NET).map { it.message },
        )
        assertEquals(
            listOf("e-net", "e-vpn"),
            store.readRecent(maxLines = 2).map { it.message },
        )
        assertTrue(store.readRecent(maxLines = 0).isEmpty())
    }

    @Test
    fun clearRemovesEveryFile() {
        val store = RotatingLogStore(tmp.root, maxFileBytes = 200, maxFiles = 3)
        repeat(20) { index -> store.appendLine(line(LogLevel.INFO, LogCategory.UI, "m$index")) }
        assertTrue(store.listFilesNewestFirst().isNotEmpty())
        assertTrue(store.totalSizeBytes() > 0)

        store.clear()

        assertTrue(store.listFilesOldestFirst().isEmpty())
        assertTrue(store.listFilesNewestFirst().isEmpty())
        assertEquals(0L, store.totalSizeBytes())
    }

    @Test
    fun formatterRoundTripsQuotesNewlinesAndContext() {
        val record = LogRecord(
            ts = "2026-11-28T10:20:30.123Z",
            level = LogLevel.WARN,
            category = LogCategory.NET,
            thread = "worker" + '"' + "quoted" + '\\',
            sessionId = "abc123def456",
            connectionId = "c0ffee00",
            message = "привет\nмир\r\n\"quoted\" \\ backslash\ttab",
            context = mapOf(
                "host" to "my***.com",
                "port" to 443,
                "ok" to true,
                "ratio" to 0.5,
                "none" to null,
            ),
            errorType = "java.lang.IllegalStateException",
            errorMessage = "boom \"x\"",
            errorStack = "java.lang.IllegalStateException: boom\n\tat Foo.bar(Foo.kt:1)",
        )

        val encoded = LogFormatter.toJsonLine(record)
        assertFalse(encoded.contains('\n'))
        assertFalse(encoded.contains('\r'))

        assertEquals(record, LogFormatter.parseJsonLine(encoded))
    }

    @Test
    fun parseRejectsMalformedLines() {
        assertNull(LogFormatter.parseJsonLine("not json"))
        assertNull(LogFormatter.parseJsonLine("{\"msg\":\"truncated\""))
        assertNull(LogFormatter.parseJsonLine("[1,2,3]"))
        assertNull(LogFormatter.parseJsonLine(""))
    }

    @Test
    fun parseSimpleJsonObjectHandlesNestedValues() {
        val json = """{"a":1,"b":"x","c":true,"d":null,"e":[1,2],"f":{"g":"h"},"big":9999999999}"""
        val map = LogFormatter.parseSimpleJsonObject(json)

        assertEquals(1, map["a"])
        assertEquals("x", map["b"])
        assertEquals(true, map["c"])
        assertNull(map["d"])
        assertEquals(listOf(1, 2), map["e"])
        assertEquals(mapOf("g" to "h"), map["f"])
        assertEquals(9999999999L, map["big"])

        assertTrue(LogFormatter.parseSimpleJsonObject(null).isEmpty())
        assertTrue(LogFormatter.parseSimpleJsonObject("   ").isEmpty())
        assertTrue(LogFormatter.parseSimpleJsonObject("{oops}").isEmpty())
    }

    @Test
    fun formatsUtcTimestamps() {
        val calendar = GregorianCalendar(TimeZone.getTimeZone("UTC"))
        calendar.clear()
        calendar.set(2026, Calendar.NOVEMBER, 28, 10, 20, 30)
        calendar.set(Calendar.MILLISECOND, 123)

        assertEquals("2026-11-28T10:20:30.123Z", LogFormatter.formatTimestamp(calendar.timeInMillis))
        assertEquals("1970-01-01T00:00:00.000Z", LogFormatter.formatTimestamp(0L))
    }
}
