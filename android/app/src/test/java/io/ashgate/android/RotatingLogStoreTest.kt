package io.ashgate.android

import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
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

/**
 * Size-based rotation, filtered reads and the Schema v1 JSON Lines codec.
 *
 * The formatter tests stay here because the store is the only JVM-visible user
 * of [LogFormatter]; a real round-trip through [RotatingLogStore.appendLine]
 * and [RotatingLogStore.readRecent] is the contract the app relies on.
 */
class RotatingLogStoreTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private fun line(level: LogLevel, component: String, message: String): String =
        LogFormatter.toJsonLine(
            LogRecord(
                ts = LogFormatter.formatTimestamp(0L),
                level = level,
                component = component,
                msg = message,
                runId = "s",
                thread = "t",
            ),
        )

    @Test
    fun cancelledScanStopsDuringFiltering() {
        val store = RotatingLogStore(tmp.root)
        try {
            repeat(80) { store.appendLine(line(LogLevel.INFO, "network", "row-$it")) }
            var checks = 0
            assertTrue(store.readRecent(exactLevel = LogLevel.ERROR, isCancelled = { ++checks >= 10 }).isEmpty())
            assertTrue(checks in 10..12)
            assertTrue(store.readRecent(isCancelled = { true }).isEmpty())
        } finally {
            store.close()
        }
    }

    @Test
    fun snapshotExcludesConcurrentAppendAndSurvivesRotation() {
        val store = RotatingLogStore(tmp.root, maxFileBytes = 4096)
        val writer = Executors.newSingleThreadExecutor()
        try {
            store.appendLine(line(LogLevel.INFO, "network", "before"))
            var checks = 0
            val snapshot = store.readRecent(isCancelled = {
                if (++checks == 2) {
                    // After snapshot creation, another thread must be free to write.
                    writer.submit {
                        store.appendLine(line(LogLevel.INFO, "network", "after"))
                        store.appendLine(line(LogLevel.INFO, "network", "x".repeat(4096)))
                    }.get(5, TimeUnit.SECONDS)
                }
                false
            })
            assertEquals(listOf("before"), snapshot.map { it.msg })
            assertEquals(3, store.readRecent().size)
        } finally {
            writer.shutdownNow()
            store.close()
        }
    }

    @Test
    fun rotatesAndKeepsAtMostMaxFiles() {
        val rotations = ArrayList<Triple<String, Long, String>>()
        val store = RotatingLogStore(
            dir = tmp.root,
            maxFileBytes = 350,
            maxFiles = 5,
            onRotate = { file, sizeBytes, archive ->
                rotations.add(Triple(file, sizeBytes, archive))
            },
        )
        repeat(100) { index ->
            store.appendLine(line(LogLevel.INFO, LogComponent.NETWORK.wireName, "m$index"))
        }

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

        // onRotate fires once per rotation with the old active file and size.
        assertTrue(rotations.isNotEmpty())
        for ((file, sizeBytes, archive) in rotations) {
            assertEquals("ashgate.jsonl", file)
            assertEquals("ashgate.1.jsonl", archive)
            assertTrue(sizeBytes > 0L)
            assertTrue(sizeBytes <= 350L)
        }

        val recent = store.readRecent(maxLines = 10_000)
        assertTrue(recent.size in 5..20)
        assertEquals("m99", recent.first().msg)
        assertFalse(recent.any { it.msg == "m0" })
    }

    @Test
    fun readRecentFiltersAndLimits() {
        val store = RotatingLogStore(tmp.root, maxFileBytes = 1_000_000, maxFiles = 2)
        val network = LogComponent.NETWORK.wireName
        val tunnel = LogComponent.TUNNEL.wireName
        store.appendLine(line(LogLevel.INFO, network, "i-net"))
        store.appendLine(line(LogLevel.WARN, network, "w-net"))
        store.appendLine(line(LogLevel.ERROR, tunnel, "e-vpn"))
        store.appendLine(line(LogLevel.ERROR, network, "e-net"))

        assertEquals(
            listOf("e-net", "e-vpn", "w-net", "i-net"),
            store.readRecent().map { it.msg },
        )
        assertEquals(
            listOf("e-net", "e-vpn"),
            store.readRecent(exactLevel = LogLevel.ERROR).map { it.msg },
        )
        assertEquals(
            listOf("e-net", "e-vpn", "w-net"),
            store.readRecent(minLevel = LogLevel.WARN).map { it.msg },
        )
        // Component filters accept the wire name, the enum name and the
        // legacy 0.1.2 aliases, all case-insensitively.
        for (name in listOf("network", "NETWORK", "NET")) {
            assertEquals(
                name,
                listOf("e-net", "w-net", "i-net"),
                store.readRecent(component = name).map { it.msg },
            )
        }
        assertEquals(
            listOf("e-net"),
            store.readRecent(minLevel = LogLevel.ERROR, component = "network").map { it.msg },
        )
        assertEquals(
            listOf("e-net", "e-vpn"),
            store.readRecent(maxLines = 2).map { it.msg },
        )
        assertTrue(store.readRecent(maxLines = 0).isEmpty())
        assertTrue(store.readRecent(maxLines = -1).isEmpty())
    }

    @Test
    fun clearRemovesEveryFile() {
        val store = RotatingLogStore(tmp.root, maxFileBytes = 200, maxFiles = 3)
        repeat(20) { index ->
            store.appendLine(line(LogLevel.INFO, LogComponent.UI.wireName, "m$index"))
        }
        assertTrue(store.listFilesNewestFirst().isNotEmpty())
        assertTrue(store.totalSizeBytes() > 0L)

        store.clear()

        assertTrue(store.listFilesOldestFirst().isEmpty())
        assertTrue(store.listFilesNewestFirst().isEmpty())
        assertEquals(0L, store.totalSizeBytes())
    }

    @Test
    fun reusesOpenStreamAcrossAppendsWithoutReopening() {
        val store = RotatingLogStore(tmp.root, maxFileBytes = 1_000_000, maxFiles = 2)
        try {
            repeat(50) { index ->
                store.appendLine(
                    line(LogLevel.INFO, LogComponent.TUNNEL.wireName, "burst-$index"),
                    flush = false,
                )
            }
            assertEquals(1, store.streamOpenCount)
            store.flush()
            val recent = store.readRecent(maxLines = 100)
            assertEquals(50, recent.size)
            assertEquals("burst-49", recent.first().msg)
            assertEquals("burst-0", recent.last().msg)
            assertEquals(1, store.streamOpenCount)
        } finally {
            store.close()
        }
    }

    @Test
    fun formatterRoundTripsEverySchemaField() {
        val record = LogRecord(
            ts = "2026-11-28T10:20:30.123Z",
            tsLocal = "2026-11-28T13:20:30.123+03:00",
            level = LogLevel.WARN,
            event = LogEvents.TUNNEL_CONNECT_END,
            component = LogComponent.NETWORK.wireName,
            msg = "привет\nмир\r\n\"quoted\" \\ backslash\ttab",
            runId = "abc123def456",
            pid = 4242,
            opId = "op-42",
            connId = "conn-42",
            parentId = "parent-42",
            thread = "worker\"quoted\\",
            durationMs = 1234L,
            result = "error",
            err = "boom \"x\"",
            errType = "java.lang.IllegalStateException",
            errCode = "net:timeout",
            errChain = listOf("outer", "inner"),
            stack = "java.lang.IllegalStateException: boom\n\tat Foo.bar(Foo.kt:1)",
            fields = mapOf(
                "host" to "m***.com",
                "port" to 443,
                "ok" to true,
                "ratio" to 0.5,
                "none" to null,
                "note" to "plain",
            ),
        )

        val encoded = LogFormatter.toJsonLine(record)
        assertFalse(encoded.contains('\n'))
        assertFalse(encoded.contains('\r'))

        assertEquals(record, LogFormatter.parseJsonLine(encoded))
    }

    @Test
    fun formatterWritesAFlatSchemaV1Line() {
        val record = LogRecord(
            ts = "2026-11-28T10:20:30.123Z",
            tsLocal = "2026-11-28T13:20:30.123+03:00",
            level = LogLevel.WARN,
            event = LogEvents.TUNNEL_CONNECT_FAILED,
            component = LogComponent.NETWORK.wireName,
            msg = "boom",
            runId = "run-abc",
            pid = 1234,
            opId = "op-1",
            connId = "conn-1",
            parentId = "parent-1",
            thread = "worker-1",
            durationMs = 42L,
            result = "error",
            err = "timeout",
            errType = "java.net.SocketTimeoutException",
            errCode = "net:timeout",
            errChain = listOf("timeout", "socket"),
            stack = "at Foo.bar(Foo.kt:1)",
            fields = mapOf("host" to "m***.com"),
        )

        val line = LogFormatter.toJsonLine(record)

        assertTrue(line.contains("\"level\":\"WARN\""))
        assertTrue(line.contains("\"component\":\"network\""))
        assertTrue(line.contains("\"run_id\":\"run-abc\""))
        assertTrue(line.contains("\"ts_local\":\"2026-11-28T13:20:30.123+03:00\""))
        assertTrue(line.contains("\"op_id\":\"op-1\""))
        assertTrue(line.contains("\"conn_id\":\"conn-1\""))
        assertTrue(line.contains("\"parent_id\":\"parent-1\""))
        assertTrue(line.contains("\"duration_ms\":42"))
        assertTrue(line.contains("\"result\":\"error\""))
        assertTrue(line.contains("\"err_code\":\"net:timeout\""))
        assertTrue(line.contains("\"err_chain\":[\"timeout\",\"socket\"]"))
        assertTrue(line.contains("\"host\":\"m***.com\""))

        // No 0.1.2 names survive on a Schema v1 line.
        assertFalse(line.contains("\"lvl\""))
        assertFalse(line.contains("\"cat\""))
        assertFalse(line.contains("\"sid\""))
        assertFalse(line.contains("\"cid\""))
        assertFalse(line.contains("\"thr\""))
        assertFalse(line.contains("\"ctx\""))
    }

    @Test
    fun formatterMovesReservedFieldCollisionsToAttrKeys() {
        val record = LogRecord(
            ts = "2026-11-28T10:20:30.123Z",
            tsLocal = "2026-11-28T10:20:30.123Z",
            level = LogLevel.INFO,
            event = LogEvents.CONFIG_LOAD_END,
            component = LogComponent.CONFIG.wireName,
            msg = "real msg",
            runId = "run-1",
            pid = 7,
            fields = linkedMapOf(
                "msg" to "field msg",
                "event" to "field event",
                "level" to "field level",
                "component" to "field component",
                "pid" to 99,
                "attr_msg" to "extra attr msg",
            ),
        )

        val line = LogFormatter.toJsonLine(record)

        // Schema values are never overwritten.
        assertTrue(line.contains("\"msg\":\"real msg\""))
        assertTrue(line.contains("\"event\":\"config.load.end\""))
        assertTrue(line.contains("\"level\":\"INFO\""))
        assertTrue(line.contains("\"component\":\"config\""))
        assertTrue(line.contains("\"pid\":7"))
        // Colliding extras get a deterministic attr_ prefix; a second
        // collision gets a _2 suffix.
        assertTrue(line.contains("\"attr_msg\":\"field msg\""))
        assertTrue(line.contains("\"attr_msg_2\":\"extra attr msg\""))
        assertTrue(line.contains("\"attr_event\":\"field event\""))
        assertTrue(line.contains("\"attr_level\":\"field level\""))
        assertTrue(line.contains("\"attr_component\":\"field component\""))
        assertTrue(line.contains("\"attr_pid\":99"))

        val parsed = LogFormatter.parseJsonLine(line)
        assertEquals("real msg", parsed?.msg)
        assertEquals(7, parsed?.pid)
        assertEquals("field msg", parsed?.fields?.get("attr_msg"))
        assertEquals("extra attr msg", parsed?.fields?.get("attr_msg_2"))
        assertEquals("field event", parsed?.fields?.get("attr_event"))
        assertEquals(99, parsed?.fields?.get("attr_pid"))
    }

    @Test
    fun parserReadsLegacyZeroOneTwoLines() {
        val legacy = "{" +
            "\"ts\":\"2026-11-28T10:20:30.123Z\"," +
            "\"lvl\":\"WARN\"," +
            "\"cat\":\"VPN\"," +
            "\"thr\":\"worker\"," +
            "\"sid\":\"abc\"," +
            "\"cid\":\"1234\"," +
            "\"msg\":\"hi\"," +
            "\"ctx\":{\"k\":\"v\"}," +
            "\"err\":{\"type\":\"T\",\"msg\":\"M\",\"stack\":\"S\"}" +
            "}"

        val record = LogFormatter.parseJsonLine(legacy)

        assertEquals(LogLevel.WARN, record?.level)
        assertEquals("tunnel", record?.component)
        assertEquals("abc", record?.runId)
        assertEquals("1234", record?.connId)
        assertEquals("worker", record?.thread)
        assertEquals("hi", record?.msg)
        assertEquals("M", record?.err)
        assertEquals("T", record?.errType)
        assertEquals("S", record?.stack)
        assertEquals("v", record?.fields?.get("k"))
    }

    @Test
    fun parseRejectsMalformedLines() {
        assertNull(LogFormatter.parseJsonLine("not json"))
        assertNull(LogFormatter.parseJsonLine("{\"msg\":\"truncated\""))
        assertNull(LogFormatter.parseJsonLine("[1,2,3]"))
        assertNull(LogFormatter.parseJsonLine("{\"no_msg\":1}"))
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
    fun formatsUtcAndLocalTimestamps() {
        val calendar = GregorianCalendar(TimeZone.getTimeZone("UTC"))
        calendar.clear()
        calendar.set(2026, Calendar.NOVEMBER, 28, 10, 20, 30)
        calendar.set(Calendar.MILLISECOND, 123)

        assertEquals("2026-11-28T10:20:30.123Z", LogFormatter.formatTimestamp(calendar.timeInMillis))
        assertEquals("1970-01-01T00:00:00.000Z", LogFormatter.formatTimestamp(0L))

        assertEquals(
            "1970-01-01T03:00:00.000+03:00",
            LogFormatter.formatLocalTimestamp(0L, TimeZone.getTimeZone("GMT+03:00")),
        )
        assertEquals(
            "1969-12-31T18:30:00.000-05:30",
            LogFormatter.formatLocalTimestamp(0L, TimeZone.getTimeZone("GMT-05:30")),
        )
        assertEquals(
            "1970-01-01T00:00:00.000+00:00",
            LogFormatter.formatLocalTimestamp(0L, TimeZone.getTimeZone("UTC")),
        )
    }

    @Test
    fun levelAndComponentNameParsing() {
        assertEquals(LogLevel.DEBUG, LogLevel.fromName("VERBOSE"))
        assertEquals(LogLevel.DEBUG, LogLevel.fromName("DEBUG"))
        assertEquals(LogLevel.INFO, LogLevel.fromName("INFO"))
        assertEquals(LogLevel.WARN, LogLevel.fromName("WARNING"))
        assertEquals(LogLevel.WARN, LogLevel.fromName("warn"))
        assertEquals(LogLevel.ERROR, LogLevel.fromName("ERROR"))
        assertNull(LogLevel.fromName("LOUD"))
        assertNull(LogLevel.fromName(null))

        assertEquals(LogComponent.APP, LogComponent.fromName("APP"))
        assertEquals(LogComponent.APP, LogComponent.fromName("app"))
        assertEquals(LogComponent.TUNNEL, LogComponent.fromName("tunnel"))
        assertEquals(LogComponent.NETWORK, LogComponent.fromName("NETWORK"))
        assertEquals(LogComponent.APP, LogComponent.fromName("LIFECYCLE"))
        assertEquals(LogComponent.TUNNEL, LogComponent.fromName("VPN"))
        assertEquals(LogComponent.NETWORK, LogComponent.fromName("NET"))
        assertEquals(LogComponent.DIAG, LogComponent.fromName("SYSTEM"))
        assertEquals(LogComponent.DIAG, LogComponent.fromName("ERROR"))
        assertNull(LogComponent.fromName("NOT_A_COMPONENT"))
        assertNull(LogComponent.fromName(null))
    }
}
