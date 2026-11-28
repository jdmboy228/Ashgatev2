package io.ashgate.android

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * One structured log line, Schema v1.
 *
 * The field names match `ashgate-src/internal/logging/handler.go`, so the app
 * and the Go core write interchangeable JSON Lines.
 */
data class LogRecord(
    val ts: String,
    val tsLocal: String = "",
    val level: LogLevel,
    val event: String = LogEvents.LOG_MESSAGE,
    val component: String = LogComponent.APP.wireName,
    val msg: String,
    val runId: String,
    val pid: Int = 0,
    val opId: String? = null,
    val connId: String? = null,
    val parentId: String? = null,
    val thread: String? = null,
    val durationMs: Long? = null,
    val result: String? = null,
    val err: String? = null,
    val errType: String? = null,
    val errCode: String? = null,
    val errChain: List<String>? = null,
    val stack: String? = null,
    val fields: Map<String, Any?> = emptyMap(),
)

/**
 * JSON Lines encoder and decoder for [LogRecord], Schema v1.
 *
 * Pure Kotlin (no `org.json.*`, no `android.*`): the small parser here handles
 * exactly what this class writes plus flat context objects from the Go core,
 * and it is used by the JVM unit tests and the log viewer.
 */
object LogFormatter {
    private const val TIMESTAMP_PATTERN = "yyyy-MM-dd'T'HH:mm:ss.SSS"
    private const val HEX = "0123456789abcdef"
    private const val MAX_DEPTH = 64

    /** Schema v1 top-level names that an extra field may never overwrite. */
    private val RESERVED = setOf(
        "ts", "ts_local", "level", "event", "component", "msg", "run_id",
        "op_id", "conn_id", "parent_id", "pid", "thread", "goroutine", "source",
        "duration_ms", "result", "err", "err_type", "err_code", "err_chain",
        "stack", "recovered",
    )

    /** Names [parseJsonLine] reads itself; everything else becomes a field. */
    private val PARSED_KEYS = setOf(
        "ts", "ts_local", "level", "lvl", "event", "component", "cat", "msg",
        "run_id", "sid", "pid", "op_id", "conn_id", "cid", "parent_id",
        "thread", "thr", "goroutine", "duration_ms", "result", "err",
        "err_type", "err_code", "err_chain", "stack",
    )

    private val utcFormat = object : ThreadLocal<SimpleDateFormat>() {
        override fun initialValue(): SimpleDateFormat {
            val format = SimpleDateFormat(TIMESTAMP_PATTERN, Locale.US)
            format.timeZone = TimeZone.getTimeZone("UTC")
            format.isLenient = false
            return format
        }
    }

    /** ISO-8601 UTC timestamp with milliseconds: `2026-11-28T10:20:30.123Z`. */
    fun formatTimestamp(epochMillis: Long): String {
        return utcFormat.get()!!.format(Date(epochMillis)) + "Z"
    }

    /**
     * ISO-8601 local timestamp with the real UTC offset:
     * `2026-11-28T13:20:30.123+03:00`.
     *
     * The offset is computed from [timeZone] by hand instead of with the
     * `XXX` pattern, which is unreliable across Android API 24–35; every
     * result therefore has the `±HH:MM` form, including `+00:00`.
     */
    fun formatLocalTimestamp(
        epochMillis: Long,
        timeZone: TimeZone = TimeZone.getDefault(),
    ): String {
        val offsetMillis = timeZone.getOffset(epochMillis)
        val base = utcFormat.get()!!.format(Date(epochMillis + offsetMillis))
        val totalMinutes = offsetMillis / 60_000L
        val sign = if (totalMinutes < 0) '-' else '+'
        val absMinutes = if (totalMinutes < 0) -totalMinutes else totalMinutes
        val hours = (absMinutes / 60).toInt()
        val minutes = (absMinutes % 60).toInt()
        return base + sign + pad2(hours) + ":" + pad2(minutes)
    }

    /** Serializes a record as one line of valid JSON (no raw CR/LF). */
    fun toJsonLine(record: LogRecord): String {
        val out = LinkedHashMap<String, Any?>(24)
        out["ts"] = record.ts
        out["ts_local"] = record.tsLocal.ifEmpty { record.ts }
        out["level"] = record.level.shortName
        out["event"] = record.event.ifEmpty { LogEvents.LOG_MESSAGE }
        out["component"] = record.component.ifEmpty { LogComponent.APP.wireName }
        out["msg"] = record.msg
        out["run_id"] = record.runId
        out["pid"] = record.pid
        record.opId?.takeIf { it.isNotEmpty() }?.let { out["op_id"] = it }
        record.connId?.takeIf { it.isNotEmpty() }?.let { out["conn_id"] = it }
        record.parentId?.takeIf { it.isNotEmpty() }?.let { out["parent_id"] = it }
        record.thread?.takeIf { it.isNotEmpty() }?.let { out["thread"] = it }
        record.durationMs?.let { out["duration_ms"] = it }
        record.result?.takeIf { it.isNotEmpty() }?.let { out["result"] = it }
        record.err?.takeIf { it.isNotEmpty() }?.let { out["err"] = it }
        record.errType?.takeIf { it.isNotEmpty() }?.let { out["err_type"] = it }
        record.errCode?.takeIf { it.isNotEmpty() }?.let { out["err_code"] = it }
        record.errChain?.takeIf { it.isNotEmpty() }?.let { out["err_chain"] = it }
        record.stack?.takeIf { it.isNotEmpty() }?.let { out["stack"] = it }

        // Extra fields are flattened onto the record, exactly like the Go
        // handler; a collision gets a deterministic `attr_` prefix.
        val used = HashSet<String>(out.size + record.fields.size)
        used.addAll(out.keys)
        for ((key, value) in record.fields) {
            val safeKey = freeKey(used, key)
            used.add(safeKey)
            out[safeKey] = value
        }

        val sb = StringBuilder(256)
        appendJsonObject(sb, out)
        return sb.toString()
    }

    /**
     * Decodes a Schema v1 line. Legacy 0.1.2 lines (`lvl`, `cat`, `sid`,
     * `cid`, `thr`, nested `ctx`, nested `err`) are accepted too.
     *
     * Returns null when the line is not a JSON object or has no message.
     */
    fun parseJsonLine(line: String): LogRecord? {
        val obj = parseJsonObjectOrNull(line) ?: return null
        val msg = (obj["msg"] as? String) ?: (obj["message"] as? String) ?: return null

        val rawComponent = obj["component"] as? String
        val component = when {
            rawComponent != null && rawComponent.isNotBlank() ->
                LogComponent.fromName(rawComponent)?.wireName ?: rawComponent
            else ->
                LogComponent.fromName(obj["cat"] as? String)?.wireName ?: LogComponent.APP.wireName
        }

        var err = obj["err"] as? String
        var errType = obj["err_type"] as? String
        var stack = obj["stack"] as? String
        val legacyErr = obj["err"] as? Map<*, *>
        if (legacyErr != null) {
            if (err == null) err = legacyErr["msg"] as? String
            if (errType == null) errType = legacyErr["type"] as? String
            if (stack == null) stack = legacyErr["stack"] as? String
        }

        val fields = LinkedHashMap<String, Any?>(8)
        (obj["ctx"] as? Map<*, *>)?.let { ctx ->
            for ((key, value) in ctx) {
                val name = key?.toString() ?: "null"
                if (!fields.containsKey(name)) fields[name] = value
            }
        }
        for ((key, value) in obj) {
            if (key in PARSED_KEYS || key == "ctx" || key == "message") continue
            if (!fields.containsKey(key)) fields[key] = value
        }

        return LogRecord(
            ts = obj["ts"] as? String ?: "",
            tsLocal = obj["ts_local"] as? String ?: "",
            level = LogLevel.fromName(obj["level"] as? String ?: obj["lvl"] as? String)
                ?: LogLevel.INFO,
            event = obj["event"] as? String ?: LogEvents.LOG_MESSAGE,
            component = component,
            msg = msg,
            runId = obj["run_id"] as? String ?: obj["sid"] as? String ?: "",
            pid = (obj["pid"] as? Number)?.toInt() ?: 0,
            opId = obj["op_id"] as? String,
            connId = obj["conn_id"] as? String ?: obj["cid"] as? String,
            parentId = obj["parent_id"] as? String,
            thread = obj["thread"] as? String
                ?: obj["goroutine"] as? String
                ?: obj["thr"] as? String,
            durationMs = (obj["duration_ms"] as? Number)?.toLong(),
            result = obj["result"] as? String,
            err = err,
            errType = errType,
            errCode = obj["err_code"] as? String,
            errChain = stringList(obj["err_chain"]),
            stack = stack,
            fields = fields,
        )
    }

    /**
     * Parses a flat or nested JSON object (the `ctxJSON` from the Go core).
     * Returns an empty map for null, blank or malformed input.
     */
    fun parseSimpleJsonObject(json: String?): Map<String, Any?> {
        if (json.isNullOrBlank()) return emptyMap()
        return parseJsonObjectOrNull(json) ?: emptyMap()
    }

    private fun stringList(value: Any?): List<String>? = when (value) {
        null -> null
        is String -> if (value.isEmpty()) null else listOf(value)
        is List<*> -> value.mapNotNull { it as? String }.takeIf { it.isNotEmpty() }
        else -> null
    }

    /**
     * Returns [key] when no record field uses it, otherwise a deterministic
     * alternate that cannot overwrite a reserved schema key or an already
     * written field — the Go handler's `freeKey`.
     */
    private fun freeKey(used: Set<String>, key: String): String {
        var candidate = if (key.isEmpty()) "attr_empty" else key
        if (candidate !in RESERVED && candidate !in used) return candidate
        var root = candidate
        if (!root.startsWith("attr_")) root = "attr_$root"
        if (root !in RESERVED && root !in used) return root
        var index = 2
        while (true) {
            candidate = root + "_" + index
            if (candidate !in RESERVED && candidate !in used) return candidate
            index++
        }
    }

    private fun pad2(value: Int): String = if (value < 10) "0$value" else value.toString()

    private fun parseJsonObjectOrNull(text: String): Map<String, Any?>? {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) return null
        return try {
            val reader = JsonReader(trimmed)
            val value = reader.readValue()
            reader.skipWhitespace()
            if (!reader.atEnd()) {
                null
            } else {
                val map = value as? Map<*, *> ?: return null
                val out = LinkedHashMap<String, Any?>(map.size)
                for ((key, entryValue) in map) {
                    out[key?.toString() ?: "null"] = entryValue
                }
                out
            }
        } catch (_: JsonParseException) {
            null
        }
    }

    private fun appendJsonObject(sb: StringBuilder, map: Map<*, *>) {
        sb.append('{')
        var first = true
        for ((key, value) in map) {
            if (!first) sb.append(',')
            first = false
            appendJsonString(sb, key?.toString() ?: "null")
            sb.append(':')
            appendJsonValue(sb, value)
        }
        sb.append('}')
    }

    private fun appendJsonArray(sb: StringBuilder, values: Iterable<*>) {
        sb.append('[')
        var first = true
        for (value in values) {
            if (!first) sb.append(',')
            first = false
            appendJsonValue(sb, value)
        }
        sb.append(']')
    }

    private fun appendJsonValue(sb: StringBuilder, value: Any?) {
        when (value) {
            null -> sb.append("null")
            is String -> appendJsonString(sb, value)
            is Boolean -> sb.append(value)
            is Int, is Long, is Short, is Byte -> sb.append(value.toString())
            is Double -> if (value.isFinite()) sb.append(value) else appendJsonString(sb, value.toString())
            is Float -> if (value.isFinite()) sb.append(value) else appendJsonString(sb, value.toString())
            is Number -> sb.append(value.toString())
            is Char -> appendJsonString(sb, value.toString())
            is Map<*, *> -> appendJsonObject(sb, value)
            is Iterable<*> -> appendJsonArray(sb, value)
            is Array<*> -> appendJsonArray(sb, value.toList())
            else -> appendJsonString(sb, value.toString())
        }
    }

    private fun appendJsonString(sb: StringBuilder, value: String) {
        sb.append('"')
        for (c in value) {
            when (c) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                else -> {
                    if (c < ' ') {
                        sb.append("\\u00")
                        sb.append(HEX[c.code shr 4])
                        sb.append(HEX[c.code and 0xF])
                    } else {
                        sb.append(c)
                    }
                }
            }
        }
        sb.append('"')
    }

    private class JsonParseException : RuntimeException()

    private class JsonReader(private val text: String) {
        private var pos = 0
        private var depth = 0

        fun atEnd(): Boolean = pos >= text.length

        fun skipWhitespace() {
            while (pos < text.length) {
                val c = text[pos]
                if (c != ' ' && c != '\t' && c != '\n' && c != '\r') return
                pos++
            }
        }

        fun readValue(): Any? {
            skipWhitespace()
            val c = peek()
            return when {
                c == '{' -> readObject()
                c == '[' -> readArray()
                c == '"' -> readString()
                c == 't' -> readLiteral("true", true)
                c == 'f' -> readLiteral("false", false)
                c == 'n' -> readLiteral("null", null)
                c == '-' || isDigit(c) -> readNumber()
                else -> fail()
            }
        }

        private fun readObject(): Map<String, Any?> {
            enter()
            pos++
            val map = LinkedHashMap<String, Any?>()
            skipWhitespace()
            if (peek() == '}') {
                pos++
                depth--
                return map
            }
            while (true) {
                skipWhitespace()
                if (peek() != '"') fail()
                val key = readString()
                skipWhitespace()
                if (peek() != ':') fail()
                pos++
                map[key] = readValue()
                skipWhitespace()
                when (peek()) {
                    ',' -> pos++
                    '}' -> {
                        pos++
                        depth--
                        return map
                    }

                    else -> fail()
                }
            }
        }

        private fun readArray(): List<Any?> {
            enter()
            pos++
            val list = ArrayList<Any?>()
            skipWhitespace()
            if (peek() == ']') {
                pos++
                depth--
                return list
            }
            while (true) {
                list.add(readValue())
                skipWhitespace()
                when (peek()) {
                    ',' -> pos++
                    ']' -> {
                        pos++
                        depth--
                        return list
                    }

                    else -> fail()
                }
            }
        }

        private fun readString(): String {
            pos++
            val sb = StringBuilder()
            while (pos < text.length) {
                val c = text[pos++]
                when {
                    c == '"' -> return sb.toString()
                    c == '\\' -> readEscape(sb)
                    c < ' ' -> fail()
                    else -> sb.append(c)
                }
            }
            fail()
        }

        private fun readEscape(sb: StringBuilder) {
            if (pos >= text.length) fail()
            when (text[pos++]) {
                '"' -> sb.append('"')
                '\\' -> sb.append('\\')
                '/' -> sb.append('/')
                'b' -> sb.append('\b')
                'f' -> sb.append('\u000C')
                'n' -> sb.append('\n')
                'r' -> sb.append('\r')
                't' -> sb.append('\t')
                'u' -> {
                    if (pos + 4 > text.length) fail()
                    val hex = text.substring(pos, pos + 4)
                    val code = hex.toIntOrNull(16) ?: fail()
                    sb.append(code.toChar())
                    pos += 4
                }

                else -> fail()
            }
        }

        private fun readNumber(): Number {
            val start = pos
            if (pos < text.length && text[pos] == '-') pos++
            while (pos < text.length && isDigit(text[pos])) pos++
            var isDecimal = false
            if (pos < text.length && text[pos] == '.') {
                isDecimal = true
                pos++
                while (pos < text.length && isDigit(text[pos])) pos++
            }
            if (pos < text.length && (text[pos] == 'e' || text[pos] == 'E')) {
                isDecimal = true
                pos++
                if (pos < text.length && (text[pos] == '+' || text[pos] == '-')) pos++
                while (pos < text.length && isDigit(text[pos])) pos++
            }
            val raw = text.substring(start, pos)
            if (raw.isEmpty() || raw == "-") fail()
            if (!isDecimal) {
                val long = raw.toLongOrNull() ?: return raw.toDoubleOrNull() ?: fail()
                return if (long in Int.MIN_VALUE..Int.MAX_VALUE) long.toInt() else long
            }
            return raw.toDoubleOrNull() ?: fail()
        }

        private fun readLiteral(literal: String, result: Any?): Any? {
            if (!text.startsWith(literal, pos)) fail()
            pos += literal.length
            return result
        }

        private fun enter() {
            depth++
            if (depth > MAX_DEPTH) fail()
        }

        private fun peek(): Char = if (pos < text.length) text[pos] else fail()

        private fun isDigit(c: Char): Boolean = c in '0'..'9'

        private fun fail(): Nothing = throw JsonParseException()
    }
}
