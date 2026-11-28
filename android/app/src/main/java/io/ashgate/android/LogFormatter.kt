package io.ashgate.android

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/** One structured log line. */
data class LogRecord(
    val ts: String,
    val level: LogLevel,
    val category: LogCategory,
    val thread: String,
    val sessionId: String,
    val connectionId: String? = null,
    val message: String,
    val context: Map<String, Any?> = emptyMap(),
    val errorType: String? = null,
    val errorMessage: String? = null,
    val errorStack: String? = null,
)

/**
 * JSON Lines encoder and decoder for [LogRecord].
 *
 * Pure Kotlin (no `org.json.*`, no `android.*`): the small parser here handles
 * exactly what this class writes plus flat context objects from the Go core,
 * and it is used by the JVM unit tests and the log viewer.
 */
object LogFormatter {
    private const val TIMESTAMP_PATTERN = "yyyy-MM-dd'T'HH:mm:ss.SSS'Z'"
    private const val HEX = "0123456789abcdef"
    private const val MAX_DEPTH = 64

    private val timestampFormat = object : ThreadLocal<SimpleDateFormat>() {
        override fun initialValue(): SimpleDateFormat {
            val format = SimpleDateFormat(TIMESTAMP_PATTERN, Locale.US)
            format.timeZone = TimeZone.getTimeZone("UTC")
            format.isLenient = false
            return format
        }
    }

    /** ISO-8601 UTC timestamp with milliseconds: `2026-11-28T10:20:30.123Z`. */
    fun formatTimestamp(epochMillis: Long): String {
        val format = timestampFormat.get()!!
        return format.format(Date(epochMillis))
    }

    /** Serializes a record as one line of valid JSON (no raw CR/LF). */
    fun toJsonLine(record: LogRecord): String {
        val sb = StringBuilder(256)
        sb.append('{')
        appendStringField(sb, "ts", record.ts, first = true)
        appendStringField(sb, "lvl", record.level.shortName, first = false)
        appendStringField(sb, "cat", record.category.name, first = false)
        appendStringField(sb, "thr", record.thread, first = false)
        appendStringField(sb, "sid", record.sessionId, first = false)
        val connectionId = record.connectionId
        if (connectionId != null) {
            appendStringField(sb, "cid", connectionId, first = false)
        }
        appendStringField(sb, "msg", record.message, first = false)
        if (record.context.isNotEmpty()) {
            sb.append(",\"ctx\":")
            appendJsonObject(sb, record.context)
        }
        val errorType = record.errorType
        val errorMessage = record.errorMessage
        val errorStack = record.errorStack
        if (errorType != null || errorMessage != null || errorStack != null) {
            sb.append(",\"err\":{")
            var first = true
            if (errorType != null) {
                appendStringField(sb, "type", errorType, first = true)
                first = false
            }
            if (errorMessage != null) {
                appendStringField(sb, "msg", errorMessage, first = first)
                first = false
            }
            if (errorStack != null) {
                appendStringField(sb, "stack", errorStack, first = first)
            }
            sb.append('}')
        }
        sb.append('}')
        return sb.toString()
    }

    /** Decodes a line written by [toJsonLine]; null for anything malformed. */
    fun parseJsonLine(line: String): LogRecord? {
        val obj = parseJsonObjectOrNull(line) ?: return null
        val message = obj["msg"] as? String ?: return null
        val error = obj["err"] as? Map<*, *>
        val context = (obj["ctx"] as? Map<*, *>)?.let { rawContext ->
            val map = LinkedHashMap<String, Any?>(rawContext.size)
            for ((key, value) in rawContext) {
                map[key?.toString() ?: "null"] = value
            }
            map
        } ?: emptyMap()
        return LogRecord(
            ts = obj["ts"] as? String ?: "",
            level = LogLevel.fromName(obj["lvl"] as? String) ?: LogLevel.INFO,
            category = LogCategory.fromName(obj["cat"] as? String) ?: LogCategory.SYSTEM,
            thread = obj["thr"] as? String ?: "",
            sessionId = obj["sid"] as? String ?: "",
            connectionId = obj["cid"] as? String,
            message = message,
            context = context,
            errorType = error?.get("type") as? String,
            errorMessage = error?.get("msg") as? String,
            errorStack = error?.get("stack") as? String,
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

    private fun appendStringField(sb: StringBuilder, name: String, value: String, first: Boolean) {
        if (!first) sb.append(',')
        appendJsonString(sb, name)
        sb.append(':')
        appendJsonString(sb, value)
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
