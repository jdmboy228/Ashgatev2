package io.ashgate.android

/**
 * Minimal pure-Kotlin JSON encoder and parser used by [LogFormatter].
 *
 * No `org.json.*` or `android.*` dependencies so log encoding/decoding runs
 * identically in JVM unit tests and on Android.
 */
internal object SimpleJson {
    private const val HEX = "0123456789abcdef"
    private const val MAX_DEPTH = 64

    fun parseObjectOrNull(text: String): Map<String, Any?>? {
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

    fun appendObject(sb: StringBuilder, map: Map<*, *>) {
        sb.append('{')
        var first = true
        for ((key, value) in map) {
            if (!first) sb.append(',')
            first = false
            appendString(sb, key?.toString() ?: "null")
            sb.append(':')
            appendValue(sb, value)
        }
        sb.append('}')
    }

    fun appendArray(sb: StringBuilder, values: Iterable<*>) {
        sb.append('[')
        var first = true
        for (value in values) {
            if (!first) sb.append(',')
            first = false
            appendValue(sb, value)
        }
        sb.append(']')
    }

    fun appendValue(sb: StringBuilder, value: Any?) {
        when (value) {
            null -> sb.append("null")
            is String -> appendString(sb, value)
            is Boolean -> sb.append(value)
            is Int, is Long, is Short, is Byte -> sb.append(value.toString())
            is Double -> if (value.isFinite()) sb.append(value) else appendString(sb, value.toString())
            is Float -> if (value.isFinite()) sb.append(value) else appendString(sb, value.toString())
            is Number -> sb.append(value.toString())
            is Char -> appendString(sb, value.toString())
            is Map<*, *> -> appendObject(sb, value)
            is Iterable<*> -> appendArray(sb, value)
            is Array<*> -> appendArray(sb, value.toList())
            else -> appendString(sb, value.toString())
        }
    }

    fun appendString(sb: StringBuilder, value: String) {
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
