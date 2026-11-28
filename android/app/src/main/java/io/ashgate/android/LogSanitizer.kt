package io.ashgate.android

import java.io.PrintWriter
import java.io.StringWriter

/**
 * Purely textual redaction of secrets that may appear in log messages, stack
 * traces and structured context values: proxy links, subscription URLs,
 * UUIDs, bearer tokens and `key=value` pairs.
 *
 * Pure Kotlin: no `android.*` and no `org.json.*` imports, so it runs in plain
 * JVM tests. All regular expressions are immutable and therefore safe to share
 * between threads.
 */
object LogSanitizer {
    private const val MASK = "***"
    private const val UUID_MASK = "***-uuid-***"
    private const val TRUNCATED = "...<truncated>"
    private const val MAX_TEXT_CHARS = 32 * 1024
    private const val MAX_STACK_CHARS = 16 * 1024

    /**
     * Names whose values are secrets, in `key=value`, `key: value` and
     * `"key":"value"` forms. Longer alternatives come first, and `\b` around
     * the name keeps `compass=` and `monkey=` out.
     */
    private const val SECRET_KEY_PATTERN =
        "pbk|public_?key|private_?key|short_?id|password|passwd|pass|pwd|" +
            "token|secret|api_?key|authorization|bearer|uuid|credentials|" +
            "cookie|set-cookie|x-auth|sid|spx|key"

    private val PROXY_LINK = Regex(
        """(?i)\b(vless|vmess|trojan|ss|socks5|socks|hysteria2|hy2|tuic)://[^\s"'<>)\]]*"""
    )

    private val HTTP_LINK = Regex("""(?i)\bhttps?://[^\s"'<>)\]]*""")

    private val AUTH_HEADER = Regex("""(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=\-]+""")

    private val JSON_SECRET_PAIR = Regex(
        "(?i)(\"(?:$SECRET_KEY_PATTERN)\"\\s*:\\s*)\"[^\"]*\""
    )

    private val JSON_SECRET_PAIR_SINGLE = Regex(
        "(?i)('(?:$SECRET_KEY_PATTERN)'\\s*:\\s*)'[^']*'"
    )

    private val BARE_SECRET_PAIR = Regex(
        "(?i)\\b($SECRET_KEY_PATTERN)\\b(\\s*[:=]\\s*)(\"[^\"]*\"|'[^']*'|[^\\s,;&\"'}\\]]+)"
    )

    private val UUID_RE = Regex(
        """(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"""
    )

    private val HEX32_RE = Regex("""(?i)\b[0-9a-f]{32}\b""")

    private val SENSITIVE_QUERY_KEYS = listOf(
        "token", "key", "secret", "auth", "pass", "password", "passwd", "pwd",
        "pbk", "publickey", "public_key", "sid", "shortid", "short_id", "spx",
        "uuid", "apikey", "api_key", "authorization", "credentials",
    )

    private val SUBSCRIPTION_SEGMENTS = listOf(
        "sub", "subs", "subscription", "subscribe", "clash", "token",
    )

    private val SENSITIVE_CONTEXT_WORDS = listOf(
        "pass", "pwd", "secret", "token", "key", "uuid", "link", "pbk", "sid",
        "spx", "auth", "cred", "cookie", "payload", "body", "raw",
    )

    private val SAFE_CONTEXT_KEYS = listOf("ratelimitkey", "profilekind", "kind", "keycount")

    private val HOST_KEYS = listOf(
        "host", "hostname", "serverhost", "address", "server", "ip", "sni",
        "servername", "remote", "endpoint",
    )

    /**
     * Partially hides a host while keeping the shape recognizable:
     * `1.2.3.4` -> `1.2.***.4`, `2001:db8::1` -> `2001:***`,
     * `myserver.example.com` -> `my***.com`. A trailing `:port` is kept.
     */
    fun maskHost(host: String): String {
        val trimmed = host.trim()
        if (trimmed.isEmpty()) return MASK
        if (trimmed.contains(MASK)) return trimmed
        if (trimmed.startsWith('[')) {
            val close = trimmed.indexOf(']')
            if (close < 0) return MASK
            val inner = trimmed.substring(1, close)
            val rest = trimmed.substring(close + 1)
            val port = if (rest.startsWith(':') && rest.length > 1) rest else ""
            return "[" + maskIpv6(inner) + "]" + port
        }
        var colons = 0
        for (c in trimmed) {
            if (c == ':') colons++
        }
        if (colons >= 2) return maskIpv6(trimmed)
        if (colons == 1) {
            val name = trimmed.substringBefore(':')
            val port = trimmed.substringAfter(':')
            if (port.isNotEmpty() && port.all { it.isDigit() }) {
                return maskHostName(name) + ":" + port
            }
        }
        return maskHostName(trimmed)
    }

    /** Redacts links, UUIDs, tokens and sensitive pairs in free text. */
    fun sanitizeText(input: String): String {
        if (input.isEmpty()) return input
        var out = input
        out = PROXY_LINK.replace(out) { match -> maskProxyMatch(match.value) }
        out = HTTP_LINK.replace(out) { match -> maskHttpMatch(match.value) }
        out = AUTH_HEADER.replace(out) { match -> match.groupValues[1] + " " + MASK }
        out = UUID_RE.replace(out, UUID_MASK)
        out = HEX32_RE.replace(out, UUID_MASK)
        out = JSON_SECRET_PAIR.replace(out) { match -> match.groupValues[1] + "\"" + MASK + "\"" }
        out = JSON_SECRET_PAIR_SINGLE.replace(out) { match -> match.groupValues[1] + "'" + MASK + "'" }
        out = BARE_SECRET_PAIR.replace(out) { match -> maskPairMatch(match) }
        return truncate(out)
    }

    /**
     * Redacts a structured context map: secret-looking keys become `***`,
     * host-like keys are partially masked and plain strings are passed through
     * [sanitizeText]. Numbers, booleans and nulls are preserved as-is.
     */
    fun sanitizeContext(ctx: Map<String, Any?>): Map<String, Any?> {
        if (ctx.isEmpty()) return ctx
        val out = LinkedHashMap<String, Any?>(ctx.size)
        for ((key, value) in ctx) {
            out[key] = sanitizeContextValue(key, value)
        }
        return out
    }

    /** Sanitized and length-limited [Throwable.getMessage]. */
    fun maskThrowableMessage(t: Throwable): String {
        val message = t.message
        return if (message.isNullOrBlank()) t.javaClass.name else sanitizeText(message)
    }

    /** Sanitized and length-limited stack trace. */
    fun maskThrowableStack(t: Throwable): String {
        val writer = StringWriter()
        PrintWriter(writer).use { printWriter -> t.printStackTrace(printWriter) }
        val sanitized = sanitizeText(writer.toString())
        return if (sanitized.length <= MAX_STACK_CHARS) sanitized else sanitized.take(MAX_STACK_CHARS) + TRUNCATED
    }

    private fun sanitizeContextValue(key: String, value: Any?): Any? {
        if (value == null) return null
        if (isSafeContextKey(key)) {
            return if (value is String) sanitizeText(value) else value
        }
        if (isSensitiveContextKey(key)) return MASK
        if (isHostKey(key)) {
            val text = value.toString()
            return if (text.contains("://")) sanitizeText(text) else maskHost(text)
        }
        return when (value) {
            is String -> sanitizeText(value)
            is Boolean, is Number -> value
            is Char -> sanitizeText(value.toString())
            else -> sanitizeText(value.toString())
        }
    }

    private fun isSafeContextKey(key: String): Boolean =
        SAFE_CONTEXT_KEYS.any { it.equals(key, ignoreCase = true) }

    private fun isSensitiveContextKey(key: String): Boolean =
        SENSITIVE_CONTEXT_WORDS.any { key.contains(it, ignoreCase = true) }

    private fun isHostKey(key: String): Boolean =
        HOST_KEYS.any { it.equals(key, ignoreCase = true) }

    private fun maskProxyMatch(full: String): String {
        val separator = full.indexOf("://")
        if (separator < 0) return MASK
        val scheme = full.substring(0, separator)
        val body = stripTrailingPunctuation(full.substring(separator + 3))
        return maskProxyLink(scheme, body.value) + body.suffix
    }

    private fun maskProxyLink(scheme: String, body: String): String {
        val authorityEnd = body.indexOfFirst { it == '/' || it == '?' || it == '#' }
            .let { if (it < 0) body.length else it }
        val authority = body.substring(0, authorityEnd)
        val hostPort = if (authority.contains('@')) authority.substringAfterLast('@') else authority
        val masked = maskHostOrUnknown(hostPort)
        return if (masked == MASK) "$scheme://$MASK" else "$scheme://$masked/$MASK"
    }

    private fun maskHttpMatch(full: String): String {
        val separator = full.indexOf("://")
        if (separator < 0) return MASK
        val scheme = full.substring(0, separator)
        val body = stripTrailingPunctuation(full.substring(separator + 3))
        return maskHttpLink(scheme, body.value) + body.suffix
    }

    private fun maskHttpLink(scheme: String, body: String): String {
        val authorityEnd = body.indexOfFirst { it == '/' || it == '?' || it == '#' }
            .let { if (it < 0) body.length else it }
        val authority = body.substring(0, authorityEnd)
        val hasUserInfo = authority.contains('@')
        val hostPort = if (hasUserInfo) authority.substringAfterLast('@') else authority
        val maskedHost = maskHostOrUnknown(hostPort)

        val afterAuthority = body.substring(authorityEnd)
        val pathEnd = afterAuthority.indexOfFirst { it == '?' || it == '#' }
            .let { if (it < 0) afterAuthority.length else it }
        val path = afterAuthority.substring(0, pathEnd)
        val queryAndFragment = afterAuthority.substring(pathEnd)
        val query = if (queryAndFragment.startsWith('?')) {
            queryAndFragment.substring(1).substringBefore('#')
        } else {
            ""
        }

        val secret = hasUserInfo || pathLooksSecret(path) || hasSensitiveQuery(query)
        if (!secret) return "$scheme://$body"
        return if (maskedHost == MASK) "$scheme://$MASK" else "$scheme://$maskedHost/$MASK"
    }

    private class StrippedBody(val value: String, val suffix: String)

    private fun stripTrailingPunctuation(body: String): StrippedBody {
        var value = body
        var suffix = ""
        while (value.isNotEmpty() && value.last() in ".,;:!?") {
            suffix = value.last() + suffix
            value = value.dropLast(1)
        }
        return StrippedBody(value, suffix)
    }

    private fun maskPairMatch(match: MatchResult): String {
        val key = match.groupValues[1]
        val separator = match.groupValues[2]
        val value = match.groupValues[3]
        val masked = when {
            value.startsWith('"') -> "\"" + MASK + "\""
            value.startsWith('\'') -> "'" + MASK + "'"
            else -> MASK
        }
        return key + separator + masked
    }

    private fun pathLooksSecret(path: String): Boolean {
        val segments = path.split('/')
        for (segment in segments) {
            if (segment.isEmpty()) continue
            for (name in SUBSCRIPTION_SEGMENTS) {
                if (name.equals(segment, ignoreCase = true)) return true
            }
            if (looksLikeSecretSegment(segment)) return true
        }
        return false
    }

    private fun looksLikeSecretSegment(segment: String): Boolean {
        if (segment.length < 8) return false
        var upper = false
        var lower = false
        var digit = false
        for (c in segment) {
            when {
                c.isUpperCase() -> upper = true
                c.isLowerCase() -> lower = true
                c.isDigit() -> digit = true
                c == '-' || c == '_' || c == '.' || c == '%' || c == '+' || c == '=' -> Unit
                else -> return false
            }
        }
        return (upper && lower) || (segment.length >= 24 && digit)
    }

    private fun hasSensitiveQuery(query: String): Boolean {
        if (query.isEmpty()) return false
        for (part in query.split('&')) {
            val name = part.substringBefore('=')
            if (name.isEmpty()) continue
            for (sensitive in SENSITIVE_QUERY_KEYS) {
                if (sensitive.equals(name, ignoreCase = true)) return true
            }
        }
        return false
    }

    private fun maskHostOrUnknown(hostPort: String): String {
        val value = hostPort.trim()
        if (value.isEmpty()) return MASK
        if (value.contains('/') || value.contains('=')) return MASK
        if (!value.contains('.') && !value.contains(':') && value.length > 16) return MASK
        return maskHost(value)
    }

    private fun maskHostName(name: String): String {
        val labels = name.split('.').filter { it.isNotEmpty() }
        if (labels.isEmpty()) return MASK
        var allNumeric = true
        for (label in labels) {
            for (c in label) {
                if (!c.isDigit()) {
                    allNumeric = false
                    break
                }
            }
            if (!allNumeric) break
        }
        if (labels.size == 4 && allNumeric) {
            return labels[0] + "." + labels[1] + "." + MASK + "." + labels[3]
        }
        val first = labels.first()
        val maskedFirst = if (first.length <= 3) MASK else first.take(2) + MASK
        if (labels.size == 1) return maskedFirst
        return maskedFirst + "." + labels.last()
    }

    private fun maskIpv6(value: String): String {
        val withoutZone = if (value.contains('%')) value.substringBefore('%') else value
        val leading = withoutZone.substringBefore(':')
        return if (leading.isEmpty()) MASK else leading + ":" + MASK
    }

    private fun truncate(value: String): String {
        if (value.length <= MAX_TEXT_CHARS) return value
        return value.take(MAX_TEXT_CHARS) + TRUNCATED
    }
}
