package io.ashgate.android

import java.io.PrintWriter
import java.io.StringWriter
import java.util.Locale

/**
 * Pure textual redaction of secrets that may appear in log messages, stack
 * traces and structured fields.
 *
 * This is the Kotlin port of `ashgate-src/internal/logging/sanitize.go`: the
 * markers, the host masking rules and the key classification are the same, so
 * a record written by the app and one written by the Go core read alike.
 *
 * Pure Kotlin: no `android.*` and no `org.json.*` imports, so it runs in plain
 * JVM tests. All regular expressions are immutable and therefore safe to share
 * between threads.
 */
object LogSanitizer {
    /** Replaces one credential value. */
    const val REDACTED = "[REDACTED]"

    /** Replaces a whole proxy/VPN share link. */
    const val REDACTED_PROXY_LINK = "[REDACTED_PROXY_LINK]"

    /** Replaces a UUID or a dashless UUID (32 hex digits). */
    const val REDACTED_UUID = "[REDACTED_UUID]"

    /** Replaces a subscription path. */
    const val REDACTED_SUB_URL = "[REDACTED_SUB_URL]"

    /** Upper bound of [sanitizeText] output in UTF-16 characters. */
    const val MAX_TEXT_CHARS = 32 * 1024

    private const val MAX_STACK_CHARS = 16 * 1024
    private const val MAX_DEPTH = 32

    // ---- Whole proxy/VPN share links ----
    private val PROXY_LINK = Regex(
        "(?i)\\b(?:vless|vmess|trojan|ssr|socks5|socks|ss|hysteria2|hy2|tuic)" +
            "://[^\\s\"'<>()\\[\\]{},;]+"
    )

    // ---- Any URL, so embedded credentials and subscription secrets can be
    // rewritten without touching the surrounding text ----
    private val URL_RE = Regex("(?i)\\b[a-z][a-z0-9+.\\-]*://[^\\s\"'<>\\\\]+")

    private val UUID_RE = Regex(
        "(?i)\\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b"
    )
    private val HEX32_RE = Regex("(?i)\\b[0-9a-f]{32}\\b")

    private val AUTH_HEADER = Regex(
        "(?i)(authorization\\s*:\\s*)(?:(?:bearer|basic|digest|negotiate)\\s+)?[^\\s,;]+"
    )
    private val BARE_BEARER = Regex("(?i)\\b(Bearer)\\s+[A-Za-z0-9._~+/=\\-]{8,}")
    private val COOKIE_HEADER = Regex("(?i)((?:set-)?cookie\\s*:\\s*)[^\\r\\n\"'<]+")
    private val TOKEN_HEADER = Regex("(?i)(x-ashgate-token\\s*:\\s*)[^\\s\"',;]+")
    private val DPAPI_BLOB = Regex("(?i)\\bdpapi:[a-z0-9+/=_\\-]{8,}")

    // ---- key=value and `"key":"value"` pairs; quoted values are handled
    // before unquoted ones so JSON keeps its quotes ----
    private const val KV_KEY =
        "password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|" +
            "refresh[_-]?token|private[_-]?key|public[_-]?key|pbk|short[_-]?id|sid|" +
            "local[_-]?pass|local[_-]?auth[_-]?pass|pub[_-]?pass|spider[_-]?x|spx|" +
            "pcs|sealed|uuid|credentials|credential|auth|pass"

    private val KV_QUOTED_DOUBLE = Regex("(?i)\\b($KV_KEY)\\b([\"']?\\s*[:=]\\s*)\"[^\"]*\"")
    private val KV_QUOTED_SINGLE = Regex("(?i)\\b($KV_KEY)\\b([\"']?\\s*[:=]\\s*)'[^']*'")
    private val KV_PLAIN = Regex(
        "(?i)\\b($KV_KEY)\\b([\"']?\\s*[:=]\\s*)(\\[REDACTED(?:_[A-Z_]+)?\\]|[^\\s,;&}\\]\"']+)"
    )

    // ---- Structured field classification (sanitize.go) ----
    private val SENSITIVE_NAMES = setOf(
        "password", "pass", "passwd", "pwd",
        "localpass", "localauthpass", "pubpass",
        "secret", "token", "apikey", "accesstoken",
        "refreshtoken", "authorization", "cookie", "setcookie",
        "xashgatetoken", "uuid", "pbk", "publickey",
        "privatekey", "sid", "shortid", "spx", "spiderx",
        "sealed", "link", "suburl", "subscriptionurl",
        "pcs", "pinnedpeercertsha256", "pinnedsha256",
        "credential", "credentials", "auth", "key",
    )

    private val USER_KEYS = setOf("username", "user", "localuser", "localauthuser", "pubuser")

    private val ADDRESS_KEYS = setOf(
        "server", "serveraddr", "proxyaddr", "proxyaddress", "remoteserver",
        "upstreamaddr", "endpoint", "address", "host", "hostname", "serverhost",
        "sni", "servername", "resolvedip", "dst",
    )

    private val SECRET_QUERY_KEYS = setOf(
        "token", "key", "secret", "pass", "password", "pwd", "auth", "uuid",
        "pbk", "sid", "shortid", "spx", "pcs", "accesstoken", "apikey", "bearer",
    )

    // -----------------------------------------------------------------------
    // Host masking
    // -----------------------------------------------------------------------

    /**
     * Partially masks a proxy or VPN server address so a log still shows the
     * provider and port while the exact host stays private. Mirrors
     * `logging.MaskServerAddr`:
     *
     * ```
     * 127.0.0.1:34010           -> unchanged (local relay debugging)
     * 10.1.2.3:1080             -> unchanged (private network)
     * 203.0.113.10:443          -> 203.0.*.*:443
     * [2001:db8:85a3::1]:443    -> [2001:db8:*:*]:443
     * vpn-node1.example.com:443 -> v***.example.com:443
     * myvps.ru:443              -> m***.ru:443
     * myhost:443                -> m***:443
     * ```
     *
     * An address that already contains `*` is returned unchanged, so the
     * function is idempotent.
     */
    fun maskServerAddr(addr: String): String {
        if (addr.isEmpty()) return addr
        if (addr.contains('*')) return addr
        val (host, port) = splitHostPortLoose(addr)
        if (host.isEmpty()) return addr
        if (readableHost(host)) return addr
        val masked = maskBareHost(host)
        if (masked == host) return addr
        return if (port.isNotEmpty()) joinHostPort(masked, port) else masked
    }

    /** Alias of [maskServerAddr]; accepts a bare host or `host:port`. */
    fun maskHost(host: String): String = maskServerAddr(host)

    /** Split `host:port` and `[v6]:port`; the whole string is the host otherwise. */
    private fun splitHostPortLoose(addr: String): Pair<String, String> {
        if (addr.startsWith("[")) {
            val close = addr.indexOf(']')
            if (close > 0) {
                val host = addr.substring(1, close)
                val rest = addr.substring(close + 1)
                if (rest.isEmpty()) return host to ""
                if (rest.startsWith(":")) return host to rest.substring(1)
            }
        }
        val first = addr.indexOf(':')
        if (first >= 0 && first == addr.lastIndexOf(':')) {
            return addr.substring(0, first) to addr.substring(first + 1)
        }
        return addr to ""
    }

    private fun joinHostPort(host: String, port: String): String =
        if (host.contains(':')) "[$host]:$port" else "$host:$port"

    /** Loopback, RFC1918/ULA and the unspecified address carry no privacy risk. */
    private fun readableHost(host: String): Boolean {
        val h = host.trim().trim('[', ']')
        if (h.equals("localhost", ignoreCase = true)) return true
        val v4 = parseIpv4(h)
        if (v4 != null) return readableIpv4(v4)
        val v6 = parseIpv6(h)
        if (v6 != null) {
            // IPv4-mapped addresses follow the IPv4 rules, as Go's To4 does.
            if (v6[0] == 0 && v6[1] == 0 && v6[2] == 0 && v6[3] == 0 && v6[4] == 0 && v6[5] == 0xffff) {
                val a = v6[6] shr 8
                val b = v6[6] and 0xff
                val c = v6[7] shr 8
                val d = v6[7] and 0xff
                return readableIpv4(intArrayOf(a, b, c, d))
            }
            var loopback = true
            var unspecified = true
            for (i in 0 until 7) {
                if (v6[i] != 0) {
                    loopback = false
                    unspecified = false
                }
            }
            if (v6[7] != 1) loopback = false
            if (v6[7] != 0) unspecified = false
            val ula = (v6[0] and 0xfe00) == 0xfc00
            return loopback || unspecified || ula
        }
        return false
    }

    private fun readableIpv4(v4: IntArray): Boolean =
        v4[0] == 127 ||
            v4[0] == 10 ||
            (v4[0] == 172 && v4[1] in 16..31) ||
            (v4[0] == 192 && v4[1] == 168) ||
            (v4[0] == 0 && v4[1] == 0 && v4[2] == 0 && v4[3] == 0)

    /** Masks one bare host (no port). Mirrors `logging.maskHost`. */
    private fun maskBareHost(host: String): String {
        val h = host.trim().trim('[', ']')
        if (h.isEmpty()) return host
        val v4 = parseIpv4(h)
        if (v4 != null) return "${v4[0]}.${v4[1]}.*.*"
        val v6 = parseIpv6(h)
        if (v6 != null) {
            return Integer.toHexString(v6[0]) + ":" + Integer.toHexString(v6[1]) + ":*:*"
        }
        val labels = h.split('.')
        val first = labels[0]
        if (first.isNotEmpty()) {
            val maskedFirst = maskLabel(first)
            if (labels.size == 1) return maskedFirst
            return maskedFirst + "." + labels.subList(1, labels.size).joinToString(".")
        }
        if (labels.size > 1) {
            return "*." + labels.subList(1, labels.size).joinToString(".")
        }
        return "*"
    }

    /** Keeps the first code point of one host name label. */
    private fun maskLabel(label: String): String {
        if (label.isEmpty()) return "***"
        val first = label[0]
        val head = if (Character.isHighSurrogate(first) && label.length > 1) {
            label.substring(0, 2)
        } else {
            label.substring(0, 1)
        }
        return head + "***"
    }

    // -----------------------------------------------------------------------
    // Free text
    // -----------------------------------------------------------------------

    /**
     * Redacts every known secret form while leaving ordinary messages, paths
     * and rule names untouched: proxy links, URL userinfo, subscription
     * URLs/secrets, UUIDs, Authorization/Cookie/X-Ashgate-Token headers, DPAPI
     * blobs and `key=value` password/token/pbk/sid/sealed pairs.
     */
    fun sanitizeText(input: String): String {
        if (input.isEmpty()) return input
        var out = input
        out = PROXY_LINK.replace(out, REDACTED_PROXY_LINK)
        out = URL_RE.replace(out) { match -> sanitizeUrl(match.value) }
        out = AUTH_HEADER.replace(out) { match -> match.groupValues[1] + REDACTED }
        out = BARE_BEARER.replace(out) { match -> match.groupValues[1] + " " + REDACTED }
        out = COOKIE_HEADER.replace(out) { match -> match.groupValues[1] + REDACTED }
        out = TOKEN_HEADER.replace(out) { match -> match.groupValues[1] + REDACTED }
        out = DPAPI_BLOB.replace(out, "dpapi:$REDACTED")
        out = KV_QUOTED_DOUBLE.replace(out) { match ->
            match.groupValues[1] + match.groupValues[2] + "\"" + REDACTED + "\""
        }
        out = KV_QUOTED_SINGLE.replace(out) { match ->
            match.groupValues[1] + match.groupValues[2] + "'" + REDACTED + "'"
        }
        out = KV_PLAIN.replace(out) { match ->
            if (match.groupValues[3].startsWith("[REDACTED")) {
                match.value
            } else {
                match.groupValues[1] + match.groupValues[2] + REDACTED
            }
        }
        out = UUID_RE.replace(out, REDACTED_UUID)
        out = HEX32_RE.replace(out) { match ->
            if (match.value.any { it in 'a'..'f' || it in 'A'..'F' }) REDACTED_UUID else match.value
        }
        return truncate(out)
    }

    /**
     * Rewrites one URL that carries credentials, a secret query parameter or
     * a subscription path. A benign URL is returned unchanged so ordinary
     * links in log messages stay readable.
     */
    private fun sanitizeUrl(raw: String): String {
        val schemeEnd = raw.indexOf("://")
        if (schemeEnd <= 0) return raw
        val scheme = raw.substring(0, schemeEnd)
        val rest = raw.substring(schemeEnd + 3)
        if (rest.isEmpty()) return raw
        var authorityEnd = rest.length
        for (i in rest.indices) {
            val c = rest[i]
            if (c == '/' || c == '?' || c == '#') {
                authorityEnd = i
                break
            }
        }
        val authority = rest.substring(0, authorityEnd)
        if (authority.isEmpty()) return raw
        val suffix = rest.substring(authorityEnd)
        val at = authority.lastIndexOf('@')
        val hasUser = at >= 0
        val hostPort = if (hasUser) authority.substring(at + 1) else authority
        if (hostPort.isEmpty()) return raw
        val (host, _) = splitHostPortLoose(hostPort)
        if (host.isEmpty()) return raw

        var fragment = ""
        var beforeFragment = suffix
        val hash = suffix.indexOf('#')
        if (hash >= 0) {
            fragment = suffix.substring(hash)
            beforeFragment = suffix.substring(0, hash)
        }
        var path = beforeFragment
        var query = ""
        val q = beforeFragment.indexOf('?')
        if (q >= 0) {
            path = beforeFragment.substring(0, q)
            query = beforeFragment.substring(q + 1)
        }
        val secretQuery = queryParams(query).any { secretQueryKey(it) }
        val lowerPath = path.lowercase(Locale.ROOT)
        val isSub = lowerPath.contains("/sub/") || lowerPath.contains("/subscription/") ||
            lowerPath.contains("/subscribe/") || lowerPath.contains("/clash/") ||
            lowerPath == "/sub" || lowerPath == "/subscription" ||
            lowerPath == "/subscribe" || lowerPath == "/clash" ||
            pathLooksSecret(path)
        if (!hasUser && !secretQuery && !isSub) return raw

        val sb = StringBuilder(raw.length)
        sb.append(scheme).append("://")
        if (hasUser) sb.append(REDACTED).append('@')
        sb.append(maskServerAddr(hostPort))
        if (isSub) {
            sb.append('/').append(REDACTED_SUB_URL)
        } else {
            sb.append(path)
            if (query.isNotEmpty()) {
                sb.append('?').append(sanitizeQuery(query))
            }
        }
        sb.append(fragment)
        return sb.toString()
    }

    private fun queryParams(query: String): List<String> {
        if (query.isEmpty()) return emptyList()
        val names = ArrayList<String>(4)
        for (part in query.split('&')) {
            if (part.isEmpty()) continue
            names.add(percentDecode(part.substringBefore('=')))
        }
        return names
    }

    private fun sanitizeQuery(query: String): String {
        val out = StringBuilder(query.length)
        val parts = query.split('&')
        for ((index, part) in parts.withIndex()) {
            if (index > 0) out.append('&')
            val eq = part.indexOf('=')
            if (eq < 0) {
                if (secretQueryKey(percentDecode(part))) {
                    out.append(part).append('=').append(REDACTED)
                } else {
                    out.append(part)
                }
                continue
            }
            val name = part.substring(0, eq)
            if (secretQueryKey(percentDecode(name))) {
                out.append(name).append('=').append(REDACTED)
            } else {
                out.append(part)
            }
        }
        return out.toString()
    }

    private fun secretQueryKey(name: String): Boolean = normalizeKeyName(name) in SECRET_QUERY_KEYS

    /** A path segment that looks like a subscription token rather than a file. */
    private fun pathLooksSecret(path: String): Boolean {
        for (segment in path.split('/')) {
            if (segment.isEmpty()) continue
            if (looksLikeSecretSegment(segment)) return true
        }
        return false
    }

    /**
     * A token-like segment: at least eight token characters, and either mixed
     * case (a random base62 id) or 24+ characters with a digit.
     */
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

    private fun percentDecode(value: String): String {
        if (value.indexOf('%') < 0) return value
        val out = StringBuilder(value.length)
        var i = 0
        while (i < value.length) {
            val c = value[i]
            if (c == '%' && i + 2 < value.length) {
                val hi = hexDigit(value[i + 1])
                val lo = hexDigit(value[i + 2])
                if (hi != null && lo != null) {
                    out.append(((hi shl 4) or lo).toChar())
                    i += 3
                    continue
                }
            }
            out.append(c)
            i++
        }
        return out.toString()
    }

    // -----------------------------------------------------------------------
    // Structured values
    // -----------------------------------------------------------------------

    /**
     * Sanitizes one structured log attribute using its key: sensitive keys
     * become [REDACTED], address keys are masked with [maskServerAddr], other
     * strings pass through [sanitizeText], and maps/iterables/arrays are
     * walked recursively.
     */
    fun sanitizeValue(key: String, value: Any?): Any? = sanitizeValueDepth(key, value, 0)

    /** Sanitizes every value of a structured context map. */
    fun sanitizeContext(ctx: Map<String, Any?>): Map<String, Any?> {
        if (ctx.isEmpty()) return ctx
        val out = LinkedHashMap<String, Any?>(ctx.size)
        for ((key, value) in ctx) {
            out[key] = sanitizeValueDepth(key, value, 0)
        }
        return out
    }

    private fun sanitizeValueDepth(key: String, value: Any?, depth: Int): Any? {
        if (value == null) return null
        if (depth > MAX_DEPTH) return REDACTED
        val normalized = normalizeKeyName(key)
        if (sensitiveKey(normalized) || userKey(normalized)) {
            return redactValue(value)
        }
        if (addressKey(normalized)) {
            val text = value as? String
            if (text != null) {
                return if (text.isEmpty() || text.contains("://")) {
                    sanitizeText(text)
                } else {
                    maskServerAddr(text)
                }
            }
        }
        return when (value) {
            is String -> sanitizeText(value)
            is Map<*, *> -> {
                val out = LinkedHashMap<String, Any?>(value.size)
                for ((childKey, child) in value) {
                    val name = childKey?.toString() ?: "null"
                    out[name] = sanitizeValueDepth(name, child, depth + 1)
                }
                out
            }
            is Iterable<*> -> {
                val out = ArrayList<Any?>()
                for (child in value) {
                    out.add(sanitizeValueDepth(key, child, depth + 1))
                }
                out
            }
            is Array<*> -> {
                val out = ArrayList<Any?>(value.size)
                for (child in value) {
                    out.add(sanitizeValueDepth(key, child, depth + 1))
                }
                out
            }
            else -> value
        }
    }

    /** The value a sensitive key turns into; an absent string stays empty. */
    private fun redactValue(value: Any?): Any? =
        if (value is String && value.isEmpty()) value else REDACTED

    /** Lower-cases a key and drops `_`, `-` and spaces, as `normalizeKeyName`. */
    private fun normalizeKeyName(key: String): String {
        val out = StringBuilder(key.length)
        for (c in key) {
            when {
                c in 'A'..'Z' -> out.append(c + 32)
                c == '_' || c == '-' || c == ' ' -> Unit
                else -> out.append(c)
            }
        }
        return out.toString()
    }

    private fun sensitiveKey(n: String): Boolean {
        if (n.isEmpty()) return false
        if (n in SENSITIVE_NAMES) return true
        return when {
            n.endsWith("password") || n.endsWith("passwd") -> true
            n.endsWith("pass") && !n.endsWith("bypass") -> true
            n.endsWith("token") -> true
            n.endsWith("secret") -> true
            n.endsWith("apikey") || n.endsWith("publickey") || n.endsWith("privatekey") ||
                n.endsWith("secretkey") || n.endsWith("accesskey") || n.endsWith("masterkey") -> true
            n.endsWith("auth") && !n.endsWith("oauth") -> true
            else -> false
        }
    }

    private fun userKey(n: String): Boolean = n in USER_KEYS

    private fun addressKey(n: String): Boolean = n in ADDRESS_KEYS

    // -----------------------------------------------------------------------
    // Throwables
    // -----------------------------------------------------------------------

    /** Sanitized [Throwable.getMessage]; the class name when it is blank. */
    fun maskThrowableMessage(t: Throwable): String {
        val message = t.message
        if (message == null || message.isBlank()) return t.javaClass.name
        return sanitizeText(message)
    }

    /** Sanitized, length-limited stack trace. */
    fun maskThrowableStack(t: Throwable): String {
        val writer = StringWriter()
        PrintWriter(writer).use { printWriter -> t.printStackTrace(printWriter) }
        val sanitized = sanitizeText(writer.toString())
        return if (sanitized.length <= MAX_STACK_CHARS) sanitized else sanitized.take(MAX_STACK_CHARS)
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    private fun truncate(value: String): String =
        if (value.length <= MAX_TEXT_CHARS) value else value.take(MAX_TEXT_CHARS)

    private fun parseIpv4(value: String): IntArray? {
        val parts = value.split('.')
        if (parts.size != 4) return null
        val out = IntArray(4)
        for (i in 0 until 4) {
            val part = parts[i]
            if (part.isEmpty() || part.length > 3) return null
            var octet = 0
            for (c in part) {
                if (c !in '0'..'9') return null
                octet = octet * 10 + (c - '0')
            }
            if (octet > 255) return null
            out[i] = octet
        }
        return out
    }

    /** Parses an IPv6 literal (with optional zone) into eight hex groups. */
    private fun parseIpv6(raw: String): IntArray? {
        var s = raw
        val zone = s.indexOf('%')
        if (zone >= 0) s = s.substring(0, zone)
        if (s.isEmpty()) return null
        val doubleColon = s.indexOf("::")
        if (doubleColon >= 0 && s.indexOf("::", doubleColon + 2) >= 0) return null
        val compressed = doubleColon >= 0
        val headPart = if (compressed) s.substring(0, doubleColon) else s
        val tailPart = if (compressed) s.substring(doubleColon + 2) else ""
        val head = parseHextets(headPart) ?: return null
        val tail = parseHextets(tailPart) ?: return null
        val total = head.size + tail.size
        if (compressed) {
            if (total > 7) return null
        } else if (total != 8) {
            return null
        }
        val groups = IntArray(8)
        for (i in head.indices) groups[i] = head[i]
        val zeros = 8 - total
        for (i in tail.indices) groups[head.size + zeros + i] = tail[i]
        return groups
    }

    private fun parseHextets(part: String): List<Int>? {
        if (part.isEmpty()) return emptyList()
        val pieces = part.split(':')
        val out = ArrayList<Int>(pieces.size + 1)
        for ((index, piece) in pieces.withIndex()) {
            if (piece.isEmpty()) return null
            if (piece.contains('.')) {
                if (index != pieces.size - 1) return null
                val v4 = parseIpv4(piece) ?: return null
                out.add((v4[0] shl 8) or v4[1])
                out.add((v4[2] shl 8) or v4[3])
                continue
            }
            if (piece.length > 4) return null
            var value = 0
            for (c in piece) {
                val digit = hexDigit(c) ?: return null
                value = value * 16 + digit
            }
            out.add(value)
        }
        return out
    }

    private fun hexDigit(c: Char): Int? = when (c) {
        in '0'..'9' -> c - '0'
        in 'a'..'f' -> c - 'a' + 10
        in 'A'..'F' -> c - 'A' + 10
        else -> null
    }
}
