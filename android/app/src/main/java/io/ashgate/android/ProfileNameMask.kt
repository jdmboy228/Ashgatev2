package io.ashgate.android

import java.util.Locale

private val HOST_LIKE = Regex("^[A-Za-z0-9._:\\-\\[\\]]+$")

/**
 * A profile name that is really an address (`203.0.113.10`, `vpn.example.com`,
 * `[2001:db8::1]:443`) is masked like a server address; a human name
 * («Мой сервер») is kept.
 *
 * A name is host-like when it equals the profile host (case-insensitive),
 * starts with `host:`/`[host]:`, or is an IPv4/IPv6 literal or an ASCII
 * hostname: only `[A-Za-z0-9._:\-\[\]]` and at least one dot or colon. Pure
 * Kotlin, so it runs in plain JVM tests.
 */
fun maskProfileName(name: String, host: String): String {
    val value = name.trim()
    if (value.isEmpty()) return name
    val trimmedHost = host.trim()
    if (trimmedHost.isNotEmpty()) {
        val lowerName = value.lowercase(Locale.ROOT)
        val lowerHost = trimmedHost.lowercase(Locale.ROOT)
        val bareHost = lowerHost.removePrefix("[").removeSuffix("]")
        if (lowerName == lowerHost || lowerName == "[$bareHost]" ||
            lowerName.startsWith("$lowerHost:") || lowerName.startsWith("[$bareHost]:")
        ) {
            return LogSanitizer.maskServerAddr(value)
        }
    }
    val hasSeparator = value.contains('.') || value.contains(':')
    if (hasSeparator && HOST_LIKE.matches(value)) {
        return LogSanitizer.maskServerAddr(value)
    }
    return name
}
