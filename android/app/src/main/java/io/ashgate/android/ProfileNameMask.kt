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
    // Mask the lowercased form: maskServerAddr keeps the case of the first
    // label, so «VPN.Example.Com» would otherwise mask differently from
    // «vpn.example.com» and leak the original spelling.
    val maskable = value.lowercase(Locale.ROOT)
    val trimmedHost = host.trim()
    if (trimmedHost.isNotEmpty()) {
        val lowerHost = trimmedHost.lowercase(Locale.ROOT)
        val bareHost = lowerHost.removePrefix("[").removeSuffix("]")
        if (maskable == lowerHost || maskable == "[$bareHost]" ||
            maskable.startsWith("$lowerHost:") || maskable.startsWith("[$bareHost]:")
        ) {
            return LogSanitizer.maskServerAddr(maskable)
        }
    }
    val hasSeparator = maskable.contains('.') || maskable.contains(':')
    if (hasSeparator && HOST_LIKE.matches(maskable)) {
        return LogSanitizer.maskServerAddr(maskable)
    }
    return name
}
