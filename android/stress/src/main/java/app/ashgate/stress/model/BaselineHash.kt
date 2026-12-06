package app.ashgate.stress.model

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Pure-Kotlin IP/ASN canonicalization, IPv6 global-unicast classification, and salted
 * SHA-256 hashing so exported reports and baselines never store raw user IP addresses.
 */
object BaselineHash {
    /** Expected foreign DNS ASNs used by Ashgate (Cloudflare AS13335, Google AS15169). */
    val ASHGATE_EXPECTED_DNS_ASNS: Set<String> = setOf("AS13335", "AS15169")

    private val secureRandom = SecureRandom()
    private val asnRegex = Regex("""(?i)\bAS(\d+)\b|^(\d+)$""")

    fun generateSalt(sizeBytes: Int = 32): ByteArray {
        require(sizeBytes >= 16) { "Salt size must be at least 16 bytes" }
        return ByteArray(sizeBytes).also { secureRandom.nextBytes(it) }
    }

    /**
     * Computes lowercase hex `SHA-256(saltBytes + "|" + domainTag + "|" + canonicalValue)`.
     */
    fun saltedHash(salt: ByteArray, domainTag: String, canonicalValue: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(salt)
        digest.update("|$domainTag|$canonicalValue".toByteArray(StandardCharsets.UTF_8))
        return toHexLower(digest.digest())
    }

    fun shortTag(prefix: String, hashHex: String): String =
        "$prefix#${hashHex.take(8)}"

    fun hashIpv4(salt: ByteArray, ip: String): String? {
        val canon = canonicalizeIp(ip) ?: return null
        if (!isLikelyIpv4(canon)) return null
        return saltedHash(salt, "ipv4", canon)
    }

    fun tagIpv4(salt: ByteArray, ip: String): String? =
        hashIpv4(salt, ip)?.let { shortTag("ip", it) }

    fun hashIpv6Prefix64(salt: ByteArray, ip: String): String? {
        val prefix = ipv6Prefix64(ip) ?: return null
        return saltedHash(salt, "v6net", prefix)
    }

    fun tagIpv6Prefix64(salt: ByteArray, ip: String): String? =
        hashIpv6Prefix64(salt, ip)?.let { shortTag("v6net", it) }

    fun hashDnsIp(salt: ByteArray, ip: String): String? {
        val canon = canonicalizeIp(ip) ?: return null
        return saltedHash(salt, "dns", canon)
    }

    fun tagDnsIp(salt: ByteArray, ip: String): String? =
        hashDnsIp(salt, ip)?.let { shortTag("dns", it) }

    fun hashAsn(salt: ByteArray, asn: String?): String? {
        val norm = normalizeAsn(asn) ?: return null
        return saltedHash(salt, "asn", norm)
    }

    fun tagAsn(salt: ByteArray, asn: String?): String? =
        hashAsn(salt, asn)?.let { shortTag("asn", it) }

    /**
     * Canonicalizes an IPv4 or IPv6 literal without performing DNS lookups.
     * - Strips whitespace, surrounding `[...]`, optional `:port`, and `%zone` suffixes.
     * - Unmaps IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to canonical IPv4 `a.b.c.d`.
     * - Formats IPv6 according to RFC 5952 lowercase compressed representation.
     */
    fun canonicalizeIp(raw: String): String? {
        val cleaned = stripDecorations(raw) ?: return null
        parseIpv4Bytes(cleaned)?.let { v4 ->
            return formatIpv4(v4)
        }
        val v6 = parseIpv6Bytes(cleaned) ?: return null
        if (isIpv4MappedBytes(v6)) {
            val v4 = byteArrayOf(v6[12], v6[13], v6[14], v6[15])
            return formatIpv4(v4)
        }
        return formatIpv6Rfc5952(v6)
    }

    /**
     * Extracts the canonical `/64` network prefix (e.g. `2001:db8:abcd:12::/64`)
     * from a global unicast IPv6 address, or null if not a global unicast IPv6.
     */
    fun ipv6Prefix64(raw: String): String? {
        val cleaned = stripDecorations(raw) ?: return null
        if (parseIpv4Bytes(cleaned) != null) return null
        val v6 = parseIpv6Bytes(cleaned) ?: return null
        if (!isGlobalUnicastIpv6Bytes(v6)) return null
        val masked = v6.copyOf()
        for (i in 8 until 16) {
            masked[i] = 0
        }
        return "${formatIpv6Rfc5952(masked)}/64"
    }

    /**
     * Mirrors `io.ashgate.android.PhysicalIpv6.isGlobalUnicastIpv6`: returns true only for
     * routable global unicast IPv6 addresses (excluding loopback, link-local `fe80::/10`,
     * ULA `fc00::/7`, multicast `ff00::/8`, site-local `fec0::/10`, unspecified `::`,
     * `::/96`, and IPv4-mapped `::ffff:0:0/96`).
     */
    fun isGlobalUnicastIpv6(raw: String): Boolean {
        val cleaned = stripDecorations(raw) ?: return false
        if (parseIpv4Bytes(cleaned) != null) return false
        val v6 = parseIpv6Bytes(cleaned) ?: return false
        return isGlobalUnicastIpv6Bytes(v6)
    }

    /**
     * Extracts canonical `"AS<digits>"` from values such as `"AS12389"`, `"12389"`, or
     * `"AS12389 Rostelecom"`. Returns null if no valid positive ASN is present.
     */
    fun normalizeAsn(raw: String?): String? {
        val trimmed = raw?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val match = asnRegex.find(trimmed) ?: return null
        val digits = match.groupValues[1].ifEmpty { match.groupValues[2] }
        val num = digits.toLongOrNull() ?: return null
        if (num <= 0L) return null
        return "AS$num"
    }

    fun isLikelyIpv4(s: String): Boolean {
        val cleaned = stripDecorations(s) ?: return false
        return parseIpv4Bytes(cleaned) != null
    }

    /**
     * Returns true only for globally routable public IPv4 addresses (rejects loopback
     * `127.0.0.0/8`, RFC1918 private ranges, link-local `169.254.0.0/16`, `0.0.0.0/8`,
     * multicast `224.0.0.0/4`, and reserved `240.0.0.0/4`).
     */
    fun isGlobalPublicIpv4(raw: String): Boolean {
        val cleaned = stripDecorations(raw) ?: return false
        val b = parseIpv4Bytes(cleaned) ?: return false
        val a = b[0].toInt() and 0xff
        val c = b[1].toInt() and 0xff
        if (a == 0 || a == 10 || a == 127 || a >= 224) return false
        if (a == 169 && c == 254) return false
        if (a == 172 && c in 16..31) return false
        if (a == 192 && c == 168) return false
        return true
    }

    /**
     * Offline recognition for Ashgate's expected foreign DNS resolver egress ranges
     * (Cloudflare `AS13335` and Google `AS15169`) so transient external GeoIP rate limits
     * never misclassify Cloudflare/Google egress IPs as unknown resolvers.
     */
    fun knownExpectedDnsAsn(raw: String): String? {
        val cleaned = stripDecorations(raw) ?: return null
        val b = parseIpv4Bytes(cleaned) ?: return null
        val ip = ((b[0].toInt() and 0xff) shl 24) or
            ((b[1].toInt() and 0xff) shl 16) or
            ((b[2].toInt() and 0xff) shl 8) or
            (b[3].toInt() and 0xff)

        if (matchesAnyCidr(ip, CLOUDFLARE_V4_CIDRS)) return "AS13335"
        if (matchesAnyCidr(ip, GOOGLE_V4_CIDRS)) return "AS15169"
        return null
    }

    private fun matchesAnyCidr(ip: Int, cidrs: List<Pair<Int, Int>>): Boolean {
        for ((net, mask) in cidrs) {
            if ((ip and mask) == net) return true
        }
        return false
    }

    private fun cidr(a: Int, b: Int, c: Int, d: Int, prefix: Int): Pair<Int, Int> {
        val mask = if (prefix == 0) 0 else (-1 shl (32 - prefix))
        val ip = ((a and 0xff) shl 24) or ((b and 0xff) shl 16) or ((c and 0xff) shl 8) or (d and 0xff)
        return (ip and mask) to mask
    }

    private val CLOUDFLARE_V4_CIDRS = listOf(
        cidr(1, 1, 1, 0, 24),
        cidr(1, 0, 0, 0, 24),
        cidr(104, 16, 0, 0, 12),
        cidr(108, 162, 192, 0, 18),
        cidr(131, 0, 72, 0, 22),
        cidr(141, 101, 64, 0, 18),
        cidr(162, 158, 0, 0, 15),
        cidr(172, 64, 0, 0, 13),
        cidr(173, 245, 48, 0, 20),
        cidr(188, 114, 96, 0, 20),
        cidr(190, 93, 240, 0, 20),
        cidr(197, 234, 240, 0, 22),
        cidr(198, 41, 128, 0, 17)
    )

    private val GOOGLE_V4_CIDRS = listOf(
        cidr(8, 8, 8, 0, 24),
        cidr(8, 8, 4, 0, 24),
        cidr(74, 125, 0, 0, 16),
        cidr(142, 250, 0, 0, 15),
        cidr(172, 217, 0, 0, 16),
        cidr(172, 253, 0, 0, 16),
        cidr(173, 194, 0, 0, 16),
        cidr(209, 85, 128, 0, 17)
    )

    fun isLikelyIpv6(s: String): Boolean {
        val cleaned = stripDecorations(s) ?: return false
        if (parseIpv4Bytes(cleaned) != null) return false
        return parseIpv6Bytes(cleaned) != null
    }

    internal fun parseIpv4Bytes(s: String): ByteArray? {
        val parts = s.split('.')
        if (parts.size != 4) return null
        val out = ByteArray(4)
        for (i in 0 until 4) {
            val part = parts[i]
            if (part.isEmpty() || part.length > 3) return null
            if (part.length > 1 && part[0] == '0') return null
            var value = 0
            for (ch in part) {
                if (ch !in '0'..'9') return null
                value = value * 10 + (ch - '0')
            }
            if (value !in 0..255) return null
            out[i] = value.toByte()
        }
        return out
    }

    internal fun parseIpv6Bytes(s: String): ByteArray? {
        if (s.isEmpty() || ':' !in s) return null
        val doubleColonIndex = s.indexOf("::")
        if (doubleColonIndex != -1 && s.indexOf("::", doubleColonIndex + 2) != -1) {
            return null
        }
        val leftParts: List<String>
        val rightParts: List<String>
        if (doubleColonIndex != -1) {
            val leftRaw = s.substring(0, doubleColonIndex)
            val rightRaw = s.substring(doubleColonIndex + 2)
            leftParts = if (leftRaw.isEmpty()) emptyList() else leftRaw.split(':')
            rightParts = if (rightRaw.isEmpty()) emptyList() else rightRaw.split(':')
        } else {
            leftParts = s.split(':')
            rightParts = emptyList()
        }

        val hasEmbeddedV4 = rightParts.lastOrNull()?.contains('.') == true ||
            (doubleColonIndex == -1 && leftParts.lastOrNull()?.contains('.') == true)

        val headGroups = mutableListOf<Int>()
        val tailGroups = mutableListOf<Int>()
        var embeddedV4: ByteArray? = null

        val leftLimit = if (doubleColonIndex == -1 && hasEmbeddedV4) leftParts.size - 1 else leftParts.size
        for (i in 0 until leftLimit) {
            val g = parseHexGroup(leftParts[i]) ?: return null
            headGroups.add(g)
        }
        if (doubleColonIndex == -1 && hasEmbeddedV4) {
            embeddedV4 = parseIpv4Bytes(leftParts.last()) ?: return null
        }

        val rightLimit = if (doubleColonIndex != -1 && hasEmbeddedV4) rightParts.size - 1 else rightParts.size
        for (i in 0 until rightLimit) {
            val g = parseHexGroup(rightParts[i]) ?: return null
            tailGroups.add(g)
        }
        if (doubleColonIndex != -1 && hasEmbeddedV4) {
            embeddedV4 = parseIpv4Bytes(rightParts.last()) ?: return null
        }

        val totalGroupsNeeded = if (embeddedV4 != null) 6 else 8
        val presentGroups = headGroups.size + tailGroups.size
        if (doubleColonIndex == -1) {
            if (presentGroups != totalGroupsNeeded) return null
        } else {
            if (presentGroups >= totalGroupsNeeded) return null
        }

        val zeroFill = totalGroupsNeeded - presentGroups
        val out = ByteArray(16)
        var offset = 0
        for (g in headGroups) {
            out[offset++] = ((g ushr 8) and 0xff).toByte()
            out[offset++] = (g and 0xff).toByte()
        }
        offset += zeroFill * 2
        for (g in tailGroups) {
            out[offset++] = ((g ushr 8) and 0xff).toByte()
            out[offset++] = (g and 0xff).toByte()
        }
        if (embeddedV4 != null) {
            out[12] = embeddedV4[0]
            out[13] = embeddedV4[1]
            out[14] = embeddedV4[2]
            out[15] = embeddedV4[3]
        }
        return out
    }

    private fun parseHexGroup(part: String): Int? {
        if (part.isEmpty() || part.length > 4) return null
        var value = 0
        for (ch in part) {
            val digit = when (ch) {
                in '0'..'9' -> ch - '0'
                in 'a'..'f' -> ch - 'a' + 10
                in 'A'..'F' -> ch - 'A' + 10
                else -> return null
            }
            value = (value shl 4) or digit
        }
        return value
    }

    private fun stripDecorations(raw: String): String? {
        var s = raw.trim()
        if (s.isEmpty()) return null
        if (s.startsWith("[")) {
            val closeIdx = s.indexOf(']')
            if (closeIdx <= 1) return null
            val after = s.substring(closeIdx + 1)
            if (after.isNotEmpty() && !(after.startsWith(":") && after.substring(1).all { it in '0'..'9' })) {
                return null
            }
            s = s.substring(1, closeIdx)
        } else {
            val firstColon = s.indexOf(':')
            val lastColon = s.lastIndexOf(':')
            if (firstColon > 0 && firstColon == lastColon && '.' in s) {
                val hostPart = s.substring(0, firstColon)
                val portPart = s.substring(firstColon + 1)
                if (portPart.isNotEmpty() && portPart.all { it in '0'..'9' } && parseIpv4Bytes(hostPart) != null) {
                    s = hostPart
                }
            }
        }
        val zoneIdx = s.indexOf('%')
        if (zoneIdx >= 0) {
            s = s.substring(0, zoneIdx)
        }
        return s.takeIf { it.isNotEmpty() }
    }

    private fun formatIpv4(bytes: ByteArray): String =
        "${bytes[0].toInt() and 0xff}.${bytes[1].toInt() and 0xff}.${bytes[2].toInt() and 0xff}.${bytes[3].toInt() and 0xff}"

    private fun formatIpv6Rfc5952(bytes: ByteArray): String {
        val groups = IntArray(8) { idx ->
            ((bytes[idx * 2].toInt() and 0xff) shl 8) or (bytes[idx * 2 + 1].toInt() and 0xff)
        }
        var bestStart = -1
        var bestLen = 0
        var curStart = -1
        var curLen = 0
        for (i in 0 until 8) {
            if (groups[i] == 0) {
                if (curStart == -1) {
                    curStart = i
                    curLen = 1
                } else {
                    curLen++
                }
                if (curLen > bestLen) {
                    bestStart = curStart
                    bestLen = curLen
                }
            } else {
                curStart = -1
                curLen = 0
            }
        }
        if (bestLen < 2) {
            bestStart = -1
            bestLen = 0
        }
        val sb = StringBuilder()
        var i = 0
        while (i < 8) {
            if (i == bestStart) {
                sb.append("::")
                i += bestLen
                continue
            }
            if (i > 0 && i != bestStart + bestLen) {
                sb.append(':')
            }
            sb.append(Integer.toHexString(groups[i]))
            i++
        }
        return sb.toString()
    }

    private fun isGlobalUnicastIpv6Bytes(bytes: ByteArray): Boolean {
        if (bytes.size != 16) return false
        if (isZeroPrefix96Bytes(bytes) || isIpv4MappedBytes(bytes)) return false
        val b0 = bytes[0].toInt() and 0xff
        val b1 = bytes[1].toInt() and 0xff
        // Multicast ff00::/8
        if (b0 == 0xff) return false
        // Link-local fe80::/10
        if (b0 == 0xfe && (b1 and 0xc0) == 0x80) return false
        // Site-local fec0::/10
        if (b0 == 0xfe && (b1 and 0xc0) == 0xc0) return false
        // Unique Local Addresses fc00::/7
        if ((b0 and 0xfe) == 0xfc) return false
        return true
    }

    private fun isZeroPrefix96Bytes(bytes: ByteArray): Boolean {
        for (i in 0 until 12) {
            if (bytes[i].toInt() != 0) return false
        }
        return true
    }

    private fun isIpv4MappedBytes(bytes: ByteArray): Boolean {
        for (i in 0 until 10) {
            if (bytes[i].toInt() != 0) return false
        }
        return (bytes[10].toInt() and 0xff) == 0xff && (bytes[11].toInt() and 0xff) == 0xff
    }

    private fun toHexLower(bytes: ByteArray): String {
        val hex = CharArray(bytes.size * 2)
        val digits = "0123456789abcdef"
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xff
            hex[i * 2] = digits[v ushr 4]
            hex[i * 2 + 1] = digits[v and 0x0f]
        }
        return String(hex)
    }
}
