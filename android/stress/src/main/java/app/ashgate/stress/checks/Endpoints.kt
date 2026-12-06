package app.ashgate.stress.checks

import app.ashgate.stress.model.BaselineHash
import app.ashgate.stress.model.IpObservation
import app.ashgate.stress.model.ResolverObservation
import app.ashgate.stress.net.HttpProbeClient
import org.json.JSONArray
import org.json.JSONObject
import java.security.SecureRandom

data class RunController(
    val isCancelled: () -> Boolean,
    val log: (level: String, tag: String, msg: String) -> Unit,
    val onPhase: (String) -> Unit
)

data class FastIpSample(
    val source: String,
    val success: Boolean,
    val ipHash: String? = null,
    val ipTag: String? = null,
    val prefix64Hash: String? = null,
    val prefix64Tag: String? = null,
    val isIpv6: Boolean = false,
    val elapsedMs: Long = 0L,
    val blockedOrTimeout: Boolean = false,
    val error: String? = null
)

/**
 * Curated HTTPS, DNS, STUN, QUIC, and RU-routing endpoints plus in-memory parsers.
 * Raw IP addresses extracted from responses are immediately converted to salted hashes
 * and never logged or persisted.
 */
object Endpoints {

    val RAW_DNS_SERVERS = listOf("1.1.1.1", "8.8.4.4", "9.9.9.9", "77.88.8.8")
    val FOREIGN_RAW_DNS_SERVERS = listOf("1.1.1.1", "8.8.4.4", "9.9.9.9")

    val FOREIGN_DOH_URLS = listOf(
        "https://1.1.1.1/dns-query",
        "https://dns.google/dns-query"
    )

    val YANDEX_DOH_URLS = listOf(
        "https://77.88.8.8/dns-query",
        "https://common.dot.dns.yandex.net/dns-query"
    )

    data class DotTarget(val hostOrIp: String, val sniHost: String, val label: String)

    val FOREIGN_DOT_TARGETS = listOf(
        DotTarget("1.1.1.1", "cloudflare-dns.com", "Cloudflare DoT (cloudflare-dns.com)"),
        DotTarget("8.8.8.8", "dns.google", "Google DoT (dns.google)")
    )

    val YANDEX_DOT_TARGETS = listOf(
        DotTarget("77.88.8.8", "common.dot.dns.yandex.net", "Yandex DoT (by IP)"),
        DotTarget("common.dot.dns.yandex.net", "common.dot.dns.yandex.net", "Yandex DoT (common.dot.dns.yandex.net)")
    )

    fun dnsTargetLabel(server: String): String = when (server.trim()) {
        "1.1.1.1", "1.0.0.1" -> "Cloudflare"
        "8.8.8.8", "8.8.4.4" -> "Google"
        "9.9.9.9" -> "Quad9"
        "77.88.8.8", "77.88.8.1" -> "Yandex"
        else -> "DNS"
    }

    fun dohTargetLabel(url: String): String = when {
        url.contains("1.1.1.1") -> "Cloudflare DoH"
        url.contains("dns.google") -> "Google DoH"
        url.contains("77.88.8.8") -> "Yandex DoH (by IP)"
        url.contains("dns.yandex") -> "Yandex DoH (dns.yandex)"
        else -> "DoH"
    }

    data class StunTarget(val host: String, val port: Int) {
        val label: String get() = "$host:$port"
    }

    val STUN_TARGETS = listOf(
        StunTarget("stun.l.google.com", 19302),
        StunTarget("stun.cloudflare.com", 3478),
        StunTarget("stun.nextcloud.com", 443)
    )

    val RU_DNS_DOMAINS = listOf("ya.ru", "vk.com", "wbbasket.net")

    const val QUIC_FOREIGN_IP = "1.1.1.1"
    const val QUIC_FOREIGN_SNI = "cloudflare-quic.com"
    const val QUIC_RU_HOST = "yandex.ru"
    const val QUIC_RU_SNI = "yandex.ru"

    const val CLOUDFLARE_TRACE_IP_FALLBACK = "1.1.1.1"
    const val CLOUDFLARE_HOST = "cloudflare.com"

    const val LOAD_DOWNLOAD_URL = "https://speed.cloudflare.com/__down?bytes=5242880"
    const val LOAD_DOWNLOAD_FALLBACK_URL = "https://1.1.1.1/cdn-cgi/trace"

    private val FAST_V4_ECHO_URLS = listOf(
        "cloudflare/cdn-cgi/trace" to "https://1.1.1.1/cdn-cgi/trace",
        "api4.ipify.org" to "https://api4.ipify.org",
        "ipv4.icanhazip.com" to "https://ipv4.icanhazip.com"
    )

    private val IPV6_ECHO_URLS = listOf(
        "cloudflare-ipv6/cdn-cgi/trace" to "https://[2606:4700:4700::1111]/cdn-cgi/trace",
        "api6.ipify.org" to "https://api6.ipify.org",
        "ipv6.icanhazip.com" to "https://ipv6.icanhazip.com"
    )

    private const val ASN_UNKNOWN = ""

    private val random = SecureRandom()
    private val ipv4InHtmlRegex = Regex("""\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b""")

    fun randomNonce(len: Int = 8): String {
        val chars = "abcdefghijklmnopqrstuvwxyz0123456789"
        val sb = StringBuilder(len)
        repeat(len) {
            sb.append(chars[random.nextInt(chars.length)])
        }
        return sb.toString()
    }

    fun probeForeignIpv4(
        salt: ByteArray,
        asnCache: MutableMap<String, String?>,
        timeoutMs: Int = 5000
    ): List<IpObservation> {
        val out = mutableListOf<IpObservation>()
        out += probeIpSb(salt, asnCache, timeoutMs)
        out += probeIpWhoIs(salt, asnCache, timeoutMs)
        out += probeIfconfigCo(salt, asnCache, timeoutMs)

        val successCount = out.count { it.success }
        if (successCount < 2) {
            for ((label, url) in FAST_V4_ECHO_URLS) {
                val resp = HttpProbeClient.getText(url, timeoutMs = timeoutMs, freshConnection = true)
                val rawIp = if (resp.statusCode in 200..299) extractIpv4FromResponse(resp.body) else null
                if (rawIp != null) {
                    val asn = lookupAsnInMemory(rawIp, asnCache)
                    out += buildIpv4Observation(label, rawIp, asn, salt)
                } else {
                    out += IpObservation(
                        source = label,
                        success = false,
                        ipHash = null,
                        ipTag = null,
                        error = resp.error ?: "HTTP ${resp.statusCode}"
                    )
                }
            }
        }
        return out
    }

    fun probeFastIpv4Sample(
        salt: ByteArray,
        index: Int,
        timeoutMs: Int = 1500
    ): FastIpSample {
        val (label, url) = FAST_V4_ECHO_URLS[index % FAST_V4_ECHO_URLS.size]
        val resp = HttpProbeClient.getText(url, timeoutMs = timeoutMs, freshConnection = true)
        if (resp.statusCode in 200..299) {
            val rawIp = extractIpv4FromResponse(resp.body)
            if (rawIp != null) {
                val ipHash = BaselineHash.hashIpv4(salt, rawIp)
                val ipTag = BaselineHash.tagIpv4(salt, rawIp)
                return FastIpSample(
                    source = label,
                    success = ipHash != null,
                    ipHash = ipHash,
                    ipTag = ipTag,
                    isIpv6 = false,
                    elapsedMs = resp.elapsedMs
                )
            }
        }
        return FastIpSample(
            source = label,
            success = false,
            elapsedMs = resp.elapsedMs,
            blockedOrTimeout = resp.statusCode <= 0,
            error = resp.error ?: "HTTP ${resp.statusCode}"
        )
    }

    fun probeFastIpv6Sample(
        salt: ByteArray,
        timeoutMs: Int = 1500
    ): FastIpSample {
        val resp = HttpProbeClient.getText(
            "https://[2606:4700:4700::1111]/cdn-cgi/trace",
            timeoutMs = timeoutMs,
            freshConnection = true
        )
        if (resp.statusCode in 200..299) {
            val rawIp = extractIpv6FromResponse(resp.body)
            if (rawIp != null) {
                val prefixHash = BaselineHash.hashIpv6Prefix64(salt, rawIp)
                val prefixTag = BaselineHash.tagIpv6Prefix64(salt, rawIp)
                val ipHash = BaselineHash.saltedHash(salt, "ipv6", rawIp)
                return FastIpSample(
                    source = "[2606:4700:4700::1111]",
                    success = true,
                    ipHash = ipHash,
                    ipTag = prefixTag ?: BaselineHash.shortTag("ip6", ipHash),
                    prefix64Hash = prefixHash,
                    prefix64Tag = prefixTag,
                    isIpv6 = true,
                    elapsedMs = resp.elapsedMs
                )
            }
        }
        return FastIpSample(
            source = "[2606:4700:4700::1111]",
            success = false,
            isIpv6 = true,
            elapsedMs = resp.elapsedMs,
            blockedOrTimeout = resp.statusCode <= 0,
            error = resp.error ?: "HTTP ${resp.statusCode}"
        )
    }

    fun probeForeignIpv6(salt: ByteArray, timeoutMs: Int = 4000): List<IpObservation> {
        val out = mutableListOf<IpObservation>()
        for ((label, url) in IPV6_ECHO_URLS) {
            val resp = HttpProbeClient.getText(url, timeoutMs = timeoutMs, freshConnection = true)
            val rawIp = if (resp.statusCode in 200..299) extractIpv6FromResponse(resp.body) else null
            if (rawIp != null) {
                val ipHash = BaselineHash.saltedHash(salt, "ipv6", rawIp)
                val prefixHash = BaselineHash.hashIpv6Prefix64(salt, rawIp)
                val prefixTag = BaselineHash.tagIpv6Prefix64(salt, rawIp)
                out += IpObservation(
                    source = label,
                    success = true,
                    ipHash = ipHash,
                    ipTag = BaselineHash.shortTag("ip6", ipHash),
                    prefix64Hash = prefixHash,
                    prefix64Tag = prefixTag
                )
            } else {
                out += IpObservation(
                    source = label,
                    success = false,
                    ipHash = null,
                    ipTag = null,
                    error = resp.error ?: "HTTP ${resp.statusCode}"
                )
            }
        }
        return out
    }

    fun probeRuHttpsIps(
        salt: ByteArray,
        asnCache: MutableMap<String, String?>,
        timeoutMs: Int = 5000
    ): List<IpObservation> {
        val out = mutableListOf<IpObservation>()

        // 1. yandex.ru (.ru)
        out += probeYandexIpEndpoint("yandex.ru", "https://yandex.ru/internet/api/v0/ip", salt, asnCache, timeoutMs)
        // 2. yandex.com (non-.ru RU ecosystem domain in rubypass — L1)
        out += probeYandexIpEndpoint("yandex.com", "https://yandex.com/internet/api/v0/ip", salt, asnCache, timeoutMs)
        // 3. api.2ip.ru (.ru JSON)
        out += probe2ipApi(salt, asnCache, timeoutMs)

        // Fallback HTML regex extraction in memory only if primary RU endpoints all failed
        if (out.none { it.success }) {
            out += probeRuHtmlFallback("2ip.ru", "https://2ip.ru", salt, asnCache, timeoutMs)
            out += probeRuHtmlFallback("myip.ru", "https://myip.ru", salt, asnCache, timeoutMs)
        }
        return out
    }

    fun fetchPrimaryForeignIpAndAsnRaw(asnCache: MutableMap<String, String?>, timeoutMs: Int = 5000): Pair<String?, String?> {
        // Used in memory only during BaselineCheck; callers must hash immediately and discard raw strings.
        run {
            val resp = HttpProbeClient.getText("https://api.ip.sb/geoip", timeoutMs = timeoutMs, freshConnection = true)
            if (resp.statusCode in 200..299) {
                val (ip, asn) = parseJsonIpAndAsn(resp.body, nestedConnection = false)
                if (ip != null) {
                    if (asn != null) asnCache[ip] = asn
                    return ip to (asn ?: lookupAsnInMemory(ip, asnCache))
                }
            }
        }
        run {
            val resp = HttpProbeClient.getText("https://ipwho.is/", timeoutMs = timeoutMs, freshConnection = true)
            if (resp.statusCode in 200..299) {
                val (ip, asn) = parseJsonIpAndAsn(resp.body, nestedConnection = true)
                if (ip != null) {
                    if (asn != null) asnCache[ip] = asn
                    return ip to (asn ?: lookupAsnInMemory(ip, asnCache))
                }
            }
        }
        for ((_, url) in FAST_V4_ECHO_URLS) {
            val resp = HttpProbeClient.getText(url, timeoutMs = timeoutMs, freshConnection = true)
            if (resp.statusCode in 200..299) {
                val ip = extractIpv4FromResponse(resp.body)
                if (ip != null) {
                    return ip to lookupAsnInMemory(ip, asnCache)
                }
            }
        }
        return null to null
    }

    fun fetchPrimaryForeignIpv6Raw(timeoutMs: Int = 4000): String? {
        for ((_, url) in IPV6_ECHO_URLS) {
            val resp = HttpProbeClient.getText(url, timeoutMs = timeoutMs, freshConnection = true)
            if (resp.statusCode in 200..299) {
                val ip = extractIpv6FromResponse(resp.body)
                if (ip != null && BaselineHash.isGlobalUnicastIpv6(ip)) return ip
            }
        }
        return null
    }

    fun lookupAsnInMemory(ip: String, asnCache: MutableMap<String, String?>): String? {
        val canon = BaselineHash.canonicalizeIp(ip) ?: return null
        val cached = asnCache[canon]
        if (cached != null) return cached.ifEmpty { null }
        if (asnCache.containsKey(canon)) return null

        var asn: String? = null
        val resp1 = HttpProbeClient.getText("https://api.ip.sb/geoip/$canon", timeoutMs = 2500, freshConnection = true)
        if (resp1.statusCode in 200..299) {
            asn = parseJsonIpAndAsn(resp1.body, nestedConnection = false).second
        }
        if (asn == null) {
            val resp2 = HttpProbeClient.getText("https://ipwho.is/$canon", timeoutMs = 2500, freshConnection = true)
            if (resp2.statusCode in 200..299) {
                asn = parseJsonIpAndAsn(resp2.body, nestedConnection = true).second
            }
        }
        if (asn == null) {
            val resp3 = HttpProbeClient.getText("https://ipinfo.io/$canon/json", timeoutMs = 2500, freshConnection = true)
            if (resp3.statusCode in 200..299) {
                asn = parseIpInfoAsn(resp3.body)
            }
        }
        // Store sentinel "" instead of null so ConcurrentHashMap callers never throw NPE.
        asnCache[canon] = asn ?: ASN_UNKNOWN
        return asn
    }

    private fun parseIpInfoAsn(body: String): String? {
        return try {
            val obj = JSONObject(body)
            BaselineHash.normalizeAsn(obj.optString("org"))
        } catch (_: Exception) {
            null
        }
    }

    fun buildIpv4Observation(
        source: String,
        rawIp: String,
        rawAsn: String?,
        salt: ByteArray
    ): IpObservation {
        val ipHash = BaselineHash.hashIpv4(salt, rawIp)
        val ipTag = BaselineHash.tagIpv4(salt, rawIp)
        val normAsn = BaselineHash.normalizeAsn(rawAsn)
        val asnHash = BaselineHash.hashAsn(salt, normAsn)
        val asnTag = BaselineHash.tagAsn(salt, normAsn)
        return IpObservation(
            source = source,
            success = ipHash != null,
            ipHash = ipHash,
            ipTag = ipTag,
            asnHash = asnHash,
            asnTag = asnTag
        )
    }

    fun buildResolverObservation(
        source: String,
        rawResolverIp: String,
        rawAsn: String?,
        salt: ByteArray,
        asnCache: MutableMap<String, String?>
    ): ResolverObservation {
        val canon = BaselineHash.canonicalizeIp(rawResolverIp) ?: rawResolverIp
        val resolvedAsn = BaselineHash.normalizeAsn(rawAsn) ?: lookupAsnInMemory(canon, asnCache)
        return ResolverObservation(
            source = source,
            success = true,
            resolverIpHash = BaselineHash.hashDnsIp(salt, canon),
            resolverIpTag = BaselineHash.tagDnsIp(salt, canon),
            resolverAsn = resolvedAsn,
            resolverAsnHash = BaselineHash.hashAsn(salt, resolvedAsn),
            resolverAsnTag = BaselineHash.tagAsn(salt, resolvedAsn)
        )
    }

    fun fetchBashWsTestId(timeoutMs: Int = 4000): String? {
        val resp = HttpProbeClient.getText("https://bash.ws/id", timeoutMs = timeoutMs, freshConnection = true)
        if (resp.statusCode !in 200..299) return null
        val id = resp.body.trim()
        return id.takeIf { it.isNotEmpty() && it.length <= 32 && it.all { ch -> ch.isLetterOrDigit() } }
    }

    fun fetchBashWsResolversRaw(testId: String, timeoutMs: Int = 4000): List<Pair<String, String?>> {
        val resp = HttpProbeClient.getText(
            "https://bash.ws/dnsleak/test/$testId?json",
            timeoutMs = timeoutMs,
            freshConnection = true
        )
        if (resp.statusCode !in 200..299) return emptyList()
        return try {
            val arr = JSONArray(resp.body)
            val list = mutableListOf<Pair<String, String?>>()
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                if (!"dns".equals(obj.optString("type"), ignoreCase = true)) continue
                val ip = BaselineHash.canonicalizeIp(obj.optString("ip")) ?: continue
                val asnRaw = obj.optString("asn").takeIf { it.isNotBlank() }
                val normAsn = BaselineHash.normalizeAsn(asnRaw)
                list += ip to normAsn
            }
            list
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun parseTxtResolverEcho(txtRecords: List<String>): String? {
        for (raw in txtRecords) {
            val trimmed = raw.trim()
            if (trimmed.contains("edns0", ignoreCase = true)) continue
            val candidate = when {
                trimmed.startsWith("ns ", ignoreCase = true) -> trimmed.substring(3).trim()
                trimmed.startsWith("ip ", ignoreCase = true) -> trimmed.substring(3).trim()
                else -> trimmed
            }
            val canon = BaselineHash.canonicalizeIp(candidate)
            if (canon != null) return canon
        }
        return null
    }

    fun extractTraceIp(body: String): String? {
        for (line in body.lineSequence()) {
            if (line.startsWith("ip=")) {
                return BaselineHash.canonicalizeIp(line.substring(3).trim())
            }
        }
        return null
    }

    private fun probeIpSb(
        salt: ByteArray,
        asnCache: MutableMap<String, String?>,
        timeoutMs: Int
    ): IpObservation {
        val resp = HttpProbeClient.getText("https://api.ip.sb/geoip", timeoutMs = timeoutMs, freshConnection = true)
        if (resp.statusCode !in 200..299) {
            return IpObservation("api.ip.sb", false, null, null, error = resp.error ?: "HTTP ${resp.statusCode}")
        }
        val (ip, asn) = parseJsonIpAndAsn(resp.body, nestedConnection = false)
        if (ip == null) {
            return IpObservation("api.ip.sb", false, null, null, error = "Некорректный JSON")
        }
        if (asn != null) asnCache[ip] = asn
        return buildIpv4Observation("api.ip.sb", ip, asn ?: lookupAsnInMemory(ip, asnCache), salt)
    }

    private fun probeIpWhoIs(
        salt: ByteArray,
        asnCache: MutableMap<String, String?>,
        timeoutMs: Int
    ): IpObservation {
        val resp = HttpProbeClient.getText("https://ipwho.is/", timeoutMs = timeoutMs, freshConnection = true)
        if (resp.statusCode !in 200..299) {
            return IpObservation("ipwho.is", false, null, null, error = resp.error ?: "HTTP ${resp.statusCode}")
        }
        val (ip, asn) = parseJsonIpAndAsn(resp.body, nestedConnection = true)
        if (ip == null) {
            return IpObservation("ipwho.is", false, null, null, error = "Некорректный JSON")
        }
        if (asn != null) asnCache[ip] = asn
        return buildIpv4Observation("ipwho.is", ip, asn ?: lookupAsnInMemory(ip, asnCache), salt)
    }

    private fun probeIfconfigCo(
        salt: ByteArray,
        asnCache: MutableMap<String, String?>,
        timeoutMs: Int
    ): IpObservation {
        val resp = HttpProbeClient.getText("https://ifconfig.co/json", timeoutMs = timeoutMs, freshConnection = true)
        if (resp.statusCode !in 200..299) {
            return IpObservation("ifconfig.co", false, null, null, error = resp.error ?: "HTTP ${resp.statusCode}")
        }
        val (ip, asn) = parseJsonIpAndAsn(resp.body, nestedConnection = false)
        if (ip == null) {
            return IpObservation("ifconfig.co", false, null, null, error = "Некорректный JSON")
        }
        if (asn != null) asnCache[ip] = asn
        return buildIpv4Observation("ifconfig.co", ip, asn ?: lookupAsnInMemory(ip, asnCache), salt)
    }

    private fun probeYandexIpEndpoint(
        label: String,
        url: String,
        salt: ByteArray,
        asnCache: MutableMap<String, String?>,
        timeoutMs: Int
    ): IpObservation {
        val resp = HttpProbeClient.getText(url, timeoutMs = timeoutMs, freshConnection = true)
        if (resp.statusCode !in 200..299) {
            return IpObservation(label, false, null, null, error = resp.error ?: "HTTP ${resp.statusCode}")
        }
        val cleaned = resp.body.trim().trim('"').trim()
        val ip = BaselineHash.canonicalizeIp(cleaned)?.takeIf { BaselineHash.isLikelyIpv4(it) }
            ?: return IpObservation(label, false, null, null, error = "Не найден IPv4 в ответе")
        val asn = lookupAsnInMemory(ip, asnCache)
        return buildIpv4Observation(label, ip, asn, salt)
    }

    private fun probe2ipApi(
        salt: ByteArray,
        asnCache: MutableMap<String, String?>,
        timeoutMs: Int
    ): IpObservation {
        val resp = HttpProbeClient.getText("https://api.2ip.ru/geo.json", timeoutMs = timeoutMs, freshConnection = true)
        if (resp.statusCode !in 200..299) {
            return IpObservation("api.2ip.ru", false, null, null, error = resp.error ?: "HTTP ${resp.statusCode}")
        }
        val (ip, asn) = parseJsonIpAndAsn(resp.body, nestedConnection = false)
        if (ip == null) {
            return IpObservation("api.2ip.ru", false, null, null, error = "Не найден IPv4 в JSON")
        }
        val resolvedAsn = asn ?: lookupAsnInMemory(ip, asnCache)
        return buildIpv4Observation("api.2ip.ru", ip, resolvedAsn, salt)
    }

    private fun probeRuHtmlFallback(
        label: String,
        url: String,
        salt: ByteArray,
        asnCache: MutableMap<String, String?>,
        timeoutMs: Int
    ): IpObservation {
        val resp = HttpProbeClient.getText(url, timeoutMs = timeoutMs, freshConnection = true)
        if (resp.statusCode !in 200..299) {
            return IpObservation(label, false, null, null, error = resp.error ?: "HTTP ${resp.statusCode}")
        }
        val match = ipv4InHtmlRegex.find(resp.body)?.value
        val ip = match?.let { BaselineHash.canonicalizeIp(it) }?.takeIf { BaselineHash.isLikelyIpv4(it) }
            ?: return IpObservation(label, false, null, null, error = "IP не найден")
        val asn = lookupAsnInMemory(ip, asnCache)
        return buildIpv4Observation(label, ip, asn, salt)
    }

    private fun extractIpv4FromResponse(body: String): String? {
        val traceIp = extractTraceIp(body)
        if (traceIp != null && BaselineHash.isLikelyIpv4(traceIp)) return traceIp
        val firstLine = body.lineSequence().firstOrNull()?.trim().orEmpty()
        return BaselineHash.canonicalizeIp(firstLine)?.takeIf { BaselineHash.isLikelyIpv4(it) }
    }

    private fun extractIpv6FromResponse(body: String): String? {
        val traceIp = extractTraceIp(body)
        if (traceIp != null && BaselineHash.isLikelyIpv6(traceIp)) return traceIp
        val firstLine = body.lineSequence().firstOrNull()?.trim().orEmpty()
        return BaselineHash.canonicalizeIp(firstLine)?.takeIf { BaselineHash.isLikelyIpv6(it) }
    }

    private fun parseJsonIpAndAsn(body: String, nestedConnection: Boolean): Pair<String?, String?> {
        return try {
            val obj = JSONObject(body)
            val ip = BaselineHash.canonicalizeIp(obj.optString("ip"))
                ?.takeIf { BaselineHash.isLikelyIpv4(it) }
            val rawAsn = if (nestedConnection) {
                obj.optJSONObject("connection")?.opt("asn")?.toString() ?: obj.opt("asn")?.toString()
            } else {
                obj.opt("asn")?.toString()
            }
            ip to BaselineHash.normalizeAsn(rawAsn)
        } catch (_: Exception) {
            null to null
        }
    }
}
