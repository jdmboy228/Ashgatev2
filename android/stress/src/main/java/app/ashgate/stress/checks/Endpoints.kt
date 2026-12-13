package app.ashgate.stress.checks

import app.ashgate.stress.model.BaselineHash
import app.ashgate.stress.model.IpObservation
import app.ashgate.stress.model.ResolverObservation
import app.ashgate.stress.net.HttpProbeClient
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
 * Curated HTTPS, DNS, STUN, QUIC, and RU-routing endpoints plus in-memory probes.
 * Pure response parsing lives in [EndpointParsers]; raw IP addresses extracted from
 * responses are immediately converted to salted hashes and never logged or persisted.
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

    fun dnsTargetLabel(server: String): String = EndpointParsers.dnsTargetLabel(server)

    fun dohTargetLabel(url: String): String = EndpointParsers.dohTargetLabel(url)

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
        out += probeGeoIpJson("api.ip.sb", "https://api.ip.sb/geoip", nestedConnection = false, salt, asnCache, timeoutMs)
        out += probeGeoIpJson("ipwho.is", "https://ipwho.is/", nestedConnection = true, salt, asnCache, timeoutMs)
        out += probeGeoIpJson("ifconfig.co", "https://ifconfig.co/json", nestedConnection = false, salt, asnCache, timeoutMs)

        if (out.count { it.success } < 2) {
            for ((label, url) in FAST_V4_ECHO_URLS) {
                val resp = HttpProbeClient.getText(url, timeoutMs = timeoutMs, freshConnection = true)
                val rawIp = if (resp.statusCode in 200..299) EndpointParsers.extractIpv4FromResponse(resp.body) else null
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
            val rawIp = EndpointParsers.extractIpv4FromResponse(resp.body)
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
            val rawIp = EndpointParsers.extractIpv6FromResponse(resp.body)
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
            val rawIp = if (resp.statusCode in 200..299) EndpointParsers.extractIpv6FromResponse(resp.body) else null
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
        // 1. ip.mail.ru (.ru)
        out += probeRuRegexEndpoint("ip.mail.ru", "https://ip.mail.ru/", EndpointParsers.mailRuIpRegex, salt, asnCache, timeoutMs)
        // 2. ip.nic.ru (.ru)
        out += probeRuRegexEndpoint("ip.nic.ru", "https://ip.nic.ru/", EndpointParsers.nicRuIpRegex, salt, asnCache, timeoutMs)
        // 3. yandex.ru/internet/ (.ru)
        out += probeRuRegexEndpoint("yandex.ru", "https://yandex.ru/internet/", EndpointParsers.yandexInternetIpRegex, salt, asnCache, timeoutMs)
        // 4. yandex.com/internet/ (non-.ru RU ecosystem domain in rubypass — L1)
        out += probeRuRegexEndpoint("yandex.com", "https://yandex.com/internet/", EndpointParsers.yandexInternetIpRegex, salt, asnCache, timeoutMs)

        // Fallback .ru IP page if primary endpoints failed
        if (out.count { it.success } < 2) {
            out += probeRuRegexEndpoint("whatismyip.ru", "https://whatismyip.ru/", EndpointParsers.whatIsMyIpRuRegex, salt, asnCache, timeoutMs)
        }
        return out
    }

    internal fun extractRuPublicIpv4(body: String, pattern: Regex): String? =
        EndpointParsers.extractRuPublicIpv4(body, pattern)

    internal fun extractRuPublicIpv4ByName(endpointName: String, body: String): String? =
        EndpointParsers.extractRuPublicIpv4ByName(endpointName, body)

    fun fetchPrimaryForeignIpAndAsnRaw(asnCache: MutableMap<String, String?>, timeoutMs: Int = 5000): Pair<String?, String?> {
        // Used in memory only during BaselineCheck; callers must hash immediately and discard raw strings.
        for ((url, nested) in listOf("https://api.ip.sb/geoip" to false, "https://ipwho.is/" to true)) {
            val resp = HttpProbeClient.getText(url, timeoutMs = timeoutMs, freshConnection = true)
            if (resp.statusCode in 200..299) {
                val (ip, asn) = EndpointParsers.parseJsonIpAndAsn(resp.body, nestedConnection = nested)
                if (ip != null) {
                    if (asn != null) asnCache[ip] = asn
                    return ip to (asn ?: lookupAsnInMemory(ip, asnCache))
                }
            }
        }
        for ((_, url) in FAST_V4_ECHO_URLS) {
            val resp = HttpProbeClient.getText(url, timeoutMs = timeoutMs, freshConnection = true)
            if (resp.statusCode in 200..299) {
                val ip = EndpointParsers.extractIpv4FromResponse(resp.body)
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
                val ip = EndpointParsers.extractIpv6FromResponse(resp.body)
                if (ip != null && BaselineHash.isGlobalUnicastIpv6(ip)) return ip
            }
        }
        return null
    }

    fun lookupAsnInMemory(ip: String, asnCache: MutableMap<String, String?>): String? {
        val canon = BaselineHash.canonicalizeIp(ip) ?: return null
        val known = BaselineHash.knownExpectedDnsAsn(canon)
        if (known != null) {
            asnCache[canon] = known
            return known
        }
        val cached = asnCache[canon]
        if (cached != null) return cached.ifEmpty { null }
        if (asnCache.containsKey(canon)) return null
        if (!BaselineHash.isGlobalPublicIpv4(canon) && !BaselineHash.isGlobalUnicastIpv6(canon)) {
            asnCache[canon] = ASN_UNKNOWN
            return null
        }

        var asn: String? = null
        val resp1 = HttpProbeClient.getText("https://api.ip.sb/geoip/$canon", timeoutMs = 2500, freshConnection = true)
        if (resp1.statusCode in 200..299) {
            asn = EndpointParsers.parseJsonIpAndAsn(resp1.body, nestedConnection = false).second
        }
        if (asn == null) {
            val resp2 = HttpProbeClient.getText("https://ipwho.is/$canon", timeoutMs = 2500, freshConnection = true)
            if (resp2.statusCode in 200..299) {
                asn = EndpointParsers.parseJsonIpAndAsn(resp2.body, nestedConnection = true).second
            }
        }
        if (asn == null) {
            val resp3 = HttpProbeClient.getText("https://ipinfo.io/$canon/json", timeoutMs = 2500, freshConnection = true)
            if (resp3.statusCode in 200..299) {
                asn = EndpointParsers.parseIpInfoAsn(resp3.body)
            }
        }
        // Store sentinel "" instead of null so ConcurrentHashMap callers never throw NPE.
        asnCache[canon] = asn ?: ASN_UNKNOWN
        return asn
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
        return EndpointParsers.parseBashWsTestId(resp.body)
    }

    fun fetchBashWsResolversRaw(testId: String, timeoutMs: Int = 4000): List<Pair<String, String?>> {
        val resp = HttpProbeClient.getText(
            "https://bash.ws/dnsleak/test/$testId?json",
            timeoutMs = timeoutMs,
            freshConnection = true
        )
        if (resp.statusCode !in 200..299) return emptyList()
        return EndpointParsers.parseBashWsResolvers(resp.body)
    }

    fun parseTxtResolverEcho(txtRecords: List<String>): String? =
        EndpointParsers.parseTxtResolverEcho(txtRecords)

    fun extractTraceIp(body: String): String? =
        EndpointParsers.extractTraceIp(body)

    private fun probeGeoIpJson(
        source: String,
        url: String,
        nestedConnection: Boolean,
        salt: ByteArray,
        asnCache: MutableMap<String, String?>,
        timeoutMs: Int
    ): IpObservation {
        val resp = HttpProbeClient.getText(url, timeoutMs = timeoutMs, freshConnection = true)
        if (resp.statusCode !in 200..299) {
            return IpObservation(source, false, null, null, error = resp.error ?: "HTTP ${resp.statusCode}")
        }
        val (ip, asn) = EndpointParsers.parseJsonIpAndAsn(resp.body, nestedConnection = nestedConnection)
        if (ip == null) {
            return IpObservation(source, false, null, null, error = "Некорректный JSON")
        }
        if (asn != null) asnCache[ip] = asn
        return buildIpv4Observation(source, ip, asn ?: lookupAsnInMemory(ip, asnCache), salt)
    }

    private fun probeRuRegexEndpoint(
        label: String,
        url: String,
        pattern: Regex,
        salt: ByteArray,
        asnCache: MutableMap<String, String?>,
        timeoutMs: Int
    ): IpObservation {
        val resp = HttpProbeClient.getText(url, timeoutMs = timeoutMs, freshConnection = true)
        if (resp.statusCode !in 200..299) {
            return IpObservation(label, false, null, null, error = resp.error ?: "HTTP ${resp.statusCode}")
        }
        val ip = EndpointParsers.extractRuPublicIpv4(resp.body, pattern)
            ?: return IpObservation(label, false, null, null, error = "Публичный IPv4 не найден в ответе")
        val asn = lookupAsnInMemory(ip, asnCache)
        return buildIpv4Observation(label, ip, asn, salt)
    }
}
