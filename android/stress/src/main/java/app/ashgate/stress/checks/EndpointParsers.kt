package app.ashgate.stress.checks

import app.ashgate.stress.model.BaselineHash
import org.json.JSONArray
import org.json.JSONObject

/**
 * Pure-Kotlin parsers and symbolic target labels for [Endpoints].
 * Zero network I/O and zero `android.*` dependencies so every parser is JVM-tested.
 */
internal object EndpointParsers {

    val mailRuIpRegex = Regex("""IP:\s*(\d{1,3}(?:\.\d{1,3}){3})""")
    val nicRuIpRegex = Regex("""class="ip-value"[^>]*>\s*(\d{1,3}(?:\.\d{1,3}){3})""")
    val yandexInternetIpRegex = Regex("""general-info__parameter-value[^>]*>\s*(\d{1,3}(?:\.\d{1,3}){3})""")
    val whatIsMyIpRuRegex = Regex("""title="[^"]*"[^>]*>\s*(\d{1,3}(?:\.\d{1,3}){3})\s*</h1>""")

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

    fun extractRuPublicIpv4(body: String, pattern: Regex): String? {
        val raw = pattern.find(body)?.groupValues?.getOrNull(1) ?: return null
        val canon = BaselineHash.canonicalizeIp(raw) ?: return null
        return canon.takeIf { BaselineHash.isGlobalPublicIpv4(it) }
    }

    fun extractRuPublicIpv4ByName(endpointName: String, body: String): String? = when (endpointName) {
        "ip.mail.ru" -> extractRuPublicIpv4(body, mailRuIpRegex)
        "ip.nic.ru" -> extractRuPublicIpv4(body, nicRuIpRegex)
        "yandex.ru", "yandex.com" -> extractRuPublicIpv4(body, yandexInternetIpRegex)
        "whatismyip.ru" -> extractRuPublicIpv4(body, whatIsMyIpRuRegex)
        else -> null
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

    fun extractIpv4FromResponse(body: String): String? {
        val traceIp = extractTraceIp(body)
        if (traceIp != null && BaselineHash.isLikelyIpv4(traceIp)) return traceIp
        val firstLine = body.lineSequence().firstOrNull()?.trim().orEmpty()
        return BaselineHash.canonicalizeIp(firstLine)?.takeIf { BaselineHash.isLikelyIpv4(it) }
    }

    fun extractIpv6FromResponse(body: String): String? {
        val traceIp = extractTraceIp(body)
        if (traceIp != null && BaselineHash.isLikelyIpv6(traceIp)) return traceIp
        val firstLine = body.lineSequence().firstOrNull()?.trim().orEmpty()
        return BaselineHash.canonicalizeIp(firstLine)?.takeIf { BaselineHash.isLikelyIpv6(it) }
    }

    fun parseJsonIpAndAsn(body: String, nestedConnection: Boolean): Pair<String?, String?> {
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

    fun parseIpInfoAsn(body: String): String? {
        return try {
            val obj = JSONObject(body)
            BaselineHash.normalizeAsn(obj.optString("org"))
        } catch (_: Exception) {
            null
        }
    }

    fun parseBashWsTestId(body: String): String? {
        val id = body.trim()
        return id.takeIf { it.isNotEmpty() && it.length <= 32 && it.all { ch -> ch.isLetterOrDigit() } }
    }

    fun parseBashWsResolvers(body: String): List<Pair<String, String?>> {
        return try {
            val arr = JSONArray(body)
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
}
