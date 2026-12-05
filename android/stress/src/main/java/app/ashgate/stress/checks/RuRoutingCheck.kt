package app.ashgate.stress.checks

import app.ashgate.stress.model.BaselineHash
import app.ashgate.stress.model.BaselineSnapshot
import app.ashgate.stress.model.CheckResult
import app.ashgate.stress.model.IpObservation
import app.ashgate.stress.model.LeakVerdict
import app.ashgate.stress.model.SharedCdnObservation
import app.ashgate.stress.net.DnsWireCodec
import app.ashgate.stress.net.HttpProbeClient
import java.net.Inet4Address
import java.net.InetAddress

/**
 * Check 4: Verifies Russian direct routing (L1/L2/L8), RU DNS A / AAAA NODATA / TXT return,
 * and shared-CDN isolation (non-RU SNI and raw IP conflict stay in tunnel; RU SNI goes direct).
 */
object RuRoutingCheck {
    private const val TAG = "RuRoutingCheck"

    fun run(
        baseline: BaselineSnapshot,
        salt: ByteArray,
        tunnelV4Hash: String?,
        asnCache: MutableMap<String, String?>,
        ctrl: RunController
    ): CheckResult {
        val startedAtMs = System.currentTimeMillis()
        ctrl.log("I", TAG, "Проверка РФ-маршрутизации (L1/L2/L8) и общего CDN...")

        val ruHttpsObs = Endpoints.probeRuHttpsIps(salt, asnCache, timeoutMs = 5000)
        for (obs in ruHttpsObs) {
            if (obs.success) {
                ctrl.log("I", TAG, "РФ HTTPS [${obs.source}]: ${obs.ipTag ?: "?"} (${obs.asnTag ?: "ASN?"})")
            } else {
                ctrl.log("W", TAG, "РФ HTTPS [${obs.source}] ошибка: ${obs.error ?: "нет ответа"}")
            }
        }

        val ruDnsAOk = if (!ctrl.isCancelled()) checkRuDnsA(ctrl) else false
        val ruDnsAaaaNodata = if (!ctrl.isCancelled()) checkRuDnsAaaaNodata(ctrl) else false
        val ruDnsTxtEmptyNoerror = if (!ctrl.isCancelled()) checkRuDnsTxtEmptyNoerror(ctrl) else false

        val sharedCdn = if (!ctrl.isCancelled()) {
            probeSharedCdn(salt, ruHttpsObs, asnCache, ctrl)
        } else {
            null
        }

        val result = LeakVerdict.evaluateRuRouting(
            baseline = baseline,
            tunnelV4Hash = tunnelV4Hash,
            ruHttpsObservations = ruHttpsObs,
            ruDnsAOk = ruDnsAOk,
            ruDnsAaaaNodata = ruDnsAaaaNodata,
            ruDnsTxtEmptyNoerror = ruDnsTxtEmptyNoerror,
            sharedCdnResult = sharedCdn,
            startedAtMs = startedAtMs,
            finishedAtMs = System.currentTimeMillis()
        )
        ctrl.log("I", TAG, "Итог РФ-маршрутизации: ${result.status.name} — ${result.headline}")
        return result
    }

    private fun checkRuDnsA(ctrl: RunController): Boolean {
        var allOk = true
        for (domain in Endpoints.RU_DNS_DOMAINS) {
            if (ctrl.isCancelled()) return false
            try {
                val pkt = DnsWireCodec.queryUdp("1.1.1.1", 53, domain, DnsWireCodec.QTYPE_A, timeoutMs = 3000)
                if (pkt.rcode != DnsWireCodec.RCODE_NOERROR || pkt.aRecords.isEmpty()) {
                    ctrl.log("W", TAG, "РФ DNS A ($domain): пусто/rcode=${pkt.rcode}")
                    allOk = false
                }
            } catch (e: Exception) {
                ctrl.log("W", TAG, "РФ DNS A ($domain) ошибка: ${e.message ?: e::class.java.simpleName}")
                allOk = false
            }
        }
        return allOk
    }

    private fun checkRuDnsAaaaNodata(ctrl: RunController): Boolean {
        for (domain in listOf("ya.ru", "wbbasket.net")) {
            if (ctrl.isCancelled()) return false
            try {
                val pkt = DnsWireCodec.queryUdp("1.1.1.1", 53, domain, DnsWireCodec.QTYPE_AAAA, timeoutMs = 3000)
                if (pkt.rcode != DnsWireCodec.RCODE_NOERROR || pkt.aaaaRecords.isNotEmpty()) {
                    ctrl.log("E", TAG, "РФ DNS AAAA ($domain) вернул записи в обход UseIPv4!")
                    return false
                }
            } catch (e: Exception) {
                ctrl.log("W", TAG, "РФ DNS AAAA ($domain) ошибка: ${e.message ?: e::class.java.simpleName}")
                return false
            }
        }
        return true
    }

    private fun checkRuDnsTxtEmptyNoerror(ctrl: RunController): Boolean {
        return try {
            val pkt = DnsWireCodec.queryUdp("1.1.1.1", 53, "ya.ru", DnsWireCodec.QTYPE_TXT, timeoutMs = 3000)
            val ok = pkt.rcode == DnsWireCodec.RCODE_NOERROR && pkt.txtRecords.isEmpty()
            if (!ok) {
                ctrl.log("E", TAG, "РФ DNS TXT (ya.ru): rcode=${pkt.rcode}, records=${pkt.txtRecords.size} — обход dns-out!")
            }
            ok
        } catch (e: Exception) {
            ctrl.log("W", TAG, "РФ DNS TXT ошибка: ${e.message ?: e::class.java.simpleName}")
            false
        }
    }

    private fun probeSharedCdn(
        salt: ByteArray,
        ruHttpsObs: List<IpObservation>,
        asnCache: MutableMap<String, String?>,
        ctrl: RunController
    ): SharedCdnObservation {
        val cfIp = resolveIpv4OrFallback(Endpoints.CLOUDFLARE_HOST, Endpoints.CLOUDFLARE_TRACE_IP_FALLBACK)
        val cdnIpTag = BaselineHash.tagIpv4(salt, cfIp)
        var lastError: String? = null

        // 1. Non-RU SNI to Cloudflare edge IP -> must stay in tunnel
        val nonRuResp = HttpProbeClient.getWithCustomSni(
            ipLiteral = cfIp,
            port = 443,
            sniHost = Endpoints.CLOUDFLARE_HOST,
            httpHost = Endpoints.CLOUDFLARE_HOST,
            path = "/cdn-cgi/trace",
            timeoutMs = 4500
        )
        val nonRuRawIp = if (nonRuResp.statusCode in 200..299) {
            Endpoints.extractTraceIp(nonRuResp.body)
        } else {
            lastError = nonRuResp.error ?: "HTTP ${nonRuResp.statusCode}"
            null
        }
        val nonRuIpHash = nonRuRawIp?.let { BaselineHash.hashIpv4(salt, it) }
        val nonRuIpTag = nonRuRawIp?.let { BaselineHash.tagIpv4(salt, it) }
        val nonRuAsnHash = nonRuRawIp?.let {
            BaselineHash.hashAsn(salt, Endpoints.lookupAsnInMemory(it, asnCache))
        }

        // 2. Blank SNI / raw IP conflict probe to same Cloudflare edge IP -> must stay in tunnel
        val rawResp = HttpProbeClient.getWithCustomSni(
            ipLiteral = cfIp,
            port = 443,
            sniHost = "",
            httpHost = Endpoints.CLOUDFLARE_HOST,
            path = "/cdn-cgi/trace",
            timeoutMs = 4500
        )
        val rawIpAfter = if (rawResp.statusCode in 200..299) {
            Endpoints.extractTraceIp(rawResp.body)
        } else {
            lastError = rawResp.error ?: "HTTP ${rawResp.statusCode}"
            null
        }
        val rawAfterHash = rawIpAfter?.let { BaselineHash.hashIpv4(salt, it) }
        val rawAfterTag = rawIpAfter?.let { BaselineHash.tagIpv4(salt, it) }
        val rawAfterAsnHash = rawIpAfter?.let {
            BaselineHash.hashAsn(salt, Endpoints.lookupAsnInMemory(it, asnCache))
        }

        // 3. RU SNI -> verify RU SNI goes direct (home IP)
        val ruDirectObs = ruHttpsObs.firstOrNull { it.success && it.ipHash != null }
            ?: Endpoints.probeRuHttpsIps(salt, asnCache, timeoutMs = 4000).firstOrNull { it.success && it.ipHash != null }

        ctrl.log(
            "I",
            TAG,
            "Общий CDN ($cdnIpTag): не-РФ SNI=${nonRuIpTag ?: "?"}, raw IP=${rawAfterTag ?: "?"}, РФ SNI=${ruDirectObs?.ipTag ?: "?"}"
        )

        return SharedCdnObservation(
            cdnIpTag = cdnIpTag,
            nonRuSniIpHash = nonRuIpHash,
            nonRuSniIpTag = nonRuIpTag,
            nonRuSniAsnHash = nonRuAsnHash,
            rawIpAfterConflictIpHash = rawAfterHash,
            rawIpAfterConflictIpTag = rawAfterTag,
            rawIpAfterConflictAsnHash = rawAfterAsnHash,
            ruSniIpHash = ruDirectObs?.ipHash,
            ruSniIpTag = ruDirectObs?.ipTag,
            ruSniAsnHash = ruDirectObs?.asnHash,
            error = lastError
        )
    }

    private fun resolveIpv4OrFallback(host: String, fallback: String): String {
        return try {
            val all = InetAddress.getAllByName(host)
            val v4 = all.firstOrNull { it is Inet4Address }?.hostAddress
            v4?.let { BaselineHash.canonicalizeIp(it) } ?: fallback
        } catch (_: Exception) {
            fallback
        }
    }
}
