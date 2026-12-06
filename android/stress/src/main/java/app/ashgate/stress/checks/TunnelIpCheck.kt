package app.ashgate.stress.checks

import app.ashgate.stress.model.BaselineSnapshot
import app.ashgate.stress.model.CheckResult
import app.ashgate.stress.model.IpObservation
import app.ashgate.stress.model.LeakVerdict
import app.ashgate.stress.net.DnsWireCodec
import app.ashgate.stress.service.NetworkState

/**
 * Check 2: Verifies foreign IPv4 exit, ASN, IPv6 /64 non-leak, and UseIPv4 AAAA NODATA.
 */
object TunnelIpCheck {
    private const val TAG = "TunnelIpCheck"

    data class Output(
        val result: CheckResult,
        val tunnelV4Hash: String?,
        val asnCache: MutableMap<String, String?>
    )

    fun run(
        baseline: BaselineSnapshot,
        salt: ByteArray,
        netState: NetworkState,
        asnCache: MutableMap<String, String?>,
        ctrl: RunController
    ): Output {
        val startedAtMs = System.currentTimeMillis()
        ctrl.log("I", TAG, "Проверка зарубежного IPv4/IPv6 через туннель...")

        val observedV4 = Endpoints.probeForeignIpv4(salt, asnCache, timeoutMs = 5000)
        for (obs in observedV4) {
            if (obs.success) {
                ctrl.log("I", TAG, "IPv4 [${obs.source}]: ${obs.ipTag ?: "?"} (${obs.asnTag ?: "ASN?"})")
            } else {
                ctrl.log("W", TAG, "IPv4 [${obs.source}] ошибка: ${obs.error ?: "нет ответа"}")
            }
        }

        val observedV6: List<IpObservation> = if (netState.physicalHasGlobalIpv6 && !ctrl.isCancelled()) {
            val v6 = Endpoints.probeForeignIpv6(salt, timeoutMs = 4000)
            for (obs in v6) {
                if (obs.success) {
                    ctrl.log("I", TAG, "IPv6 [${obs.source}]: ${obs.prefix64Tag ?: obs.ipTag ?: "?"}")
                }
            }
            v6
        } else {
            emptyList()
        }

        val dnsAaaaNodata: Boolean? = if (!ctrl.isCancelled()) {
            try {
                val pkt = DnsWireCodec.queryUdp(
                    serverIp = "1.1.1.1",
                    port = 53,
                    domain = "cloudflare.com",
                    qType = DnsWireCodec.QTYPE_AAAA,
                    timeoutMs = 3000
                )
                pkt.rcode == DnsWireCodec.RCODE_NOERROR && pkt.aaaaRecords.isEmpty()
            } catch (_: Exception) {
                null
            }
        } else {
            null
        }

        val tunnelV4Hash = observedV4.firstOrNull {
            it.success && it.ipHash != null && !baseline.matchesAnyHomeV4(it.ipHash, it.asnHash)
        }?.ipHash ?: observedV4.firstOrNull { it.success && it.ipHash != null }?.ipHash

        val result = LeakVerdict.evaluateTunnelIp(
            baseline = baseline,
            currentNetworkHasGlobalIpv6 = netState.physicalHasGlobalIpv6,
            observedV4 = observedV4,
            observedV6 = observedV6,
            dnsAaaaNodata = dnsAaaaNodata,
            startedAtMs = startedAtMs,
            finishedAtMs = System.currentTimeMillis()
        )
        ctrl.log("I", TAG, "Итог проверки IP: ${result.status.name} — ${result.headline}")
        return Output(result = result, tunnelV4Hash = tunnelV4Hash, asnCache = asnCache)
    }
}
