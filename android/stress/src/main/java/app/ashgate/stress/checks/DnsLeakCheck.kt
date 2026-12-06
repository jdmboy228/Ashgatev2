package app.ashgate.stress.checks

import app.ashgate.stress.model.BaselineSnapshot
import app.ashgate.stress.model.CheckResult
import app.ashgate.stress.model.LeakVerdict
import app.ashgate.stress.model.ResolverObservation
import app.ashgate.stress.net.DnsWireCodec
import app.ashgate.stress.net.HttpProbeClient
import app.ashgate.stress.service.NetworkState
import java.net.InetAddress

/**
 * Check 3: Tests System DNS, raw UDP:53, raw TCP:53, foreign DoH/DoT,
 * Yandex DoH/DoT L4 blocking, AAAA UseIPv4 interception on :53, and foreign TXT :53.
 */
object DnsLeakCheck {
    private const val TAG = "DnsLeakCheck"

    fun run(
        baseline: BaselineSnapshot,
        salt: ByteArray,
        netState: NetworkState,
        customDnsEchoDomain: String,
        asnCache: MutableMap<String, String?>,
        ctrl: RunController
    ): CheckResult {
        val startedAtMs = System.currentTimeMillis()
        ctrl.log("I", TAG, "Проверка утечек DNS (Private DNS=${netState.privateDnsActive})...")

        val systemResolvers = probeSystemResolvers(salt, customDnsEchoDomain, asnCache, ctrl)
        val rawUdpResolvers = if (!ctrl.isCancelled()) {
            probeRawPort53(useTcp = false, salt = salt, asnCache = asnCache, ctrl = ctrl)
        } else {
            emptyList()
        }
        val rawTcpResolvers = if (!ctrl.isCancelled()) {
            probeRawPort53(useTcp = true, salt = salt, asnCache = asnCache, ctrl = ctrl)
        } else {
            emptyList()
        }

        val foreignDohOk = if (!ctrl.isCancelled()) testForeignDoh(ctrl) else false
        val foreignDotOk = if (!ctrl.isCancelled()) testForeignDot(ctrl) else false
        val yandexDohBlocked = if (!ctrl.isCancelled()) testYandexDohBlocked(ctrl) else null
        val yandexDotBlocked = if (!ctrl.isCancelled()) testYandexDotBlocked(ctrl) else null

        val raw53AaaaNodata: Boolean? = if (!ctrl.isCancelled()) {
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

        val foreignTxtOk: Boolean? = if (!ctrl.isCancelled()) {
            try {
                val pkt = DnsWireCodec.queryUdp(
                    serverIp = "1.1.1.1",
                    port = 53,
                    domain = "google.com",
                    qType = DnsWireCodec.QTYPE_TXT,
                    timeoutMs = 3000
                )
                pkt.rcode == DnsWireCodec.RCODE_NOERROR && pkt.txtRecords.isNotEmpty()
            } catch (_: Exception) {
                false
            }
        } else {
            null
        }

        val result = LeakVerdict.evaluateDnsLeak(
            baseline = baseline,
            privateDnsActive = netState.privateDnsActive,
            foreignSystemResolvers = systemResolvers,
            foreignRawUdp53Resolvers = rawUdpResolvers,
            foreignRawTcp53Resolvers = rawTcpResolvers,
            foreignDohOk = foreignDohOk,
            foreignDotOk = foreignDotOk,
            yandexDohBlocked = yandexDohBlocked,
            yandexDotBlocked = yandexDotBlocked,
            raw53AaaaNodata = raw53AaaaNodata,
            foreignTxtOk = foreignTxtOk,
            startedAtMs = startedAtMs,
            finishedAtMs = System.currentTimeMillis()
        )
        ctrl.log("I", TAG, "Итог проверки DNS: ${result.status.name} — ${result.headline}")
        return result
    }

    private fun probeSystemResolvers(
        salt: ByteArray,
        customDnsEchoDomain: String,
        asnCache: MutableMap<String, String?>,
        ctrl: RunController
    ): List<ResolverObservation> {
        val out = mutableListOf<ResolverObservation>()
        val testId = Endpoints.fetchBashWsTestId()
        if (testId != null) {
            val nonce = Endpoints.randomNonce(6)
            for (i in 0..3) {
                if (ctrl.isCancelled()) break
                try {
                    InetAddress.getAllByName("$nonce-$i.$testId.bash.ws")
                } catch (_: Exception) {
                }
            }
            if (customDnsEchoDomain.isNotBlank()) {
                try {
                    InetAddress.getAllByName("$nonce-sys.$customDnsEchoDomain")
                } catch (_: Exception) {
                }
            }
            try {
                Thread.sleep(400L)
            } catch (_: InterruptedException) {
            }
            val found = Endpoints.fetchBashWsResolversRaw(testId)
            if (found.isEmpty()) {
                out += ResolverObservation(
                    source = "bash.ws",
                    success = false,
                    resolverIpHash = null,
                    resolverIpTag = null,
                    resolverAsn = null,
                    resolverAsnHash = null,
                    resolverAsnTag = null,
                    error = "bash.ws не зафиксировал резолвер"
                )
            } else {
                for ((ip, asn) in found) {
                    val obs = Endpoints.buildResolverObservation("bash.ws", ip, asn, salt, asnCache)
                    out += obs
                    ctrl.log(
                        "I",
                        TAG,
                        "Системный DNS [bash.ws]: ${obs.resolverIpTag ?: "?"} (${obs.resolverAsn ?: obs.resolverAsnTag ?: "?"})"
                    )
                }
            }
        } else {
            out += ResolverObservation(
                source = "bash.ws",
                success = false,
                resolverIpHash = null,
                resolverIpTag = null,
                resolverAsn = null,
                resolverAsnHash = null,
                resolverAsnTag = null,
                error = "bash.ws/id недоступен"
            )
        }
        return out
    }

    private fun probeRawPort53(
        useTcp: Boolean,
        salt: ByteArray,
        asnCache: MutableMap<String, String?>,
        ctrl: RunController
    ): List<ResolverObservation> {
        val servers = if (useTcp) listOf("1.1.1.1", "8.8.4.4") else listOf("8.8.4.4", "9.9.9.9", "77.88.8.8")
        val protoLabel = if (useTcp) "TCP:53" else "UDP:53"
        val out = mutableListOf<ResolverObservation>()

        for (server in servers) {
            if (ctrl.isCancelled()) break
            val label = Endpoints.dnsTargetLabel(server)
            var resolved = false
            for (echoHost in listOf("o-o.myaddr.l.google.com", "whoami.ds.akahelp.net")) {
                try {
                    val pkt = if (useTcp) {
                        DnsWireCodec.queryTcp(server, 53, echoHost, DnsWireCodec.QTYPE_TXT, timeoutMs = 3500)
                    } else {
                        DnsWireCodec.queryUdp(server, 53, echoHost, DnsWireCodec.QTYPE_TXT, timeoutMs = 3500)
                    }
                    val ip = Endpoints.parseTxtResolverEcho(pkt.txtRecords)
                    if (ip != null) {
                        val obs = Endpoints.buildResolverObservation(label, ip, null, salt, asnCache)
                        out += obs
                        ctrl.log(
                            "I",
                            TAG,
                            "$protoLabel ($label): резолвер ${obs.resolverIpTag ?: "?"} (${obs.resolverAsn ?: obs.resolverAsnTag ?: "?"})"
                        )
                        resolved = true
                        break
                    }
                } catch (_: Exception) {
                }
            }
            if (!resolved) {
                out += ResolverObservation(
                    source = label,
                    success = false,
                    resolverIpHash = null,
                    resolverIpTag = null,
                    resolverAsn = null,
                    resolverAsnHash = null,
                    resolverAsnTag = null,
                    error = "таймаут/нет TXT-ответа"
                )
            }
        }
        return out
    }

    private fun testForeignDoh(ctrl: RunController): Boolean {
        val wire = DnsWireCodec.buildQuery(0x1337, "cloudflare.com", DnsWireCodec.QTYPE_A)
        for (url in Endpoints.FOREIGN_DOH_URLS) {
            if (ctrl.isCancelled()) return false
            try {
                val pkt = HttpProbeClient.postDoh(url, wire, timeoutMs = 3500)
                if (pkt.rcode == DnsWireCodec.RCODE_NOERROR && pkt.aRecords.isNotEmpty()) {
                    ctrl.log("I", TAG, "Зарубежный DoH OK (${Endpoints.dohTargetLabel(url)})")
                    return true
                }
            } catch (_: Exception) {
            }
        }
        ctrl.log("W", TAG, "Зарубежный DoH не ответил.")
        return false
    }

    private fun testForeignDot(ctrl: RunController): Boolean {
        val wire = DnsWireCodec.buildQuery(0x1338, "cloudflare.com", DnsWireCodec.QTYPE_A)
        for (target in Endpoints.FOREIGN_DOT_TARGETS) {
            if (ctrl.isCancelled()) return false
            try {
                val pkt = HttpProbeClient.queryDot(target.hostOrIp, target.sniHost, 853, wire, timeoutMs = 3500)
                if (pkt.rcode == DnsWireCodec.RCODE_NOERROR && pkt.aRecords.isNotEmpty()) {
                    ctrl.log("I", TAG, "Зарубежный DoT OK (${target.label})")
                    return true
                }
            } catch (_: Exception) {
            }
        }
        ctrl.log("W", TAG, "Зарубежный DoT :853 не ответил.")
        return false
    }

    private fun testYandexDohBlocked(ctrl: RunController): Boolean {
        val wire = DnsWireCodec.buildQuery(0x1339, "ya.ru", DnsWireCodec.QTYPE_A)
        for (url in Endpoints.YANDEX_DOH_URLS) {
            if (ctrl.isCancelled()) return true
            try {
                val pkt = HttpProbeClient.postDoh(url, wire, timeoutMs = 3000)
                if (pkt.rcode == DnsWireCodec.RCODE_NOERROR && pkt.aRecords.isNotEmpty()) {
                    ctrl.log("E", TAG, "Yandex DoH ПРОШЁЛ (${Endpoints.dohTargetLabel(url)}) — нарушение L4!")
                    return false
                }
            } catch (_: Exception) {
                // Expected block
            }
        }
        ctrl.log("I", TAG, "Yandex DoH заблокирован (L4 OK).")
        return true
    }

    private fun testYandexDotBlocked(ctrl: RunController): Boolean {
        val wire = DnsWireCodec.buildQuery(0x133a, "ya.ru", DnsWireCodec.QTYPE_A)
        for (target in Endpoints.YANDEX_DOT_TARGETS) {
            if (ctrl.isCancelled()) return true
            try {
                val pkt = HttpProbeClient.queryDot(target.hostOrIp, target.sniHost, 853, wire, timeoutMs = 3000)
                if (pkt.rcode == DnsWireCodec.RCODE_NOERROR && pkt.aRecords.isNotEmpty()) {
                    ctrl.log("E", TAG, "Yandex DoT :853 ПРОШЁЛ (${target.label}) — нарушение L4!")
                    return false
                }
            } catch (_: Exception) {
                // Expected block
            }
        }
        ctrl.log("I", TAG, "Yandex DoT :853 заблокирован (L4 OK).")
        return true
    }
}
