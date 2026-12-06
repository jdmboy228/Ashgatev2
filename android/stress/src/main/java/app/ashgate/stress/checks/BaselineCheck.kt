package app.ashgate.stress.checks

import app.ashgate.stress.data.BaselineStore
import app.ashgate.stress.model.BaselineHash
import app.ashgate.stress.model.BaselineProfile
import app.ashgate.stress.model.CheckId
import app.ashgate.stress.model.CheckResult
import app.ashgate.stress.model.CheckStatus
import app.ashgate.stress.model.LeakVerdict
import app.ashgate.stress.net.DnsWireCodec
import app.ashgate.stress.service.NetworkMonitor
import java.net.Inet6Address
import java.net.InetAddress
import java.net.NetworkInterface

/**
 * Check 1: Captures salted hashes of the user's real (non-VPN) IPv4, ASN, IPv6 /64 prefix,
 * and ISP DNS resolvers for the currently active physical network.
 */
object BaselineCheck {
    private const val TAG = "BaselineCheck"

    fun run(
        store: BaselineStore,
        networkMonitor: NetworkMonitor,
        ctrl: RunController
    ): CheckResult {
        val startedAtMs = System.currentTimeMillis()
        val netState = networkMonitor.snapshot()

        if (!netState.hasNetwork) {
            return CheckResult(
                id = CheckId.BASELINE,
                status = CheckStatus.FAIL,
                headline = "Нет активного сетевого подключения",
                explanation = "Включите Wi-Fi или мобильную сеть (без VPN) и повторите базовый замер.",
                startedAtMs = startedAtMs,
                finishedAtMs = System.currentTimeMillis()
            )
        }

        if (netState.vpnActive) {
            ctrl.log("W", TAG, "Обнаружен активный VPN — базовый замер отменён.")
            return CheckResult(
                id = CheckId.BASELINE,
                status = CheckStatus.FAIL,
                headline = "Отключите VPN перед базовым замером",
                explanation = "Сейчас активен системный VPN. Отключите Ashgate и повторите замер, чтобы сохранить хэш реального домашнего IP и DNS провайдера.",
                startedAtMs = startedAtMs,
                finishedAtMs = System.currentTimeMillis()
            )
        }

        val salt = store.salt()
        val asnCache = HashMap<String, String?>()

        ctrl.log("I", TAG, "Снятие эталона для сети: ${netState.networkKind.labelRu}...")

        // 1. Capture home IPv4 + ASN in memory, hash immediately
        var (rawV4, rawAsn) = Endpoints.fetchPrimaryForeignIpAndAsnRaw(asnCache)
        if (rawV4 == null) {
            // Fallback to RU IP-echo in case foreign echo was unreachable without VPN
            val ruObs = Endpoints.probeRuHttpsIps(salt, asnCache, timeoutMs = 4500).firstOrNull { it.success }
            if (ruObs != null) {
                val profileFallback = buildProfileFromRuFallback(
                    salt = salt,
                    netState = netState,
                    ruObs = ruObs,
                    asnCache = asnCache,
                    ctrl = ctrl
                )
                store.saveProfile(profileFallback)
                val finishedAtMs = System.currentTimeMillis()
                return LeakVerdict.evaluateBaseline(
                    baseline = store.loadSnapshot(),
                    currentNetwork = netState.networkKind,
                    vpnActive = false,
                    startedAtMs = startedAtMs,
                    finishedAtMs = finishedAtMs
                )
            }
        }

        val homeV4Hash = rawV4?.let { BaselineHash.hashIpv4(salt, it) }
        val homeV4Tag = rawV4?.let { BaselineHash.tagIpv4(salt, it) }
        val normAsn = BaselineHash.normalizeAsn(rawAsn)
        val homeV4AsnHash = BaselineHash.hashAsn(salt, normAsn)
        val homeV4AsnTag = BaselineHash.tagAsn(salt, normAsn)
        ctrl.log(
            "I",
            TAG,
            "Домашний IPv4: ${homeV4Tag ?: "не определён"} (${homeV4AsnTag ?: "ASN?"})"
        )

        // 2. Capture home IPv6 /64 prefix if physical network has global unicast IPv6
        var homeV6PrefixHash: String? = null
        var homeV6PrefixTag: String? = null
        if (netState.physicalHasGlobalIpv6) {
            val rawV6 = Endpoints.fetchPrimaryForeignIpv6Raw() ?: findLocalGlobalIpv6()
            if (rawV6 != null) {
                homeV6PrefixHash = BaselineHash.hashIpv6Prefix64(salt, rawV6)
                homeV6PrefixTag = BaselineHash.tagIpv6Prefix64(salt, rawV6)
            }
            ctrl.log("I", TAG, "Домашний IPv6 /64: ${homeV6PrefixTag ?: "не определён"}")
        } else {
            ctrl.log("I", TAG, "Глобальный IPv6 в физической сети отсутствует.")
        }

        // 3. Capture ISP DNS resolvers via bash.ws + link DNS TXT echo
        val (dnsIpHashes, dnsAsnHashes, dnsTags, routerPublicDns) = collectIspDnsHashes(
            salt = salt,
            linkDnsIps = netState.linkDnsIps,
            asnCache = asnCache,
            ctrl = ctrl
        )

        val profile = BaselineProfile(
            networkKind = netState.networkKind,
            capturedAtMs = System.currentTimeMillis(),
            homeV4Hash = homeV4Hash,
            homeV4Tag = homeV4Tag,
            homeV4AsnHash = homeV4AsnHash,
            homeV4AsnTag = homeV4AsnTag,
            hasGlobalIpv6 = netState.physicalHasGlobalIpv6,
            homeV6Prefix64Hash = homeV6PrefixHash,
            homeV6Prefix64Tag = homeV6PrefixTag,
            ispDnsIpHashes = dnsIpHashes,
            ispDnsAsnHashes = dnsAsnHashes,
            ispDnsTags = dnsTags,
            privateDnsActive = netState.privateDnsActive,
            routerUsesPublicDnsNote = routerPublicDns
        )

        if (homeV4Hash == null && dnsIpHashes.isEmpty()) {
            return CheckResult(
                id = CheckId.BASELINE,
                status = CheckStatus.FAIL,
                headline = "Не удалось определить домашний IP и DNS",
                explanation = "Проверьте доступ в интернет на текущей сети и повторите базовый замер.",
                startedAtMs = startedAtMs,
                finishedAtMs = System.currentTimeMillis()
            )
        }

        store.saveProfile(profile)
        ctrl.log("I", TAG, "Эталон для ${netState.networkKind.labelRu} сохранён (только хэши).")

        return LeakVerdict.evaluateBaseline(
            baseline = store.loadSnapshot(),
            currentNetwork = netState.networkKind,
            vpnActive = false,
            startedAtMs = startedAtMs,
            finishedAtMs = System.currentTimeMillis()
        )
    }

    private fun buildProfileFromRuFallback(
        salt: ByteArray,
        netState: app.ashgate.stress.service.NetworkState,
        ruObs: app.ashgate.stress.model.IpObservation,
        asnCache: MutableMap<String, String?>,
        ctrl: RunController
    ): BaselineProfile {
        val rawV6 = if (netState.physicalHasGlobalIpv6) {
            Endpoints.fetchPrimaryForeignIpv6Raw() ?: findLocalGlobalIpv6()
        } else {
            null
        }
        val (dnsIpHashes, dnsAsnHashes, dnsTags, routerPublicDns) = collectIspDnsHashes(
            salt = salt,
            linkDnsIps = netState.linkDnsIps,
            asnCache = asnCache,
            ctrl = ctrl
        )
        return BaselineProfile(
            networkKind = netState.networkKind,
            capturedAtMs = System.currentTimeMillis(),
            homeV4Hash = ruObs.ipHash,
            homeV4Tag = ruObs.ipTag,
            homeV4AsnHash = ruObs.asnHash,
            homeV4AsnTag = ruObs.asnTag,
            hasGlobalIpv6 = netState.physicalHasGlobalIpv6,
            homeV6Prefix64Hash = rawV6?.let { BaselineHash.hashIpv6Prefix64(salt, it) },
            homeV6Prefix64Tag = rawV6?.let { BaselineHash.tagIpv6Prefix64(salt, it) },
            ispDnsIpHashes = dnsIpHashes,
            ispDnsAsnHashes = dnsAsnHashes,
            ispDnsTags = dnsTags,
            privateDnsActive = netState.privateDnsActive,
            routerUsesPublicDnsNote = routerPublicDns
        )
    }

    private data class CollectedDns(
        val ipHashes: Set<String>,
        val asnHashes: Set<String>,
        val tags: List<String>,
        val routerUsesPublicDnsNote: Boolean
    )

    private fun collectIspDnsHashes(
        salt: ByteArray,
        linkDnsIps: List<String>,
        asnCache: MutableMap<String, String?>,
        ctrl: RunController
    ): CollectedDns {
        val ipHashes = linkedSetOf<String>()
        val asnHashes = linkedSetOf<String>()
        val tags = linkedSetOf<String>()
        var routerUsesPublicDns = false

        fun recordResolver(rawIp: String, rawAsn: String?) {
            val canon = BaselineHash.canonicalizeIp(rawIp) ?: return
            val normAsn = BaselineHash.normalizeAsn(rawAsn) ?: Endpoints.lookupAsnInMemory(canon, asnCache)
            if (normAsn != null && normAsn in BaselineHash.ASHGATE_EXPECTED_DNS_ASNS) {
                routerUsesPublicDns = true
                return
            }
            BaselineHash.hashDnsIp(salt, canon)?.let { ipHashes.add(it) }
            BaselineHash.tagDnsIp(salt, canon)?.let { tags.add(it) }
            BaselineHash.hashAsn(salt, normAsn)?.let { asnHashes.add(it) }
        }

        // A. bash.ws system DNS leak check
        val testId = Endpoints.fetchBashWsTestId()
        if (testId != null) {
            val nonce = Endpoints.randomNonce(6)
            for (i in 0..2) {
                if (ctrl.isCancelled()) break
                try {
                    InetAddress.getAllByName("$nonce-$i.$testId.bash.ws")
                } catch (_: Exception) {
                }
            }
            try {
                Thread.sleep(350L)
            } catch (_: InterruptedException) {
            }
            val found = Endpoints.fetchBashWsResolversRaw(testId)
            for ((ip, asn) in found) {
                recordResolver(ip, asn)
            }
        }

        // B. Direct TXT resolver echo against link DNS servers (if non-empty)
        for (dnsIp in linkDnsIps) {
            if (ctrl.isCancelled()) break
            try {
                val pkt = DnsWireCodec.queryUdp(
                    serverIp = dnsIp,
                    port = 53,
                    domain = "o-o.myaddr.l.google.com",
                    qType = DnsWireCodec.QTYPE_TXT,
                    timeoutMs = 2500
                )
                val echoIp = Endpoints.parseTxtResolverEcho(pkt.txtRecords)
                if (echoIp != null) {
                    recordResolver(echoIp, null)
                }
            } catch (_: Exception) {
            }
            // Also record non-LAN link DNS IP directly if public
            if (!isPrivateOrLanIp(dnsIp)) {
                recordResolver(dnsIp, null)
            }
        }

        ctrl.log(
            "I",
            TAG,
            "DNS эталона: ${if (tags.isEmpty()) "не найдены/публичные" else tags.joinToString(", ")}" +
                if (routerUsesPublicDns) " (роутер использует публичный DNS)" else ""
        )
        return CollectedDns(ipHashes, asnHashes, tags.toList(), routerUsesPublicDns)
    }

    private fun findLocalGlobalIpv6(): String? {
        return try {
            val ifaces = NetworkInterface.getNetworkInterfaces() ?: return null
            for (iface in ifaces) {
                if (!iface.isUp || iface.isLoopback) continue
                val addrs = iface.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr = addrs.nextElement()
                    if (addr is Inet6Address) {
                        val raw = addr.hostAddress ?: continue
                        if (BaselineHash.isGlobalUnicastIpv6(raw)) {
                            return BaselineHash.canonicalizeIp(raw)
                        }
                    }
                }
            }
            null
        } catch (_: Exception) {
            null
        }
    }

    private fun isPrivateOrLanIp(canonIp: String): Boolean {
        val bytes = BaselineHash.parseIpv4Bytes(canonIp) ?: return false
        val b0 = bytes[0].toInt() and 0xff
        val b1 = bytes[1].toInt() and 0xff
        return b0 == 10 ||
            b0 == 127 ||
            (b0 == 192 && b1 == 168) ||
            (b0 == 172 && b1 in 16..31) ||
            (b0 == 169 && b1 == 254) ||
            (b0 == 100 && b1 in 64..127)
    }
}
