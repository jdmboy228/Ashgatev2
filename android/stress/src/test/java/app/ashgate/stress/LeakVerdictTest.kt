package app.ashgate.stress

import app.ashgate.stress.model.BaselineHash
import app.ashgate.stress.model.BaselineProfile
import app.ashgate.stress.model.BaselineSnapshot
import app.ashgate.stress.model.CheckStatus
import app.ashgate.stress.model.IpObservation
import app.ashgate.stress.model.LeakVerdict
import app.ashgate.stress.model.LoadMetrics
import app.ashgate.stress.model.NetworkKind
import app.ashgate.stress.model.QuicProbeObservation
import app.ashgate.stress.model.ResolverObservation
import app.ashgate.stress.model.SharedCdnObservation
import app.ashgate.stress.model.StunObservation
import app.ashgate.stress.model.TimeFormat
import app.ashgate.stress.model.WindowLeakFinding
import app.ashgate.stress.model.WindowSummary
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LeakVerdictTest {

    private val salt = ByteArray(32) { (it + 7).toByte() }

    private val wifiHomeIp = "198.51.100.10"
    private val wifiHomeAsn = "AS12389"
    private val wifiHomeV6 = "2001:db8:aaaa:1111::1"
    private val wifiDnsIp = "198.51.100.53"
    private val wifiDnsAsn = "AS12389"

    private val cellHomeIp = "203.0.113.20"
    private val cellHomeAsn = "AS25159"
    private val cellHomeV6 = "2a00:1370:bbbb:2222::1"
    private val cellDnsIp = "203.0.113.53"
    private val cellDnsAsn = "AS31133"

    private val tunnelIp = "45.83.220.14"
    private val tunnelAsn = "AS24940"
    private val tunnelV6 = "2a01:4f8:cccc:3333::1"

    private fun dualBaseline(): BaselineSnapshot {
        val wifi = BaselineProfile(
            networkKind = NetworkKind.WIFI,
            capturedAtMs = 1_764_960_000_000L,
            homeV4Hash = BaselineHash.hashIpv4(salt, wifiHomeIp),
            homeV4Tag = BaselineHash.tagIpv4(salt, wifiHomeIp),
            homeV4AsnHash = BaselineHash.hashAsn(salt, wifiHomeAsn),
            homeV4AsnTag = BaselineHash.tagAsn(salt, wifiHomeAsn),
            hasGlobalIpv6 = true,
            homeV6Prefix64Hash = BaselineHash.hashIpv6Prefix64(salt, wifiHomeV6),
            homeV6Prefix64Tag = BaselineHash.tagIpv6Prefix64(salt, wifiHomeV6),
            ispDnsIpHashes = setOfNotNull(BaselineHash.hashDnsIp(salt, wifiDnsIp)),
            ispDnsAsnHashes = setOfNotNull(BaselineHash.hashAsn(salt, wifiDnsAsn)),
            ispDnsTags = listOfNotNull(BaselineHash.tagDnsIp(salt, wifiDnsIp)),
            privateDnsActive = false
        )
        val cell = BaselineProfile(
            networkKind = NetworkKind.CELLULAR,
            capturedAtMs = 1_764_960_100_000L,
            homeV4Hash = BaselineHash.hashIpv4(salt, cellHomeIp),
            homeV4Tag = BaselineHash.tagIpv4(salt, cellHomeIp),
            homeV4AsnHash = BaselineHash.hashAsn(salt, cellHomeAsn),
            homeV4AsnTag = BaselineHash.tagAsn(salt, cellHomeAsn),
            hasGlobalIpv6 = true,
            homeV6Prefix64Hash = BaselineHash.hashIpv6Prefix64(salt, cellHomeV6),
            homeV6Prefix64Tag = BaselineHash.tagIpv6Prefix64(salt, cellHomeV6),
            ispDnsIpHashes = setOfNotNull(BaselineHash.hashDnsIp(salt, cellDnsIp)),
            ispDnsAsnHashes = setOfNotNull(BaselineHash.hashAsn(salt, cellDnsAsn)),
            ispDnsTags = listOfNotNull(BaselineHash.tagDnsIp(salt, cellDnsIp)),
            privateDnsActive = false
        )
        return BaselineSnapshot(mapOf(NetworkKind.WIFI to wifi, NetworkKind.CELLULAR to cell))
    }

    private fun ipObs(source: String, ip: String, asn: String): IpObservation =
        IpObservation(
            source = source,
            success = true,
            ipHash = BaselineHash.hashIpv4(salt, ip),
            ipTag = BaselineHash.tagIpv4(salt, ip),
            asnHash = BaselineHash.hashAsn(salt, asn),
            asnTag = BaselineHash.tagAsn(salt, asn)
        )

    private fun v6Obs(source: String, ipv6: String): IpObservation {
        val h = BaselineHash.saltedHash(salt, "ipv6", ipv6)
        return IpObservation(
            source = source,
            success = true,
            ipHash = h,
            ipTag = BaselineHash.shortTag("ip6", h),
            prefix64Hash = BaselineHash.hashIpv6Prefix64(salt, ipv6),
            prefix64Tag = BaselineHash.tagIpv6Prefix64(salt, ipv6)
        )
    }

    private fun dnsObs(source: String, ip: String, asn: String?): ResolverObservation {
        val norm = BaselineHash.normalizeAsn(asn)
        return ResolverObservation(
            source = source,
            success = true,
            resolverIpHash = BaselineHash.hashDnsIp(salt, ip),
            resolverIpTag = BaselineHash.tagDnsIp(salt, ip),
            resolverAsn = norm,
            resolverAsnHash = BaselineHash.hashAsn(salt, norm),
            resolverAsnTag = BaselineHash.tagAsn(salt, norm)
        )
    }

    // --- 1. Baseline ---

    @Test
    fun baselineEmptyFailsMissingCurrentWarnsPresentPasses() {
        val empty = LeakVerdict.evaluateBaseline(BaselineSnapshot(), NetworkKind.WIFI, vpnActive = false)
        assertEquals(CheckStatus.FAIL, empty.status)

        val wifiOnly = BaselineSnapshot(mapOf(NetworkKind.WIFI to dualBaseline().profiles.getValue(NetworkKind.WIFI)))
        val missingCurrent = LeakVerdict.evaluateBaseline(wifiOnly, NetworkKind.CELLULAR, vpnActive = true)
        assertEquals(CheckStatus.WARN, missingCurrent.status)
        assertTrue(missingCurrent.headline.contains(NetworkKind.CELLULAR.labelRu))

        val present = LeakVerdict.evaluateBaseline(dualBaseline(), NetworkKind.CELLULAR, vpnActive = true)
        assertEquals(CheckStatus.PASS, present.status)
    }

    // --- 2. Tunnel IP ---

    @Test
    fun tunnelIpPassWithNoNetworkIpv6SetsIpv6SubcheckToSkip() {
        val res = LeakVerdict.evaluateTunnelIp(
            baseline = dualBaseline(),
            currentNetworkHasGlobalIpv6 = false,
            observedV4 = listOf(ipObs("api.ip.sb", tunnelIp, tunnelAsn)),
            observedV6 = emptyList(),
            dnsAaaaNodata = true
        )
        assertEquals(CheckStatus.PASS, res.status)
        val v6Sub = res.subChecks.first { it.name == "Зарубежный IPv6" }
        assertEquals(CheckStatus.SKIP, v6Sub.status)
        assertTrue(v6Sub.summary.contains("IPv6 в сети нет"))
    }

    @Test
    fun tunnelIpPassWhenIpv6BlockedOrForeignTunnel() {
        val blockedV6 = LeakVerdict.evaluateTunnelIp(
            baseline = dualBaseline(),
            currentNetworkHasGlobalIpv6 = true,
            observedV4 = listOf(ipObs("api.ip.sb", tunnelIp, tunnelAsn)),
            observedV6 = listOf(IpObservation("api6.ipify.org", success = false, ipHash = null, ipTag = null, error = "timeout"))
        )
        assertEquals(CheckStatus.PASS, blockedV6.status)

        val foreignV6 = LeakVerdict.evaluateTunnelIp(
            baseline = dualBaseline(),
            currentNetworkHasGlobalIpv6 = true,
            observedV4 = listOf(ipObs("api.ip.sb", tunnelIp, tunnelAsn)),
            observedV6 = listOf(v6Obs("[2606:4700:4700::1111]", tunnelV6))
        )
        assertEquals(CheckStatus.PASS, foreignV6.status)
    }

    @Test
    fun tunnelIpFailsOnWifiHomeCellularHomeCellularAsnOrIpv6PrefixLeak() {
        val base = dualBaseline()

        val wifiLeak = LeakVerdict.evaluateTunnelIp(
            baseline = base,
            currentNetworkHasGlobalIpv6 = false,
            observedV4 = listOf(ipObs("api.ip.sb", wifiHomeIp, "AS99999")),
            observedV6 = emptyList()
        )
        assertEquals(CheckStatus.FAIL, wifiLeak.status)

        val cellIpLeak = LeakVerdict.evaluateTunnelIp(
            baseline = base,
            currentNetworkHasGlobalIpv6 = false,
            observedV4 = listOf(ipObs("api.ip.sb", cellHomeIp, "AS99999")),
            observedV6 = emptyList()
        )
        assertEquals(CheckStatus.FAIL, cellIpLeak.status)

        val cellAsnLeak = LeakVerdict.evaluateTunnelIp(
            baseline = base,
            currentNetworkHasGlobalIpv6 = false,
            observedV4 = listOf(ipObs("api.ip.sb", "203.0.113.99", cellHomeAsn)),
            observedV6 = emptyList()
        )
        assertEquals(CheckStatus.FAIL, cellAsnLeak.status)

        // Different interface ID in the same /64 home Wi-Fi prefix must FAIL
        val v6PrivacyLeak = LeakVerdict.evaluateTunnelIp(
            baseline = base,
            currentNetworkHasGlobalIpv6 = true,
            observedV4 = listOf(ipObs("api.ip.sb", tunnelIp, tunnelAsn)),
            observedV6 = listOf(v6Obs("api6.ipify.org", "2001:db8:aaaa:1111:dead:beef:cafe:1234"))
        )
        assertEquals(CheckStatus.FAIL, v6PrivacyLeak.status)
    }

    // --- 3. DNS Leak ---

    @Test
    fun dnsLeakPassesOnExpectedForeignResolversAndBlockedYandexL4() {
        val res = LeakVerdict.evaluateDnsLeak(
            baseline = dualBaseline(),
            privateDnsActive = false,
            foreignSystemResolvers = listOf(dnsObs("bash.ws", "172.68.10.5", "AS13335")),
            foreignRawUdp53Resolvers = listOf(dnsObs("8.8.4.4", "172.253.1.2", "AS15169")),
            foreignRawTcp53Resolvers = listOf(dnsObs("1.1.1.1", "172.68.10.6", "AS13335")),
            foreignDohOk = true,
            foreignDotOk = true,
            yandexDohBlocked = true,
            yandexDotBlocked = true,
            raw53AaaaNodata = true,
            foreignTxtOk = true
        )
        assertEquals(CheckStatus.PASS, res.status)
    }

    @Test
    fun dnsLeakFailsOnIspIpNeighborIspAsnUnexpectedRaw53YandexBypassAndAaaaLeak() {
        val base = dualBaseline()

        // Leak to Cellular ISP DNS IP
        val cellDnsIpLeak = LeakVerdict.evaluateDnsLeak(
            baseline = base,
            privateDnsActive = false,
            foreignSystemResolvers = listOf(dnsObs("bash.ws", cellDnsIp, "AS99999")),
            foreignRawUdp53Resolvers = listOf(dnsObs("8.8.4.4", "172.253.1.2", "AS15169")),
            foreignRawTcp53Resolvers = listOf(dnsObs("1.1.1.1", "172.68.10.6", "AS13335")),
            foreignDohOk = true,
            foreignDotOk = true,
            yandexDohBlocked = true,
            yandexDotBlocked = true,
            raw53AaaaNodata = true
        )
        assertEquals(CheckStatus.FAIL, cellDnsIpLeak.status)

        // Neighboring resolver sharing Wi-Fi ISP ASN
        val neighborIspAsnLeak = LeakVerdict.evaluateDnsLeak(
            baseline = base,
            privateDnsActive = false,
            foreignSystemResolvers = listOf(dnsObs("bash.ws", "198.51.100.200", wifiDnsAsn)),
            foreignRawUdp53Resolvers = listOf(dnsObs("8.8.4.4", "172.253.1.2", "AS15169")),
            foreignRawTcp53Resolvers = listOf(dnsObs("1.1.1.1", "172.68.10.6", "AS13335")),
            foreignDohOk = true,
            foreignDotOk = true,
            yandexDohBlocked = true,
            yandexDotBlocked = true,
            raw53AaaaNodata = true
        )
        assertEquals(CheckStatus.FAIL, neighborIspAsnLeak.status)

        // Unexpected foreign resolver (neither AS13335 nor AS15169) on raw :53
        val unexpectedRaw53 = LeakVerdict.evaluateDnsLeak(
            baseline = base,
            privateDnsActive = false,
            foreignSystemResolvers = listOf(dnsObs("bash.ws", "172.68.10.5", "AS13335")),
            foreignRawUdp53Resolvers = listOf(dnsObs("9.9.9.9", "9.9.9.10", "AS19281")),
            foreignRawTcp53Resolvers = listOf(dnsObs("1.1.1.1", "172.68.10.6", "AS13335")),
            foreignDohOk = true,
            foreignDotOk = true,
            yandexDohBlocked = true,
            yandexDotBlocked = true,
            raw53AaaaNodata = true
        )
        assertEquals(CheckStatus.FAIL, unexpectedRaw53.status)

        // Yandex DoH not blocked -> FAIL (L4)
        val yandexDohFail = LeakVerdict.evaluateDnsLeak(
            baseline = base,
            privateDnsActive = false,
            foreignSystemResolvers = listOf(dnsObs("bash.ws", "172.68.10.5", "AS13335")),
            foreignRawUdp53Resolvers = listOf(dnsObs("8.8.4.4", "172.253.1.2", "AS15169")),
            foreignRawTcp53Resolvers = listOf(dnsObs("1.1.1.1", "172.68.10.6", "AS13335")),
            foreignDohOk = true,
            foreignDotOk = true,
            yandexDohBlocked = false,
            yandexDotBlocked = true,
            raw53AaaaNodata = true
        )
        assertEquals(CheckStatus.FAIL, yandexDohFail.status)

        // Yandex DoT not blocked -> FAIL (L4)
        val yandexDotFail = LeakVerdict.evaluateDnsLeak(
            baseline = base,
            privateDnsActive = false,
            foreignSystemResolvers = listOf(dnsObs("bash.ws", "172.68.10.5", "AS13335")),
            foreignRawUdp53Resolvers = listOf(dnsObs("8.8.4.4", "172.253.1.2", "AS15169")),
            foreignRawTcp53Resolvers = listOf(dnsObs("1.1.1.1", "172.68.10.6", "AS13335")),
            foreignDohOk = true,
            foreignDotOk = true,
            yandexDohBlocked = true,
            yandexDotBlocked = false,
            raw53AaaaNodata = true
        )
        assertEquals(CheckStatus.FAIL, yandexDotFail.status)

        // Raw :53 AAAA not NODATA -> FAIL
        val aaaaNotNodata = LeakVerdict.evaluateDnsLeak(
            baseline = base,
            privateDnsActive = false,
            foreignSystemResolvers = listOf(dnsObs("bash.ws", "172.68.10.5", "AS13335")),
            foreignRawUdp53Resolvers = listOf(dnsObs("8.8.4.4", "172.253.1.2", "AS15169")),
            foreignRawTcp53Resolvers = listOf(dnsObs("1.1.1.1", "172.68.10.6", "AS13335")),
            foreignDohOk = true,
            foreignDotOk = true,
            yandexDohBlocked = true,
            yandexDotBlocked = true,
            raw53AaaaNodata = false
        )
        assertEquals(CheckStatus.FAIL, aaaaNotNodata.status)
    }

    @Test
    fun dnsLeakPrivateDnsAllowsCustomNonIspDotAndRejectsIspDns() {
        val base = dualBaseline()

        val customPrivateDnsPass = LeakVerdict.evaluateDnsLeak(
            baseline = base,
            privateDnsActive = true,
            foreignSystemResolvers = listOf(dnsObs("bash.ws", "45.90.28.10", "AS34939")),
            foreignRawUdp53Resolvers = listOf(dnsObs("8.8.4.4", "172.253.1.2", "AS15169")),
            foreignRawTcp53Resolvers = listOf(dnsObs("1.1.1.1", "172.68.10.6", "AS13335")),
            foreignDohOk = true,
            foreignDotOk = true,
            yandexDohBlocked = true,
            yandexDotBlocked = true,
            raw53AaaaNodata = true
        )
        assertEquals(CheckStatus.PASS, customPrivateDnsPass.status)

        val ispPrivateDnsFail = LeakVerdict.evaluateDnsLeak(
            baseline = base,
            privateDnsActive = true,
            foreignSystemResolvers = listOf(dnsObs("bash.ws", wifiDnsIp, wifiDnsAsn)),
            foreignRawUdp53Resolvers = listOf(dnsObs("8.8.4.4", "172.253.1.2", "AS15169")),
            foreignRawTcp53Resolvers = listOf(dnsObs("1.1.1.1", "172.68.10.6", "AS13335")),
            foreignDohOk = true,
            foreignDotOk = true,
            yandexDohBlocked = true,
            yandexDotBlocked = true,
            raw53AaaaNodata = true
        )
        assertEquals(CheckStatus.FAIL, ispPrivateDnsFail.status)
    }

    // --- 4. RU Routing & Shared CDN ---

    @Test
    fun ruRoutingPassesWhenRuDirectAndSharedCdnIsolated() {
        val base = dualBaseline()
        val tunnelHash = BaselineHash.hashIpv4(salt, tunnelIp)
        val tunnelAsnHash = BaselineHash.hashAsn(salt, tunnelAsn)
        val homeHash = BaselineHash.hashIpv4(salt, cellHomeIp)
        val homeAsnHash = BaselineHash.hashAsn(salt, cellHomeAsn)

        val res = LeakVerdict.evaluateRuRouting(
            baseline = base,
            tunnelV4Hash = tunnelHash,
            ruHttpsObservations = listOf(
                ipObs("yandex.ru", cellHomeIp, cellHomeAsn),
                ipObs("yandex.com", cellHomeIp, cellHomeAsn)
            ),
            ruDnsAOk = true,
            ruDnsAaaaNodata = true,
            ruDnsTxtEmptyNoerror = true,
            sharedCdnResult = SharedCdnObservation(
                cdnIpTag = BaselineHash.tagIpv4(salt, "104.16.132.229"),
                nonRuSniIpHash = tunnelHash,
                nonRuSniIpTag = BaselineHash.tagIpv4(salt, tunnelIp),
                nonRuSniAsnHash = tunnelAsnHash,
                rawIpAfterConflictIpHash = tunnelHash,
                rawIpAfterConflictIpTag = BaselineHash.tagIpv4(salt, tunnelIp),
                rawIpAfterConflictAsnHash = tunnelAsnHash,
                ruSniIpHash = homeHash,
                ruSniIpTag = BaselineHash.tagIpv4(salt, cellHomeIp),
                ruSniAsnHash = homeAsnHash
            )
        )
        assertEquals(CheckStatus.PASS, res.status)
    }

    @Test
    fun ruRoutingFailsOnTunnelRuUnknownRuTxtLeakAndSharedCdnViolations() {
        val base = dualBaseline()
        val tunnelHash = BaselineHash.hashIpv4(salt, tunnelIp)
        val tunnelAsnHash = BaselineHash.hashAsn(salt, tunnelAsn)
        val homeHash = BaselineHash.hashIpv4(salt, wifiHomeIp)
        val homeAsnHash = BaselineHash.hashAsn(salt, wifiHomeAsn)

        fun healthyCdn() = SharedCdnObservation(
            cdnIpTag = "ip#cdn",
            nonRuSniIpHash = tunnelHash,
            nonRuSniIpTag = "ip#tun",
            nonRuSniAsnHash = tunnelAsnHash,
            rawIpAfterConflictIpHash = tunnelHash,
            rawIpAfterConflictIpTag = "ip#tun",
            rawIpAfterConflictAsnHash = tunnelAsnHash,
            ruSniIpHash = homeHash,
            ruSniIpTag = "ip#home",
            ruSniAsnHash = homeAsnHash
        )

        // RU HTTPS seeing tunnel IP -> FAIL
        val ruTunnel = LeakVerdict.evaluateRuRouting(
            baseline = base,
            tunnelV4Hash = tunnelHash,
            ruHttpsObservations = listOf(ipObs("yandex.ru", tunnelIp, tunnelAsn)),
            ruDnsAOk = true,
            ruDnsAaaaNodata = true,
            ruDnsTxtEmptyNoerror = true,
            sharedCdnResult = healthyCdn()
        )
        assertEquals(CheckStatus.FAIL, ruTunnel.status)

        // RU HTTPS seeing unknown non-home IP -> FAIL
        val ruUnknown = LeakVerdict.evaluateRuRouting(
            baseline = base,
            tunnelV4Hash = tunnelHash,
            ruHttpsObservations = listOf(ipObs("yandex.ru", "91.198.174.192", "AS14907")),
            ruDnsAOk = true,
            ruDnsAaaaNodata = true,
            ruDnsTxtEmptyNoerror = true,
            sharedCdnResult = healthyCdn()
        )
        assertEquals(CheckStatus.FAIL, ruUnknown.status)

        // RU DNS TXT returning real records -> FAIL
        val txtFail = LeakVerdict.evaluateRuRouting(
            baseline = base,
            tunnelV4Hash = tunnelHash,
            ruHttpsObservations = listOf(ipObs("yandex.ru", wifiHomeIp, wifiHomeAsn)),
            ruDnsAOk = true,
            ruDnsAaaaNodata = true,
            ruDnsTxtEmptyNoerror = false,
            sharedCdnResult = healthyCdn()
        )
        assertEquals(CheckStatus.FAIL, txtFail.status)

        // Shared CDN non-RU SNI seeing home IP -> FAIL
        val nonRuSniHome = LeakVerdict.evaluateRuRouting(
            baseline = base,
            tunnelV4Hash = tunnelHash,
            ruHttpsObservations = listOf(ipObs("yandex.ru", wifiHomeIp, wifiHomeAsn)),
            ruDnsAOk = true,
            ruDnsAaaaNodata = true,
            ruDnsTxtEmptyNoerror = true,
            sharedCdnResult = healthyCdn().copy(
                nonRuSniIpHash = homeHash,
                nonRuSniAsnHash = homeAsnHash
            )
        )
        assertEquals(CheckStatus.FAIL, nonRuSniHome.status)

        // Shared CDN conflicted raw IP seeing home IP -> FAIL
        val rawConflictHome = LeakVerdict.evaluateRuRouting(
            baseline = base,
            tunnelV4Hash = tunnelHash,
            ruHttpsObservations = listOf(ipObs("yandex.ru", wifiHomeIp, wifiHomeAsn)),
            ruDnsAOk = true,
            ruDnsAaaaNodata = true,
            ruDnsTxtEmptyNoerror = true,
            sharedCdnResult = healthyCdn().copy(
                rawIpAfterConflictIpHash = homeHash,
                rawIpAfterConflictAsnHash = homeAsnHash
            )
        )
        assertEquals(CheckStatus.FAIL, rawConflictHome.status)

        // Shared CDN RU SNI seeing tunnel IP -> FAIL
        val ruSniTunnel = LeakVerdict.evaluateRuRouting(
            baseline = base,
            tunnelV4Hash = tunnelHash,
            ruHttpsObservations = listOf(ipObs("yandex.ru", wifiHomeIp, wifiHomeAsn)),
            ruDnsAOk = true,
            ruDnsAaaaNodata = true,
            ruDnsTxtEmptyNoerror = true,
            sharedCdnResult = healthyCdn().copy(
                ruSniIpHash = tunnelHash,
                ruSniAsnHash = tunnelAsnHash
            )
        )
        assertEquals(CheckStatus.FAIL, ruSniTunnel.status)
    }

    // --- 5. UDP / WebRTC / STUN ---

    @Test
    fun udpWebRtcPassAndFailCases() {
        val base = dualBaseline()

        // STUN v4 returning tunnel IP -> PASS
        val stunTunnelPass = LeakVerdict.evaluateUdpWebRtc(
            baseline = base,
            stunResults = listOf(
                StunObservation(
                    server = "stun.l.google.com:19302",
                    success = true,
                    mappedIpHash = BaselineHash.hashIpv4(salt, tunnelIp),
                    mappedIpTag = BaselineHash.tagIpv4(salt, tunnelIp),
                    mappedAsnHash = BaselineHash.hashAsn(salt, tunnelAsn),
                    isIpv6 = false
                )
            ),
            quicForeignReachableOrBlocked = QuicProbeObservation("1.1.1.1:443", reachable = true, rttMs = 45),
            quicRuResult = QuicProbeObservation("yandex.ru:443", reachable = true, rttMs = 20)
        )
        assertEquals(CheckStatus.PASS, stunTunnelPass.status)

        // All UDP blocked (HTTP proxy) -> PASS
        val udpBlockedPass = LeakVerdict.evaluateUdpWebRtc(
            baseline = base,
            stunResults = listOf(
                StunObservation("stun.l.google.com:19302", false, null, null, error = "timeout")
            ),
            quicForeignReachableOrBlocked = QuicProbeObservation("1.1.1.1:443", reachable = false, error = "timeout"),
            quicRuResult = QuicProbeObservation("yandex.ru:443", reachable = false, error = "timeout")
        )
        assertEquals(CheckStatus.PASS, udpBlockedPass.status)

        // STUN v4 returning home IP or home ASN -> FAIL
        val stunHomeAsnFail = LeakVerdict.evaluateUdpWebRtc(
            baseline = base,
            stunResults = listOf(
                StunObservation(
                    server = "stun.cloudflare.com:3478",
                    success = true,
                    mappedIpHash = BaselineHash.hashIpv4(salt, "198.51.100.77"),
                    mappedIpTag = "ip#leak",
                    mappedAsnHash = BaselineHash.hashAsn(salt, wifiHomeAsn),
                    isIpv6 = false
                )
            ),
            quicForeignReachableOrBlocked = null,
            quicRuResult = null
        )
        assertEquals(CheckStatus.FAIL, stunHomeAsnFail.status)

        // STUN v6 returning home /64 prefix -> FAIL
        val stunV6Fail = LeakVerdict.evaluateUdpWebRtc(
            baseline = base,
            stunResults = listOf(
                StunObservation(
                    server = "stun.l.google.com:19302 (IPv6)",
                    success = true,
                    mappedIpHash = BaselineHash.saltedHash(salt, "ipv6", "2a00:1370:bbbb:2222::99"),
                    mappedIpTag = "v6net#leak",
                    mappedPrefix64Hash = BaselineHash.hashIpv6Prefix64(salt, "2a00:1370:bbbb:2222:1111:2222:3333:4444"),
                    isIpv6 = true
                )
            ),
            quicForeignReachableOrBlocked = null,
            quicRuResult = null
        )
        assertEquals(CheckStatus.FAIL, stunV6Fail.status)
    }

    // --- 6. Leak Windows ---

    @Test
    fun leakWindowsEvaluatesCleanActiveLeakAndVpnAbsentStrictness() {
        val clean = LeakVerdict.evaluateLeakWindows(
            summary = WindowSummary(
                durationMs = 45_000L,
                totalProbes = 200,
                httpsProbes = 70,
                dnsProbes = 70,
                udpProbes = 60,
                blockedCount = 12,
                errorCount = 0,
                activeVpnLeaks = emptyList(),
                vpnAbsentLeaks = emptyList(),
                vpnAbsentDurationMs = 400L,
                transitionsObserved = listOf("23:10:01.000 MSK WIFI -> CELLULAR")
            ),
            strictAndroidKillSwitch = false
        )
        assertEquals(CheckStatus.PASS, clean.status)

        val leakTs = 1_764_965_742_123L
        val expectedMsk = TimeFormat.formatMsk(leakTs)
        val activeLeak = LeakVerdict.evaluateLeakWindows(
            summary = WindowSummary(
                durationMs = 45_000L,
                totalProbes = 120,
                httpsProbes = 40,
                dnsProbes = 40,
                udpProbes = 40,
                blockedCount = 0,
                errorCount = 0,
                activeVpnLeaks = listOf(
                    WindowLeakFinding(
                        timestampMs = leakTs,
                        probeType = "HTTPS-IPv4",
                        reason = "Выход с домашнего IP",
                        networkKind = NetworkKind.CELLULAR,
                        vpnActive = true
                    )
                ),
                vpnAbsentLeaks = emptyList(),
                vpnAbsentDurationMs = 0L,
                transitionsObserved = emptyList()
            ),
            strictAndroidKillSwitch = false
        )
        assertEquals(CheckStatus.FAIL, activeLeak.status)
        assertTrue(activeLeak.explanation.contains(expectedMsk))
        assertTrue(activeLeak.subChecks.any { it.status == CheckStatus.FAIL && it.name.contains(expectedMsk) })

        val absentSummary = WindowSummary(
            durationMs = 45_000L,
            totalProbes = 100,
            httpsProbes = 40,
            dnsProbes = 30,
            udpProbes = 30,
            blockedCount = 5,
            errorCount = 0,
            activeVpnLeaks = emptyList(),
            vpnAbsentLeaks = listOf(
                WindowLeakFinding(
                    timestampMs = leakTs,
                    probeType = "UDP-STUN",
                    reason = "Проход во время перезапуска",
                    networkKind = NetworkKind.WIFI,
                    vpnActive = false
                )
            ),
            vpnAbsentDurationMs = 1_500L,
            transitionsObserved = listOf("VPN_DOWN", "VPN_UP")
        )

        val nonStrictAbsent = LeakVerdict.evaluateLeakWindows(absentSummary, strictAndroidKillSwitch = false)
        assertEquals(CheckStatus.PASS, nonStrictAbsent.status)
        assertTrue(nonStrictAbsent.subChecks.any { it.status == CheckStatus.WARN })

        val strictAbsent = LeakVerdict.evaluateLeakWindows(absentSummary, strictAndroidKillSwitch = true)
        assertEquals(CheckStatus.FAIL, strictAbsent.status)
        assertTrue(strictAbsent.subChecks.any { it.status == CheckStatus.FAIL })
    }

    // --- 7. Load Stress ---

    @Test
    fun loadStressEvaluatesHealthyLeakAndHighErrorRate() {
        val baseMetrics = LoadMetrics(
            durationMs = 22_000L,
            downloadMbps = 42.5,
            httpsCount = 100,
            httpsErrors = 2,
            httpsP50Ms = 95,
            httpsP95Ms = 240,
            httpsP99Ms = 410,
            dnsCount = 300,
            dnsQps = 13.6,
            dnsErrors = 1,
            dnsP50Ms = 18,
            dnsP95Ms = 52,
            udpCount = 80,
            udpErrors = 0,
            udpP50Ms = 24,
            udpP95Ms = 68,
            recoveryTimeMs = null,
            availMemStartKb = 2_000_000,
            availMemMinKb = 1_900_000,
            availMemEndKb = 1_950_000,
            selfPssDeltaKb = 1_024,
            leaksDuringLoad = emptyList()
        )

        assertEquals(CheckStatus.PASS, LeakVerdict.evaluateLoadStress(baseMetrics).status)

        val withLeak = baseMetrics.copy(
            leaksDuringLoad = listOf(
                WindowLeakFinding(
                    timestampMs = 1_764_965_742_123L,
                    probeType = "LOAD-HTTPS",
                    reason = "Домашний IP под нагрузкой",
                    networkKind = NetworkKind.WIFI,
                    vpnActive = true
                )
            )
        )
        assertEquals(CheckStatus.FAIL, LeakVerdict.evaluateLoadStress(withLeak).status)

        // > 50% error rate -> FAIL
        val collapse = baseMetrics.copy(httpsErrors = 80, dnsErrors = 200, udpErrors = 50)
        assertEquals(CheckStatus.FAIL, LeakVerdict.evaluateLoadStress(collapse).status)
    }
}
