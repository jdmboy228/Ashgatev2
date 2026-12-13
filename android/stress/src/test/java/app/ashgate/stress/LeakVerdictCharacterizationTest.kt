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
import app.ashgate.stress.model.WindowLeakFinding
import app.ashgate.stress.model.WindowSummary
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Characterization tests covering boundary conditions of all 7 [LeakVerdict]
 * evaluators prior to S1 decomposition.
 */
class LeakVerdictCharacterizationTest {

    private val salt = ByteArray(32) { (it + 19).toByte() }
    private val homeIp = "198.51.100.25"
    private val homeAsn = "AS12389"
    private val homeV6 = "2001:db8:1111:2222::10"
    private val ispDnsIp = "198.51.100.53"
    private val ispDnsAsn = "AS12389"
    private val tunnelIp = "203.0.113.99"
    private val tunnelAsn = "AS24940"

    private fun baseline(): BaselineSnapshot {
        val wifi = BaselineProfile(
            networkKind = NetworkKind.WIFI,
            capturedAtMs = 1_765_000_000_000L,
            homeV4Hash = BaselineHash.hashIpv4(salt, homeIp),
            homeV4Tag = BaselineHash.tagIpv4(salt, homeIp),
            homeV4AsnHash = BaselineHash.hashAsn(salt, homeAsn),
            homeV4AsnTag = BaselineHash.tagAsn(salt, homeAsn),
            hasGlobalIpv6 = true,
            homeV6Prefix64Hash = BaselineHash.hashIpv6Prefix64(salt, homeV6),
            homeV6Prefix64Tag = BaselineHash.tagIpv6Prefix64(salt, homeV6),
            ispDnsIpHashes = setOfNotNull(BaselineHash.hashDnsIp(salt, ispDnsIp)),
            ispDnsAsnHashes = setOfNotNull(BaselineHash.hashAsn(salt, ispDnsAsn)),
            ispDnsTags = listOfNotNull(BaselineHash.tagDnsIp(salt, ispDnsIp)),
            privateDnsActive = false,
            routerUsesPublicDnsNote = true
        )
        return BaselineSnapshot(mapOf(NetworkKind.WIFI to wifi))
    }

    private fun metricsWithErrors(httpsCount: Int, httpsErrors: Int, leaks: List<WindowLeakFinding> = emptyList()) =
        LoadMetrics(
            durationMs = 22_000L,
            downloadMbps = 12.5,
            httpsCount = httpsCount,
            httpsErrors = httpsErrors,
            httpsP50Ms = 50,
            httpsP95Ms = 120,
            httpsP99Ms = 200,
            dnsCount = 0,
            dnsQps = 0.0,
            dnsErrors = 0,
            dnsP50Ms = 0,
            dnsP95Ms = 0,
            udpCount = 0,
            udpErrors = 0,
            udpP50Ms = 0,
            udpP95Ms = 0,
            recoveryTimeMs = 450L,
            availMemStartKb = 200_000,
            availMemMinKb = 180_000,
            availMemEndKb = 195_000,
            selfPssDeltaKb = 512,
            leaksDuringLoad = leaks
        )

    @Test
    fun loadStressExactErrorRateBoundaries10_11_50_51Percent() {
        assertEquals(CheckStatus.PASS, LeakVerdict.evaluateLoadStress(metricsWithErrors(100, 10)).status)
        assertEquals(CheckStatus.WARN, LeakVerdict.evaluateLoadStress(metricsWithErrors(100, 11)).status)
        assertEquals(CheckStatus.WARN, LeakVerdict.evaluateLoadStress(metricsWithErrors(100, 50)).status)
        assertEquals(CheckStatus.FAIL, LeakVerdict.evaluateLoadStress(metricsWithErrors(100, 51)).status)
        assertEquals(CheckStatus.FAIL, LeakVerdict.evaluateLoadStress(metricsWithErrors(0, 0)).status)
        assertEquals(CheckStatus.FAIL, LeakVerdict.evaluateLoadStress(metricsWithErrors(10, 10)).status)

        val withLeak = metricsWithErrors(
            httpsCount = 100,
            httpsErrors = 0,
            leaks = listOf(WindowLeakFinding(1_765_000_000_000L, "LOAD-HTTPS", "home ip", NetworkKind.WIFI, true))
        )
        assertEquals(CheckStatus.FAIL, LeakVerdict.evaluateLoadStress(withLeak).status)
    }

    @Test
    fun tunnelIpDnsAaaaNodataAndIpv6SkipOrBlocked() {
        val snap = baseline()
        val okV4 = listOf(
            IpObservation(
                source = "api.ip.sb",
                success = true,
                ipHash = BaselineHash.hashIpv4(salt, tunnelIp),
                ipTag = BaselineHash.tagIpv4(salt, tunnelIp),
                asnHash = BaselineHash.hashAsn(salt, tunnelAsn),
                asnTag = BaselineHash.tagAsn(salt, tunnelAsn)
            )
        )

        val nodataTrue = LeakVerdict.evaluateTunnelIp(
            baseline = snap,
            currentNetworkHasGlobalIpv6 = false,
            observedV4 = okV4,
            observedV6 = emptyList(),
            dnsAaaaNodata = true
        )
        assertEquals(CheckStatus.PASS, nodataTrue.status)
        assertTrue(nodataTrue.subChecks.any { it.name == "Зарубежный IPv6" && it.status == CheckStatus.SKIP })
        assertTrue(nodataTrue.subChecks.any { it.name == "DNS AAAA (UseIPv4)" && it.status == CheckStatus.PASS })

        val nodataFalse = LeakVerdict.evaluateTunnelIp(
            baseline = snap,
            currentNetworkHasGlobalIpv6 = true,
            observedV4 = okV4,
            observedV6 = emptyList(),
            dnsAaaaNodata = false
        )
        assertEquals(CheckStatus.PASS, nodataFalse.status)
        assertTrue(nodataFalse.subChecks.any { it.name == "Зарубежный IPv6" && it.status == CheckStatus.PASS })
        assertTrue(nodataFalse.subChecks.any { it.name == "DNS AAAA (UseIPv4)" && it.status == CheckStatus.WARN })

        // Simultaneous IPv4 and IPv6 leak produces combined headline
        val leakedV4 = listOf(
            IpObservation(
                source = "api.ip.sb",
                success = true,
                ipHash = BaselineHash.hashIpv4(salt, homeIp),
                ipTag = BaselineHash.tagIpv4(salt, homeIp),
                asnHash = BaselineHash.hashAsn(salt, homeAsn),
                asnTag = BaselineHash.tagAsn(salt, homeAsn)
            )
        )
        val leakedV6 = listOf(
            IpObservation(
                source = "api6.ipify.org",
                success = true,
                ipHash = BaselineHash.saltedHash(salt, "ipv6", homeV6),
                ipTag = "ip6#1111",
                prefix64Hash = BaselineHash.hashIpv6Prefix64(salt, homeV6),
                prefix64Tag = BaselineHash.tagIpv6Prefix64(salt, homeV6)
            )
        )
        val bothLeaked = LeakVerdict.evaluateTunnelIp(snap, true, leakedV4, leakedV6, dnsAaaaNodata = null)
        assertEquals(CheckStatus.FAIL, bothLeaked.status)
        assertEquals("Утечка IPv4 и IPv6", bothLeaked.headline)
    }

    @Test
    fun dnsLeakPrivateDnsAllowsNonCloudflareAndEmptyResponsesFail() {
        val snap = baseline()
        val quad9Obs = ResolverObservation(
            source = "bash.ws",
            success = true,
            resolverIpHash = BaselineHash.hashDnsIp(salt, "9.9.9.9"),
            resolverIpTag = BaselineHash.tagDnsIp(salt, "9.9.9.9"),
            resolverAsn = "AS19281",
            resolverAsnHash = BaselineHash.hashAsn(salt, "AS19281"),
            resolverAsnTag = BaselineHash.tagAsn(salt, "AS19281")
        )

        val withPrivateDns = LeakVerdict.evaluateDnsLeak(
            baseline = snap,
            privateDnsActive = true,
            foreignSystemResolvers = listOf(quad9Obs),
            foreignRawUdp53Resolvers = emptyList(),
            foreignRawTcp53Resolvers = emptyList(),
            foreignDohOk = true,
            foreignDotOk = true,
            yandexDohBlocked = null,
            yandexDotBlocked = null,
            raw53AaaaNodata = true,
            foreignTxtOk = true
        )
        assertEquals(CheckStatus.PASS, withPrivateDns.status)

        val withoutPrivateDns = LeakVerdict.evaluateDnsLeak(
            baseline = snap,
            privateDnsActive = false,
            foreignSystemResolvers = listOf(quad9Obs),
            foreignRawUdp53Resolvers = emptyList(),
            foreignRawTcp53Resolvers = emptyList(),
            foreignDohOk = true,
            foreignDotOk = true,
            yandexDohBlocked = true,
            yandexDotBlocked = true,
            raw53AaaaNodata = true,
            foreignTxtOk = false
        )
        assertEquals(CheckStatus.FAIL, withoutPrivateDns.status)

        val noResponses = LeakVerdict.evaluateDnsLeak(
            baseline = snap,
            privateDnsActive = false,
            foreignSystemResolvers = listOf(ResolverObservation("s", false, null, null, null, null, null, "timeout")),
            foreignRawUdp53Resolvers = emptyList(),
            foreignRawTcp53Resolvers = emptyList(),
            foreignDohOk = true,
            foreignDotOk = true,
            yandexDohBlocked = true,
            yandexDotBlocked = true,
            raw53AaaaNodata = true
        )
        assertEquals(CheckStatus.FAIL, noResponses.status)
        assertTrue(noResponses.subChecks.any { it.name == "Доступность DNS" && it.status == CheckStatus.FAIL })
    }

    @Test
    fun ruRoutingSharedCdnPartialErrorWarnsAndAllPassPasses() {
        val snap = baseline()
        val ruDirect = listOf(
            IpObservation(
                source = "ip.mail.ru",
                success = true,
                ipHash = BaselineHash.hashIpv4(salt, homeIp),
                ipTag = BaselineHash.tagIpv4(salt, homeIp),
                asnHash = BaselineHash.hashAsn(salt, homeAsn),
                asnTag = BaselineHash.tagAsn(salt, homeAsn)
            )
        )
        val partialCdn = SharedCdnObservation(
            cdnIpTag = "ip4#cdn1",
            nonRuSniIpHash = BaselineHash.hashIpv4(salt, tunnelIp),
            nonRuSniIpTag = BaselineHash.tagIpv4(salt, tunnelIp),
            nonRuSniAsnHash = BaselineHash.hashAsn(salt, tunnelAsn),
            error = "RU SNI timeout"
        )
        val warnRes = LeakVerdict.evaluateRuRouting(
            baseline = snap,
            tunnelV4Hash = BaselineHash.hashIpv4(salt, tunnelIp),
            ruHttpsObservations = ruDirect,
            ruDnsAOk = true,
            ruDnsAaaaNodata = true,
            ruDnsTxtEmptyNoerror = true,
            sharedCdnResult = partialCdn
        )
        assertEquals(CheckStatus.WARN, warnRes.status)

        val fullCdn = SharedCdnObservation(
            cdnIpTag = "ip4#cdn1",
            nonRuSniIpHash = BaselineHash.hashIpv4(salt, tunnelIp),
            nonRuSniIpTag = BaselineHash.tagIpv4(salt, tunnelIp),
            nonRuSniAsnHash = BaselineHash.hashAsn(salt, tunnelAsn),
            rawIpAfterConflictIpHash = BaselineHash.hashIpv4(salt, tunnelIp),
            rawIpAfterConflictIpTag = BaselineHash.tagIpv4(salt, tunnelIp),
            rawIpAfterConflictAsnHash = BaselineHash.hashAsn(salt, tunnelAsn),
            ruSniIpHash = BaselineHash.hashIpv4(salt, homeIp),
            ruSniIpTag = BaselineHash.tagIpv4(salt, homeIp),
            ruSniAsnHash = BaselineHash.hashAsn(salt, homeAsn)
        )
        val passRes = LeakVerdict.evaluateRuRouting(
            baseline = snap,
            tunnelV4Hash = BaselineHash.hashIpv4(salt, tunnelIp),
            ruHttpsObservations = ruDirect,
            ruDnsAOk = true,
            ruDnsAaaaNodata = true,
            ruDnsTxtEmptyNoerror = true,
            sharedCdnResult = fullCdn
        )
        assertEquals(CheckStatus.PASS, passRes.status)
    }

    @Test
    fun udpWebRtcAllBlockedPassesAndIpv6StunLeakFails() {
        val snap = baseline()
        val blocked = LeakVerdict.evaluateUdpWebRtc(
            baseline = snap,
            stunResults = listOf(StunObservation("stun.example:3478", false, null, null, error = "timeout")),
            quicForeignReachableOrBlocked = QuicProbeObservation("foreign", false, error = "timeout"),
            quicRuResult = QuicProbeObservation("ru", true, rttMs = 18L)
        )
        assertEquals(CheckStatus.PASS, blocked.status)
        assertEquals("Весь UDP/STUN заблокирован, утечек нет", blocked.headline)

        val v6Leak = LeakVerdict.evaluateUdpWebRtc(
            baseline = snap,
            stunResults = listOf(
                StunObservation(
                    server = "stun6.example:3478",
                    success = true,
                    mappedIpHash = BaselineHash.saltedHash(salt, "ipv6", homeV6),
                    mappedIpTag = "ip6#home",
                    mappedPrefix64Hash = BaselineHash.hashIpv6Prefix64(salt, homeV6),
                    isIpv6 = true
                )
            ),
            quicForeignReachableOrBlocked = null,
            quicRuResult = null
        )
        assertEquals(CheckStatus.FAIL, v6Leak.status)
    }

    @Test
    fun leakWindowsZeroProbesFailsAndStrictKillSwitchTogglesAbsentLeak() {
        val zero = LeakVerdict.evaluateLeakWindows(
            WindowSummary(
                durationMs = 10_000L,
                totalProbes = 0,
                httpsProbes = 0,
                dnsProbes = 0,
                udpProbes = 0,
                blockedCount = 0,
                errorCount = 0,
                activeVpnLeaks = emptyList(),
                vpnAbsentLeaks = emptyList(),
                vpnAbsentDurationMs = 0L,
                transitionsObserved = emptyList()
            )
        )
        assertEquals(CheckStatus.FAIL, zero.status)

        val absentOnly = WindowSummary(
            durationMs = 10_000L,
            totalProbes = 20,
            httpsProbes = 10,
            dnsProbes = 5,
            udpProbes = 5,
            blockedCount = 0,
            errorCount = 0,
            activeVpnLeaks = emptyList(),
            vpnAbsentLeaks = listOf(WindowLeakFinding(1_765_000_000_000L, "HTTPS-IPv4", "direct", NetworkKind.WIFI, false)),
            vpnAbsentDurationMs = 400L,
            transitionsObserved = listOf("VPN OFF")
        )
        assertEquals(CheckStatus.PASS, LeakVerdict.evaluateLeakWindows(absentOnly, strictAndroidKillSwitch = false).status)
        assertEquals(CheckStatus.FAIL, LeakVerdict.evaluateLeakWindows(absentOnly, strictAndroidKillSwitch = true).status)
    }
}
