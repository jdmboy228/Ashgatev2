package app.ashgate.stress.model

/**
 * Pure deterministic evaluators facade for all 7 Ashgate Stress checks.
 * Zero `android.*` dependencies so every verdict rule is directly unit-tested on JVM.
 */
object LeakVerdict {

    fun evaluateBaseline(
        baseline: BaselineSnapshot,
        currentNetwork: NetworkKind,
        vpnActive: Boolean,
        startedAtMs: Long = 0L,
        finishedAtMs: Long = 0L
    ): CheckResult = NetworkVerdicts.evaluateBaseline(
        baseline = baseline,
        currentNetwork = currentNetwork,
        vpnActive = vpnActive,
        startedAtMs = startedAtMs,
        finishedAtMs = finishedAtMs
    )

    fun evaluateTunnelIp(
        baseline: BaselineSnapshot,
        currentNetworkHasGlobalIpv6: Boolean,
        observedV4: List<IpObservation>,
        observedV6: List<IpObservation>,
        dnsAaaaNodata: Boolean? = null,
        startedAtMs: Long = 0L,
        finishedAtMs: Long = 0L
    ): CheckResult = NetworkVerdicts.evaluateTunnelIp(
        baseline = baseline,
        currentNetworkHasGlobalIpv6 = currentNetworkHasGlobalIpv6,
        observedV4 = observedV4,
        observedV6 = observedV6,
        dnsAaaaNodata = dnsAaaaNodata,
        startedAtMs = startedAtMs,
        finishedAtMs = finishedAtMs
    )

    fun evaluateDnsLeak(
        baseline: BaselineSnapshot,
        privateDnsActive: Boolean,
        foreignSystemResolvers: List<ResolverObservation>,
        foreignRawUdp53Resolvers: List<ResolverObservation>,
        foreignRawTcp53Resolvers: List<ResolverObservation>,
        foreignDohOk: Boolean,
        foreignDotOk: Boolean,
        yandexDohBlocked: Boolean?,
        yandexDotBlocked: Boolean?,
        raw53AaaaNodata: Boolean?,
        foreignTxtOk: Boolean? = null,
        startedAtMs: Long = 0L,
        finishedAtMs: Long = 0L
    ): CheckResult = DnsAndRuVerdicts.evaluateDnsLeak(
        baseline = baseline,
        privateDnsActive = privateDnsActive,
        foreignSystemResolvers = foreignSystemResolvers,
        foreignRawUdp53Resolvers = foreignRawUdp53Resolvers,
        foreignRawTcp53Resolvers = foreignRawTcp53Resolvers,
        foreignDohOk = foreignDohOk,
        foreignDotOk = foreignDotOk,
        yandexDohBlocked = yandexDohBlocked,
        yandexDotBlocked = yandexDotBlocked,
        raw53AaaaNodata = raw53AaaaNodata,
        foreignTxtOk = foreignTxtOk,
        startedAtMs = startedAtMs,
        finishedAtMs = finishedAtMs
    )

    fun evaluateRuRouting(
        baseline: BaselineSnapshot,
        tunnelV4Hash: String?,
        ruHttpsObservations: List<IpObservation>,
        ruDnsAOk: Boolean,
        ruDnsAaaaNodata: Boolean,
        ruDnsTxtEmptyNoerror: Boolean,
        sharedCdnResult: SharedCdnObservation?,
        startedAtMs: Long = 0L,
        finishedAtMs: Long = 0L
    ): CheckResult = DnsAndRuVerdicts.evaluateRuRouting(
        baseline = baseline,
        tunnelV4Hash = tunnelV4Hash,
        ruHttpsObservations = ruHttpsObservations,
        ruDnsAOk = ruDnsAOk,
        ruDnsAaaaNodata = ruDnsAaaaNodata,
        ruDnsTxtEmptyNoerror = ruDnsTxtEmptyNoerror,
        sharedCdnResult = sharedCdnResult,
        startedAtMs = startedAtMs,
        finishedAtMs = finishedAtMs
    )

    fun evaluateUdpWebRtc(
        baseline: BaselineSnapshot,
        stunResults: List<StunObservation>,
        quicForeignReachableOrBlocked: QuicProbeObservation?,
        quicRuResult: QuicProbeObservation?,
        startedAtMs: Long = 0L,
        finishedAtMs: Long = 0L
    ): CheckResult = NetworkVerdicts.evaluateUdpWebRtc(
        baseline = baseline,
        stunResults = stunResults,
        quicForeignReachableOrBlocked = quicForeignReachableOrBlocked,
        quicRuResult = quicRuResult,
        startedAtMs = startedAtMs,
        finishedAtMs = finishedAtMs
    )

    fun evaluateLeakWindows(
        summary: WindowSummary,
        strictAndroidKillSwitch: Boolean = false,
        startedAtMs: Long = 0L,
        finishedAtMs: Long = 0L
    ): CheckResult = WindowAndLoadVerdicts.evaluateLeakWindows(
        summary = summary,
        strictAndroidKillSwitch = strictAndroidKillSwitch,
        startedAtMs = startedAtMs,
        finishedAtMs = finishedAtMs
    )

    fun evaluateLoadStress(
        metrics: LoadMetrics,
        startedAtMs: Long = 0L,
        finishedAtMs: Long = 0L
    ): CheckResult = WindowAndLoadVerdicts.evaluateLoadStress(
        metrics = metrics,
        startedAtMs = startedAtMs,
        finishedAtMs = finishedAtMs
    )
}
