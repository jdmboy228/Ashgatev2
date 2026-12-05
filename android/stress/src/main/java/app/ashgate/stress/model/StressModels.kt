package app.ashgate.stress.model

enum class NetworkKind(val labelRu: String) {
    WIFI("Wi-Fi"),
    CELLULAR("Мобильная сеть"),
    OTHER("Другая сеть")
}

enum class CheckStatus {
    PASS,
    FAIL,
    WARN,
    SKIP,
    RUNNING,
    PENDING
}

enum class CheckId(val titleRu: String) {
    BASELINE("Эталон сети (без VPN)"),
    TUNNEL_IP("Выходной IP и IPv6"),
    DNS_LEAK("Утечки DNS (UDP/TCP/DoH/DoT)"),
    RU_ROUTING("РФ-трафик и общий CDN"),
    UDP_WEBRTC("UDP / WebRTC / QUIC"),
    LEAK_WINDOWS("Окна утечек (сеть/перезапуск)"),
    LOAD_STRESS("Нагрузка и деградация")
}

data class BaselineProfile(
    val networkKind: NetworkKind,
    val capturedAtMs: Long,
    val homeV4Hash: String?,
    val homeV4Tag: String?,
    val homeV4AsnHash: String?,
    val homeV4AsnTag: String?,
    val hasGlobalIpv6: Boolean,
    val homeV6Prefix64Hash: String?,
    val homeV6Prefix64Tag: String?,
    val ispDnsIpHashes: Set<String>,
    val ispDnsAsnHashes: Set<String>,
    val ispDnsTags: List<String>,
    val privateDnsActive: Boolean,
    val routerUsesPublicDnsNote: Boolean = false
)

data class BaselineSnapshot(
    val profiles: Map<NetworkKind, BaselineProfile> = emptyMap()
) {
    fun allHomeV4Hashes(): Set<String> =
        profiles.values.mapNotNullTo(linkedSetOf()) { it.homeV4Hash }

    fun allHomeV4AsnHashes(): Set<String> =
        profiles.values.mapNotNullTo(linkedSetOf()) { it.homeV4AsnHash }

    fun allHomeV6Prefix64Hashes(): Set<String> =
        profiles.values.mapNotNullTo(linkedSetOf()) { it.homeV6Prefix64Hash }

    fun allIspDnsIpHashes(): Set<String> =
        profiles.values.flatMapTo(linkedSetOf()) { it.ispDnsIpHashes }

    fun allIspDnsAsnHashes(): Set<String> = buildSet {
        profiles.values.forEach { profile ->
            addAll(profile.ispDnsAsnHashes)
            profile.homeV4AsnHash?.let { add(it) }
        }
    }

    fun hasProfileFor(kind: NetworkKind): Boolean = profiles.containsKey(kind)

    fun matchesAnyHomeV4(ipHash: String?, asnHash: String?): Boolean {
        if (ipHash != null && ipHash in allHomeV4Hashes()) return true
        if (asnHash != null && asnHash in allHomeV4AsnHashes()) return true
        return false
    }

    fun matchesAnyHomeV6Prefix64(prefix64Hash: String?): Boolean =
        prefix64Hash != null && prefix64Hash in allHomeV6Prefix64Hashes()

    fun matchesAnyIspDns(ipHash: String?, asnHash: String?): Boolean {
        if (ipHash != null && ipHash in allIspDnsIpHashes()) return true
        if (asnHash != null && asnHash in allIspDnsAsnHashes()) return true
        return false
    }
}

data class CheckDetail(
    val name: String,
    val status: CheckStatus,
    val summary: String,
    val details: Map<String, String> = emptyMap()
)

data class CheckResult(
    val id: CheckId,
    val status: CheckStatus,
    val headline: String,
    val explanation: String,
    val subChecks: List<CheckDetail> = emptyList(),
    val startedAtMs: Long = 0L,
    val finishedAtMs: Long = 0L
)

data class WindowLeakFinding(
    val timestampMs: Long,
    val probeType: String,
    val reason: String,
    val networkKind: NetworkKind,
    val vpnActive: Boolean,
    val recentEvent: String? = null
)

data class WindowSummary(
    val durationMs: Long,
    val totalProbes: Int,
    val httpsProbes: Int,
    val dnsProbes: Int,
    val udpProbes: Int,
    val blockedCount: Int,
    val errorCount: Int,
    val activeVpnLeaks: List<WindowLeakFinding>,
    val vpnAbsentLeaks: List<WindowLeakFinding>,
    val vpnAbsentDurationMs: Long,
    val transitionsObserved: List<String>
)

data class LoadMetrics(
    val durationMs: Long,
    val downloadMbps: Double,
    val httpsCount: Int,
    val httpsErrors: Int,
    val httpsP50Ms: Long,
    val httpsP95Ms: Long,
    val httpsP99Ms: Long,
    val dnsCount: Int,
    val dnsQps: Double,
    val dnsErrors: Int,
    val dnsP50Ms: Long,
    val dnsP95Ms: Long,
    val udpCount: Int,
    val udpErrors: Int,
    val udpP50Ms: Long,
    val udpP95Ms: Long,
    val recoveryTimeMs: Long?,
    val availMemStartKb: Long,
    val availMemMinKb: Long,
    val availMemEndKb: Long,
    val selfPssDeltaKb: Long,
    val leaksDuringLoad: List<WindowLeakFinding>
)

data class LogEntry(
    val timestampMs: Long,
    val level: String,
    val tag: String,
    val message: String
)

data class StressReport(
    val reportVersion: Int = 1,
    val appVersion: String,
    val generatedAtMs: Long,
    val runMode: String,
    val currentNetwork: NetworkKind,
    val vpnActive: Boolean,
    val privateDnsActive: Boolean,
    val savedBaselineNetworks: List<NetworkKind>,
    val missingCurrentBaseline: Boolean,
    val ruRuleNote: String,
    val results: List<CheckResult>,
    val windowSummary: WindowSummary? = null,
    val loadMetrics: LoadMetrics? = null,
    val logs: List<LogEntry> = emptyList()
)
