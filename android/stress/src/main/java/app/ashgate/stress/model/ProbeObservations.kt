package app.ashgate.stress.model

data class IpObservation(
    val source: String,
    val success: Boolean,
    val ipHash: String?,
    val ipTag: String?,
    val asnHash: String? = null,
    val asnTag: String? = null,
    val prefix64Hash: String? = null,
    val prefix64Tag: String? = null,
    val error: String? = null
)

data class ResolverObservation(
    val source: String,
    val success: Boolean,
    val resolverIpHash: String?,
    val resolverIpTag: String?,
    val resolverAsn: String?,
    val resolverAsnHash: String?,
    val resolverAsnTag: String?,
    val error: String? = null
)

data class SharedCdnObservation(
    val cdnIpTag: String? = null,
    val nonRuSniIpHash: String? = null,
    val nonRuSniIpTag: String? = null,
    val nonRuSniAsnHash: String? = null,
    val rawIpAfterConflictIpHash: String? = null,
    val rawIpAfterConflictIpTag: String? = null,
    val rawIpAfterConflictAsnHash: String? = null,
    val ruSniIpHash: String? = null,
    val ruSniIpTag: String? = null,
    val ruSniAsnHash: String? = null,
    val error: String? = null
)

data class StunObservation(
    val server: String,
    val success: Boolean,
    val mappedIpHash: String?,
    val mappedIpTag: String?,
    val mappedAsnHash: String? = null,
    val mappedPrefix64Hash: String? = null,
    val isIpv6: Boolean = false,
    val error: String? = null
)

data class QuicProbeObservation(
    val target: String,
    val reachable: Boolean,
    val rttMs: Long? = null,
    val error: String? = null
)
