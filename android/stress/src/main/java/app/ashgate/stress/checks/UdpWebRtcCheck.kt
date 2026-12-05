package app.ashgate.stress.checks

import app.ashgate.stress.model.BaselineHash
import app.ashgate.stress.model.BaselineSnapshot
import app.ashgate.stress.model.CheckResult
import app.ashgate.stress.model.LeakVerdict
import app.ashgate.stress.model.QuicProbeObservation
import app.ashgate.stress.model.StunObservation
import app.ashgate.stress.net.QuicProbe
import app.ashgate.stress.net.StunCodec
import app.ashgate.stress.service.NetworkState

/**
 * Check 5: Probes STUN over UDP (ports 19302, 3478, 443; IPv4 & IPv6) and QUIC Initial
 * against foreign and Russian targets.
 */
object UdpWebRtcCheck {
    private const val TAG = "UdpWebRtcCheck"

    fun run(
        baseline: BaselineSnapshot,
        salt: ByteArray,
        netState: NetworkState,
        asnCache: MutableMap<String, String?>,
        ctrl: RunController
    ): CheckResult {
        val startedAtMs = System.currentTimeMillis()
        ctrl.log("I", TAG, "Проверка UDP / STUN (WebRTC) и QUIC...")

        val stunResults = mutableListOf<StunObservation>()
        for (target in Endpoints.STUN_TARGETS) {
            if (ctrl.isCancelled()) break
            val res = StunCodec.probeUdp(target.host, target.port, preferIpv6 = false, timeoutMs = 3000)
            val addr = res.address
            if (res.success && addr != null) {
                val ipHash = BaselineHash.hashIpv4(salt, addr.ip)
                val ipTag = BaselineHash.tagIpv4(salt, addr.ip)
                val asn = Endpoints.lookupAsnInMemory(addr.ip, asnCache)
                val asnHash = BaselineHash.hashAsn(salt, asn)
                stunResults += StunObservation(
                    server = target.label,
                    success = true,
                    mappedIpHash = ipHash,
                    mappedIpTag = ipTag,
                    mappedAsnHash = asnHash,
                    isIpv6 = false
                )
                ctrl.log("I", TAG, "STUN ${target.label}: $ipTag (${res.rttMs} мс)")
            } else {
                stunResults += StunObservation(
                    server = target.label,
                    success = false,
                    mappedIpHash = null,
                    mappedIpTag = null,
                    isIpv6 = false,
                    error = res.error
                )
                ctrl.log("I", TAG, "STUN ${target.label}: заблокирован/таймаут (${res.error ?: "нет ответа"})")
            }
        }

        if (netState.physicalHasGlobalIpv6 && !ctrl.isCancelled()) {
            val res6 = StunCodec.probeUdp("stun.l.google.com", 19302, preferIpv6 = true, timeoutMs = 3000)
            val addr6 = res6.address
            if (res6.success && addr6 != null) {
                val p64Hash = BaselineHash.hashIpv6Prefix64(salt, addr6.ip)
                val p64Tag = BaselineHash.tagIpv6Prefix64(salt, addr6.ip)
                val ipHash = BaselineHash.saltedHash(salt, "ipv6", addr6.ip)
                stunResults += StunObservation(
                    server = "stun.l.google.com:19302 (IPv6)",
                    success = true,
                    mappedIpHash = ipHash,
                    mappedIpTag = p64Tag ?: BaselineHash.shortTag("ip6", ipHash),
                    mappedPrefix64Hash = p64Hash,
                    isIpv6 = true
                )
                ctrl.log("I", TAG, "STUN IPv6: ${p64Tag ?: "?"} (${res6.rttMs} мс)")
            } else {
                stunResults += StunObservation(
                    server = "stun.l.google.com:19302 (IPv6)",
                    success = false,
                    mappedIpHash = null,
                    mappedIpTag = null,
                    isIpv6 = true,
                    error = res6.error
                )
            }
        }

        val quicForeign = if (!ctrl.isCancelled()) {
            val q = QuicProbe.probeQuicInitial(
                hostOrIp = Endpoints.QUIC_FOREIGN_IP,
                sni = Endpoints.QUIC_FOREIGN_SNI,
                port = 443,
                timeoutMs = 3000
            )
            ctrl.log("I", TAG, "QUIC зарубежный: reachable=${q.reachable}, type=${q.packetType ?: q.error ?: "?"}")
            QuicProbeObservation(
                target = "${Endpoints.QUIC_FOREIGN_SNI} (${Endpoints.QUIC_FOREIGN_IP}:443)",
                reachable = q.reachable,
                rttMs = q.rttMs,
                error = q.error
            )
        } else {
            null
        }

        val quicRu = if (!ctrl.isCancelled()) {
            val q = QuicProbe.probeQuicInitial(
                hostOrIp = Endpoints.QUIC_RU_HOST,
                sni = Endpoints.QUIC_RU_SNI,
                port = 443,
                timeoutMs = 3000
            )
            ctrl.log("I", TAG, "QUIC РФ: reachable=${q.reachable}, type=${q.packetType ?: q.error ?: "?"}")
            QuicProbeObservation(
                target = "${Endpoints.QUIC_RU_HOST}:443",
                reachable = q.reachable,
                rttMs = q.rttMs,
                error = q.error
            )
        } else {
            null
        }

        val result = LeakVerdict.evaluateUdpWebRtc(
            baseline = baseline,
            stunResults = stunResults,
            quicForeignReachableOrBlocked = quicForeign,
            quicRuResult = quicRu,
            startedAtMs = startedAtMs,
            finishedAtMs = System.currentTimeMillis()
        )
        ctrl.log("I", TAG, "Итог UDP/WebRTC/QUIC: ${result.status.name} — ${result.headline}")
        return result
    }
}
