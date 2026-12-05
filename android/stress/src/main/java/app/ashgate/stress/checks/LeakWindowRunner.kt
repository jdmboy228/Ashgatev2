package app.ashgate.stress.checks

import app.ashgate.stress.model.BaselineHash
import app.ashgate.stress.model.BaselineSnapshot
import app.ashgate.stress.model.CheckResult
import app.ashgate.stress.model.LeakVerdict
import app.ashgate.stress.model.TimeFormat
import app.ashgate.stress.model.WindowLeakFinding
import app.ashgate.stress.model.WindowSummary
import app.ashgate.stress.net.DnsWireCodec
import app.ashgate.stress.net.StunCodec
import app.ashgate.stress.service.NetworkMonitor
import app.ashgate.stress.service.TransitionEvent
import java.net.InetAddress
import java.util.Collections
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * Check 6: Runs a 200 ms 3-way leak sentinel (HTTPS + UDP STUN + DNS) over a configurable window
 * while guiding the user through network switches, airplane mode, screen-off, and Ashgate restarts.
 */
object LeakWindowRunner {
    private const val TAG = "LeakWindowRunner"
    private const val TICK_INTERVAL_MS = 200L
    private const val MAX_IN_FLIGHT_PROBES = 18

    data class Output(
        val result: CheckResult,
        val summary: WindowSummary
    )

    fun run(
        baseline: BaselineSnapshot,
        salt: ByteArray,
        networkMonitor: NetworkMonitor,
        customDnsEchoDomain: String,
        windowDurationSec: Int,
        strictKillSwitch: Boolean,
        asnCache: MutableMap<String, String?>,
        ctrl: RunController
    ): Output {
        val durationMsTarget = windowDurationSec.coerceIn(10, 300) * 1000L
        val startedAtMs = System.currentTimeMillis()

        ctrl.log(
            "I",
            TAG,
            "Старт мониторинга окон утечек на ${durationMsTarget / 1000L} с (каждые 200 мс: HTTPS + STUN + DNS)..."
        )

        val bashWsId = Endpoints.fetchBashWsTestId(timeoutMs = 2500)
        val totalProbes = AtomicInteger(0)
        val httpsProbes = AtomicInteger(0)
        val dnsProbes = AtomicInteger(0)
        val udpProbes = AtomicInteger(0)
        val blockedCount = AtomicInteger(0)
        val errorCount = AtomicInteger(0)

        val activeVpnLeaks = Collections.synchronizedList(mutableListOf<WindowLeakFinding>())
        val vpnAbsentLeaks = Collections.synchronizedList(mutableListOf<WindowLeakFinding>())
        val transitionNotes = Collections.synchronizedList(mutableListOf<String>())

        val transitionListener: (TransitionEvent) -> Unit = { ev ->
            val line = "${TimeFormat.formatMskShort(ev.timestampMs)} ${ev.label}"
            transitionNotes.add(line)
            ctrl.log("I", TAG, "Событие сети/экрана: ${ev.label}")
        }
        networkMonitor.addTransitionListener(transitionListener)

        val executor = Executors.newFixedThreadPool(6) { r ->
            Thread(r, "ashgate-window-probe")
        }
        val inFlight = Semaphore(MAX_IN_FLIGHT_PROBES)

        var vpnAbsentDurationMs = 0L
        var lastTickAtMs = startedAtMs
        var lastState = networkMonitor.snapshot()
        var tickIndex = 0

        val prompt1At = startedAtMs + 1_000L
        val prompt2At = startedAtMs + (durationMsTarget * 25L) / 100L
        val prompt3At = startedAtMs + (durationMsTarget * 50L) / 100L
        val prompt4At = startedAtMs + (durationMsTarget * 75L) / 100L
        var p1 = false
        var p2 = false
        var p3 = false
        var p4 = false

        try {
            while (!ctrl.isCancelled()) {
                val now = System.currentTimeMillis()
                val elapsed = now - startedAtMs
                if (elapsed >= durationMsTarget) break

                val curState = networkMonitor.snapshot()
                val delta = (now - lastTickAtMs).coerceAtLeast(0L)
                if (!lastState.vpnActive || !curState.vpnActive) {
                    vpnAbsentDurationMs += delta
                }
                lastState = curState
                lastTickAtMs = now

                if (!p1 && now >= prompt1At) {
                    p1 = true
                    ctrl.log("I", TAG, ">> Действие: Переключите Wi-Fi ↔ мобильную сеть")
                }
                if (!p2 && now >= prompt2At) {
                    p2 = true
                    ctrl.log("I", TAG, ">> Действие: Включите/выключите режим полёта")
                }
                if (!p3 && now >= prompt3At) {
                    p3 = true
                    ctrl.log("I", TAG, ">> Действие: Сверните приложение / выключите экран")
                }
                if (!p4 && now >= prompt4At) {
                    p4 = true
                    ctrl.log("I", TAG, ">> Действие: Перезапустите Ashgate")
                }

                val currentTick = tickIndex++
                val tickState = curState
                val recentEv = networkMonitor.latestEventSince(startedAtMs)?.let {
                    "${TimeFormat.formatMskShort(it.timestampMs)} ${it.label}"
                }

                fun recordFinding(probeType: String, reason: String) {
                    val finding = WindowLeakFinding(
                        timestampMs = System.currentTimeMillis(),
                        probeType = probeType,
                        reason = reason,
                        networkKind = tickState.networkKind,
                        vpnActive = tickState.vpnActive,
                        recentEvent = recentEv
                    )
                    if (tickState.vpnActive) {
                        activeVpnLeaks.add(finding)
                        ctrl.log("E", TAG, "УТЕЧКА (VPN=ON) [$probeType]: $reason")
                    } else {
                        vpnAbsentLeaks.add(finding)
                        ctrl.log("W", TAG, "Проход без VPN [$probeType]: $reason")
                    }
                }

                // 1. HTTPS probe
                if (inFlight.tryAcquire()) {
                    executor.execute {
                        try {
                            totalProbes.incrementAndGet()
                            httpsProbes.incrementAndGet()
                            val sample = Endpoints.probeFastIpv4Sample(salt, currentTick, timeoutMs = 1400)
                            if (sample.success && sample.ipHash != null) {
                                if (baseline.matchesAnyHomeV4(sample.ipHash, null)) {
                                    recordFinding("HTTPS-IPv4", "Выход с домашнего IP (${sample.ipTag ?: "?"}) на ${sample.source}")
                                }
                            } else if (sample.blockedOrTimeout) {
                                blockedCount.incrementAndGet()
                            } else {
                                errorCount.incrementAndGet()
                            }

                            if (currentTick % 5 == 0 && tickState.physicalHasGlobalIpv6 && !ctrl.isCancelled()) {
                                val v6 = Endpoints.probeFastIpv6Sample(salt, timeoutMs = 1400)
                                if (v6.success && baseline.matchesAnyHomeV6Prefix64(v6.prefix64Hash ?: v6.ipHash)) {
                                    recordFinding("HTTPS-IPv6", "Утечка домашнего IPv6 ${v6.prefix64Tag ?: "?"}")
                                }
                            }
                        } catch (_: Exception) {
                            errorCount.incrementAndGet()
                        } finally {
                            inFlight.release()
                        }
                    }
                }

                // 2. UDP STUN probe
                if (inFlight.tryAcquire()) {
                    executor.execute {
                        try {
                            totalProbes.incrementAndGet()
                            udpProbes.incrementAndGet()
                            val target = Endpoints.STUN_TARGETS[currentTick % Endpoints.STUN_TARGETS.size]
                            val stun = StunCodec.probeUdp(target.host, target.port, preferIpv6 = false, timeoutMs = 1200)
                            val addr = stun.address
                            if (stun.success && addr != null) {
                                val ipHash = BaselineHash.hashIpv4(salt, addr.ip)
                                val ipTag = BaselineHash.tagIpv4(salt, addr.ip)
                                if (baseline.matchesAnyHomeV4(ipHash, null)) {
                                    recordFinding("UDP-STUN", "STUN ${target.label} увидел домашний IP ($ipTag)")
                                }
                            } else {
                                blockedCount.incrementAndGet()
                            }
                        } catch (_: Exception) {
                            errorCount.incrementAndGet()
                        } finally {
                            inFlight.release()
                        }
                    }
                }

                // 3. DNS probe (raw :53 TXT echo + periodic system DNS trigger)
                if (inFlight.tryAcquire()) {
                    executor.execute {
                        try {
                            totalProbes.incrementAndGet()
                            dnsProbes.incrementAndGet()
                            val server = Endpoints.FOREIGN_RAW_DNS_SERVERS[currentTick % Endpoints.FOREIGN_RAW_DNS_SERVERS.size]
                            try {
                                val pkt = DnsWireCodec.queryUdp(
                                    serverIp = server,
                                    port = 53,
                                    domain = "o-o.myaddr.l.google.com",
                                    qType = DnsWireCodec.QTYPE_TXT,
                                    timeoutMs = 1200
                                )
                                val ip = Endpoints.parseTxtResolverEcho(pkt.txtRecords)
                                if (ip != null) {
                                    val ipHash = BaselineHash.hashDnsIp(salt, ip)
                                    val ipTag = BaselineHash.tagDnsIp(salt, ip)
                                    if (baseline.matchesAnyIspDns(ipHash, null)) {
                                        recordFinding("DNS-UDP53", "Ответ через провайдерский DNS ($ipTag)")
                                    }
                                }
                            } catch (_: Exception) {
                                blockedCount.incrementAndGet()
                            }

                            if (currentTick % 4 == 0) {
                                val nonce = Endpoints.randomNonce(6)
                                if (bashWsId != null) {
                                    try {
                                        InetAddress.getAllByName("$nonce-$currentTick.$bashWsId.bash.ws")
                                    } catch (_: Exception) {
                                    }
                                } else if (customDnsEchoDomain.isNotBlank()) {
                                    try {
                                        InetAddress.getAllByName("$nonce-$currentTick.$customDnsEchoDomain")
                                    } catch (_: Exception) {
                                    }
                                }
                            }
                        } catch (_: Exception) {
                            errorCount.incrementAndGet()
                        } finally {
                            inFlight.release()
                        }
                    }
                }

                val remainingSec = ((durationMsTarget - elapsed) / 1000L).coerceAtLeast(0L)
                if (currentTick % 15 == 0) {
                    ctrl.onPhase("6/7 Окна утечек: осталось ${remainingSec} с (проб: ${totalProbes.get()})")
                }

                try {
                    Thread.sleep(TICK_INTERVAL_MS)
                } catch (_: InterruptedException) {
                    break
                }
            }
        } finally {
            networkMonitor.removeTransitionListener(transitionListener)
            executor.shutdown()
            try {
                executor.awaitTermination(2500L, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
            }
            executor.shutdownNow()
        }

        // Check bash.ws results collected during the window for any System DNS leak
        if (bashWsId != null && !ctrl.isCancelled()) {
            try {
                Thread.sleep(300L)
            } catch (_: InterruptedException) {
            }
            val resolvers = Endpoints.fetchBashWsResolversRaw(bashWsId, timeoutMs = 3000)
            val endState = networkMonitor.snapshot()
            for ((ip, asn) in resolvers) {
                val obs = Endpoints.buildResolverObservation("window-bash.ws", ip, asn, salt, asnCache)
                if (baseline.matchesAnyIspDns(obs.resolverIpHash, obs.resolverAsnHash)) {
                    val finding = WindowLeakFinding(
                        timestampMs = System.currentTimeMillis(),
                        probeType = "SYS-DNS",
                        reason = "Системный DNS ушёл на резолвер провайдера: ${obs.resolverIpTag ?: "?"} (${obs.resolverAsnTag ?: "?"})",
                        networkKind = endState.networkKind,
                        vpnActive = endState.vpnActive,
                        recentEvent = transitionNotes.lastOrNull()
                    )
                    if (endState.vpnActive) {
                        activeVpnLeaks.add(finding)
                    } else {
                        vpnAbsentLeaks.add(finding)
                    }
                }
            }
        }

        val finishedAtMs = System.currentTimeMillis()
        val summary = WindowSummary(
            durationMs = (finishedAtMs - startedAtMs).coerceAtLeast(0L),
            totalProbes = totalProbes.get(),
            httpsProbes = httpsProbes.get(),
            dnsProbes = dnsProbes.get(),
            udpProbes = udpProbes.get(),
            blockedCount = blockedCount.get(),
            errorCount = errorCount.get(),
            activeVpnLeaks = activeVpnLeaks.toList(),
            vpnAbsentLeaks = vpnAbsentLeaks.toList(),
            vpnAbsentDurationMs = vpnAbsentDurationMs,
            transitionsObserved = transitionNotes.toList()
        )

        val result = LeakVerdict.evaluateLeakWindows(
            summary = summary,
            strictAndroidKillSwitch = strictKillSwitch,
            startedAtMs = startedAtMs,
            finishedAtMs = finishedAtMs
        )
        ctrl.log("I", TAG, "Итог окон утечек: ${result.status.name} — ${result.headline}")
        return Output(result = result, summary = summary)
    }
}
