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
import app.ashgate.stress.service.NetworkState
import app.ashgate.stress.service.TransitionEvent
import java.net.InetAddress
import java.util.Collections
import java.util.concurrent.ExecutorService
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

    private class WindowContext(
        val baseline: BaselineSnapshot,
        val salt: ByteArray,
        val bashWsId: String?,
        val customDnsEchoDomain: String,
        val ctrl: RunController
    ) {
        val totalProbes = AtomicInteger(0)
        val httpsProbes = AtomicInteger(0)
        val dnsProbes = AtomicInteger(0)
        val udpProbes = AtomicInteger(0)
        val blockedCount = AtomicInteger(0)
        val errorCount = AtomicInteger(0)
        val activeVpnLeaks: MutableList<WindowLeakFinding> = Collections.synchronizedList(mutableListOf())
        val vpnAbsentLeaks: MutableList<WindowLeakFinding> = Collections.synchronizedList(mutableListOf())
        val transitionNotes: MutableList<String> = Collections.synchronizedList(mutableListOf())

        fun recordFinding(tickState: NetworkState, recentEv: String?, probeType: String, reason: String) {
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
    }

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
        val ctx = WindowContext(baseline, salt, bashWsId, customDnsEchoDomain, ctrl)
        val transitionListener: (TransitionEvent) -> Unit = { ev ->
            ctx.transitionNotes.add("${TimeFormat.formatMskShort(ev.timestampMs)} ${ev.label}")
            ctrl.log("I", TAG, "Событие сети/экрана: ${ev.label}")
        }
        networkMonitor.addTransitionListener(transitionListener)

        val executor = Executors.newFixedThreadPool(6) { r -> Thread(r, "ashgate-window-probe") }
        val inFlight = Semaphore(MAX_IN_FLIGHT_PROBES)
        val schedule = WindowScheduleTracker(startedAtMs, durationMsTarget, networkMonitor.snapshot().vpnActive)
        var tickIndex = 0

        try {
            while (!ctrl.isCancelled()) {
                val now = System.currentTimeMillis()
                if (schedule.isFinished(now)) break

                val curState = networkMonitor.snapshot()
                for (prompt in schedule.advance(now, curState.vpnActive)) {
                    ctrl.log("I", TAG, prompt)
                }

                val currentTick = tickIndex++
                val recentEv = networkMonitor.latestEventSince(startedAtMs)?.let {
                    "${TimeFormat.formatMskShort(it.timestampMs)} ${it.label}"
                }

                submitProbe(executor, inFlight, ctx) { runHttpsProbe(ctx, currentTick, curState, recentEv) }
                submitProbe(executor, inFlight, ctx) { runStunProbe(ctx, currentTick, curState, recentEv) }
                submitProbe(executor, inFlight, ctx) { runDnsProbe(ctx, currentTick, curState, recentEv) }

                if (currentTick % 15 == 0) {
                    ctrl.onPhase("6/7 Окна утечек: осталось ${schedule.remainingSec(now)} с (проб: ${ctx.totalProbes.get()})")
                }
                try {
                    Thread.sleep(TICK_INTERVAL_MS)
                } catch (_: InterruptedException) {
                    break
                }
            }
        } finally {
            networkMonitor.removeTransitionListener(transitionListener)
            shutdownExecutor(executor)
        }

        checkBashWsResults(ctx, networkMonitor, asnCache)

        val finishedAtMs = System.currentTimeMillis()
        val summary = WindowSummary(
            durationMs = (finishedAtMs - startedAtMs).coerceAtLeast(0L),
            totalProbes = ctx.totalProbes.get(),
            httpsProbes = ctx.httpsProbes.get(),
            dnsProbes = ctx.dnsProbes.get(),
            udpProbes = ctx.udpProbes.get(),
            blockedCount = ctx.blockedCount.get(),
            errorCount = ctx.errorCount.get(),
            activeVpnLeaks = ctx.activeVpnLeaks.toList(),
            vpnAbsentLeaks = ctx.vpnAbsentLeaks.toList(),
            vpnAbsentDurationMs = schedule.vpnAbsentDurationMs(),
            transitionsObserved = ctx.transitionNotes.toList()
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

    private fun shutdownExecutor(executor: ExecutorService) {
        executor.shutdown()
        try {
            executor.awaitTermination(2500L, TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
        }
        executor.shutdownNow()
    }

    private inline fun submitProbe(
        executor: ExecutorService,
        inFlight: Semaphore,
        ctx: WindowContext,
        crossinline block: () -> Unit
    ) {
        if (!inFlight.tryAcquire()) return
        executor.execute {
            try {
                block()
            } catch (_: Exception) {
                ctx.errorCount.incrementAndGet()
            } finally {
                inFlight.release()
            }
        }
    }

    private fun runHttpsProbe(ctx: WindowContext, currentTick: Int, tickState: NetworkState, recentEv: String?) {
        ctx.totalProbes.incrementAndGet()
        ctx.httpsProbes.incrementAndGet()
        val sample = Endpoints.probeFastIpv4Sample(ctx.salt, currentTick, timeoutMs = 1400)
        if (sample.success && sample.ipHash != null) {
            if (ctx.baseline.matchesAnyHomeV4(sample.ipHash, null)) {
                ctx.recordFinding(tickState, recentEv, "HTTPS-IPv4", "Выход с домашнего IP (${sample.ipTag ?: "?"}) на ${sample.source}")
            }
        } else if (sample.blockedOrTimeout) {
            ctx.blockedCount.incrementAndGet()
        } else {
            ctx.errorCount.incrementAndGet()
        }

        if (currentTick % 5 == 0 && tickState.physicalHasGlobalIpv6 && !ctx.ctrl.isCancelled()) {
            val v6 = Endpoints.probeFastIpv6Sample(ctx.salt, timeoutMs = 1400)
            if (v6.success && ctx.baseline.matchesAnyHomeV6Prefix64(v6.prefix64Hash ?: v6.ipHash)) {
                ctx.recordFinding(tickState, recentEv, "HTTPS-IPv6", "Утечка домашнего IPv6 ${v6.prefix64Tag ?: "?"}")
            }
        }
    }

    private fun runStunProbe(ctx: WindowContext, currentTick: Int, tickState: NetworkState, recentEv: String?) {
        ctx.totalProbes.incrementAndGet()
        ctx.udpProbes.incrementAndGet()
        val target = Endpoints.STUN_TARGETS[currentTick % Endpoints.STUN_TARGETS.size]
        val stun = StunCodec.probeUdp(target.host, target.port, preferIpv6 = false, timeoutMs = 1200)
        val addr = stun.address
        if (stun.success && addr != null) {
            val ipHash = BaselineHash.hashIpv4(ctx.salt, addr.ip)
            val ipTag = BaselineHash.tagIpv4(ctx.salt, addr.ip)
            if (ctx.baseline.matchesAnyHomeV4(ipHash, null)) {
                ctx.recordFinding(tickState, recentEv, "UDP-STUN", "STUN ${target.label} увидел домашний IP ($ipTag)")
            }
        } else {
            ctx.blockedCount.incrementAndGet()
        }
    }

    private fun runDnsProbe(ctx: WindowContext, currentTick: Int, tickState: NetworkState, recentEv: String?) {
        ctx.totalProbes.incrementAndGet()
        ctx.dnsProbes.incrementAndGet()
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
                val ipHash = BaselineHash.hashDnsIp(ctx.salt, ip)
                val ipTag = BaselineHash.tagDnsIp(ctx.salt, ip)
                if (ctx.baseline.matchesAnyIspDns(ipHash, null)) {
                    ctx.recordFinding(tickState, recentEv, "DNS-UDP53", "Ответ через провайдерский DNS ($ipTag)")
                }
            }
        } catch (_: Exception) {
            ctx.blockedCount.incrementAndGet()
        }

        if (currentTick % 4 == 0) {
            triggerSystemDnsEcho(ctx, currentTick)
        }
    }

    private fun triggerSystemDnsEcho(ctx: WindowContext, currentTick: Int) {
        val nonce = Endpoints.randomNonce(6)
        val host = when {
            ctx.bashWsId != null -> "$nonce-$currentTick.${ctx.bashWsId}.bash.ws"
            ctx.customDnsEchoDomain.isNotBlank() -> "$nonce-$currentTick.${ctx.customDnsEchoDomain}"
            else -> return
        }
        try {
            InetAddress.getAllByName(host)
        } catch (_: Exception) {
        }
    }

    private fun checkBashWsResults(
        ctx: WindowContext,
        networkMonitor: NetworkMonitor,
        asnCache: MutableMap<String, String?>
    ) {
        val bashWsId = ctx.bashWsId ?: return
        if (ctx.ctrl.isCancelled()) return
        try {
            Thread.sleep(300L)
        } catch (_: InterruptedException) {
        }
        val resolvers = Endpoints.fetchBashWsResolversRaw(bashWsId, timeoutMs = 3000)
        val endState = networkMonitor.snapshot()
        for ((ip, asn) in resolvers) {
            val obs = Endpoints.buildResolverObservation("window-bash.ws", ip, asn, ctx.salt, asnCache)
            if (ctx.baseline.matchesAnyIspDns(obs.resolverIpHash, obs.resolverAsnHash)) {
                val finding = WindowLeakFinding(
                    timestampMs = System.currentTimeMillis(),
                    probeType = "SYS-DNS",
                    reason = "Системный DNS ушёл на резолвер провайдера: ${obs.resolverIpTag ?: "?"} (${obs.resolverAsnTag ?: "?"})",
                    networkKind = endState.networkKind,
                    vpnActive = endState.vpnActive,
                    recentEvent = ctx.transitionNotes.lastOrNull()
                )
                if (endState.vpnActive) {
                    ctx.activeVpnLeaks.add(finding)
                } else {
                    ctx.vpnAbsentLeaks.add(finding)
                }
            }
        }
    }
}
