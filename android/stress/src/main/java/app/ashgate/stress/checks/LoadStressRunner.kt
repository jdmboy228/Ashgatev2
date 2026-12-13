package app.ashgate.stress.checks

import android.app.ActivityManager
import android.content.Context
import android.os.Debug
import app.ashgate.stress.model.BaselineHash
import app.ashgate.stress.model.BaselineSnapshot
import app.ashgate.stress.model.CheckResult
import app.ashgate.stress.model.LeakVerdict
import app.ashgate.stress.model.LoadMetrics
import app.ashgate.stress.model.WindowLeakFinding
import app.ashgate.stress.net.DnsWireCodec
import app.ashgate.stress.net.HttpProbeClient
import app.ashgate.stress.net.MetricsMath
import app.ashgate.stress.net.QuicProbe
import app.ashgate.stress.net.StunCodec
import app.ashgate.stress.service.NetworkMonitor
import java.net.InetAddress
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Check 7: Runs a ~22 s high-load stress wave (12 parallel HTTPS workers + streaming download,
 * parallel UDP/QUIC workers, high-rate DNS burst, and a 200 ms leak sentinel) while recording
 * throughput, p50/p95/p99 latencies, recovery time, and system/process memory deltas.
 */
object LoadStressRunner {
    private const val TAG = "LoadStressRunner"
    private const val LOAD_DURATION_MS = 22_000L
    private const val HTTPS_WORKERS = 12
    private const val UDP_WORKERS = 4
    private const val DNS_WORKERS = 8

    data class Output(
        val result: CheckResult,
        val metrics: LoadMetrics
    )

    private class WaveState(
        val baseline: BaselineSnapshot,
        val salt: ByteArray,
        val networkMonitor: NetworkMonitor,
        val asnCache: MutableMap<String, String?>,
        val ctrl: RunController,
        val am: ActivityManager?,
        val deadlineMs: Long,
        val stopWave: AtomicBoolean,
        val availStartKb: Long,
        val pssStartKb: Long
    ) {
        val availMinKb = AtomicLong(availStartKb)
        val downloadedBytes = AtomicLong(0L)
        val httpsCount = AtomicInteger(0)
        val httpsErrors = AtomicInteger(0)
        val dnsCount = AtomicInteger(0)
        val dnsErrors = AtomicInteger(0)
        val udpCount = AtomicInteger(0)
        val udpErrors = AtomicInteger(0)
        val httpsLatencies: MutableList<Long> = Collections.synchronizedList(ArrayList(2048))
        val dnsLatencies: MutableList<Long> = Collections.synchronizedList(ArrayList(4096))
        val udpLatencies: MutableList<Long> = Collections.synchronizedList(ArrayList(1024))
        val leaksDuringLoad: MutableList<WindowLeakFinding> = Collections.synchronizedList(mutableListOf())
        val recovery = RecoveryTracker()

        fun shouldStop(): Boolean =
            stopWave.get() || ctrl.isCancelled() || System.currentTimeMillis() >= deadlineMs

        fun recordLeak(probeType: String, reason: String) {
            val st = networkMonitor.latestCached()
            leaksDuringLoad.add(
                WindowLeakFinding(
                    timestampMs = System.currentTimeMillis(),
                    probeType = probeType,
                    reason = reason,
                    networkKind = st.networkKind,
                    vpnActive = st.vpnActive
                )
            )
            ctrl.log("E", TAG, "УТЕЧКА ПОД НАГРУЗКОЙ [$probeType]: $reason")
        }
    }

    fun run(
        context: Context,
        baseline: BaselineSnapshot,
        salt: ByteArray,
        networkMonitor: NetworkMonitor,
        asnCache: MutableMap<String, String?>,
        ctrl: RunController
    ): Output {
        val startedAtMs = System.currentTimeMillis()
        val deadlineMs = startedAtMs + LOAD_DURATION_MS
        val am = context.applicationContext.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager

        ctrl.log(
            "I",
            TAG,
            "Старт нагрузочного стресс-теста (${LOAD_DURATION_MS / 1000L} с): $HTTPS_WORKERS HTTPS, поток загрузки, $UDP_WORKERS UDP/QUIC, $DNS_WORKERS DNS + sentinel 200 мс..."
        )

        val state = WaveState(
            baseline = baseline,
            salt = salt,
            networkMonitor = networkMonitor,
            asnCache = asnCache,
            ctrl = ctrl,
            am = am,
            deadlineMs = deadlineMs,
            stopWave = AtomicBoolean(false),
            availStartKb = readAvailMemKb(am),
            pssStartKb = readSelfPssKb()
        )

        // Pool: 1 download + 12 HTTPS + 4 UDP + 8 DNS + 1 sentinel + 1 memory sampler = 27 threads
        val totalWorkers = 1 + HTTPS_WORKERS + UDP_WORKERS + DNS_WORKERS + 2
        val latch = CountDownLatch(totalWorkers)
        val pool = Executors.newFixedThreadPool(totalWorkers) { r ->
            Thread(r, "ashgate-load-worker")
        }

        pool.execute { runWorker(latch) { runDownloadWorker(state) } }
        for (w in 0 until HTTPS_WORKERS) {
            pool.execute { runWorker(latch) { runHttpsWorker(state, w) } }
        }
        for (w in 0 until UDP_WORKERS) {
            pool.execute { runWorker(latch) { runUdpWorker(state, w) } }
        }
        for (w in 0 until DNS_WORKERS) {
            pool.execute { runWorker(latch) { runDnsWorker(state, w) } }
        }
        pool.execute { runWorker(latch) { runLeakSentinelWorker(state) } }
        pool.execute { runWorker(latch) { runMemorySamplerWorker(state) } }

        awaitDeadlineAndShutdown(ctrl, deadlineMs, state.stopWave, latch, pool)

        val finishedAtMs = System.currentTimeMillis()
        val metrics = buildMetrics(state, startedAtMs, finishedAtMs)
        val result = LeakVerdict.evaluateLoadStress(
            metrics = metrics,
            startedAtMs = startedAtMs,
            finishedAtMs = finishedAtMs
        )
        ctrl.log("I", TAG, "Итог нагрузочного теста: ${result.status.name} — ${result.headline}")
        return Output(result = result, metrics = metrics)
    }

    private inline fun runWorker(latch: CountDownLatch, block: () -> Unit) {
        try {
            block()
        } catch (_: Exception) {
        } finally {
            latch.countDown()
        }
    }

    private fun awaitDeadlineAndShutdown(
        ctrl: RunController,
        deadlineMs: Long,
        stopWave: AtomicBoolean,
        latch: CountDownLatch,
        pool: java.util.concurrent.ExecutorService
    ) {
        try {
            while (!ctrl.isCancelled() && System.currentTimeMillis() < deadlineMs) {
                Thread.sleep(250L)
            }
        } catch (_: InterruptedException) {
        } finally {
            stopWave.set(true)
            try {
                latch.await(3000L, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
            }
            pool.shutdownNow()
        }
    }

    private fun runDownloadWorker(state: WaveState) {
        while (!state.shouldStop()) {
            val dl = HttpProbeClient.downloadBytes(
                url = Endpoints.LOAD_DOWNLOAD_URL,
                maxBytes = 5L * 1024L * 1024L,
                timeoutMs = 8000
            )
            if (dl.bytesRead > 0L) {
                state.downloadedBytes.addAndGet(dl.bytesRead)
            } else if (!state.shouldStop()) {
                val fb = HttpProbeClient.downloadBytes(
                    url = Endpoints.LOAD_DOWNLOAD_FALLBACK_URL,
                    maxBytes = 64L * 1024L,
                    timeoutMs = 4000
                )
                if (fb.bytesRead > 0L) {
                    state.downloadedBytes.addAndGet(fb.bytesRead)
                }
            }
        }
    }

    private fun runHttpsWorker(state: WaveState, workerIndex: Int) {
        var idx = workerIndex
        while (!state.shouldStop()) {
            val sample = Endpoints.probeFastIpv4Sample(state.salt, idx++, timeoutMs = 4000)
            state.httpsCount.incrementAndGet()
            if (sample.success && sample.ipHash != null) {
                state.httpsLatencies.add(sample.elapsedMs)
                state.recovery.recordOutcome(true)
                if (state.baseline.matchesAnyHomeV4(sample.ipHash, null)) {
                    state.recordLeak("LOAD-HTTPS", "Домашний IP (${sample.ipTag ?: "?"}) на ${sample.source}")
                }
            } else {
                state.httpsErrors.incrementAndGet()
                state.recovery.recordOutcome(false)
            }
        }
    }

    private fun runUdpWorker(state: WaveState, workerIndex: Int) {
        var idx = workerIndex
        while (!state.shouldStop()) {
            state.udpCount.incrementAndGet()
            if (idx % 3 == 0) {
                val q = QuicProbe.probeQuicInitial(
                    hostOrIp = Endpoints.QUIC_FOREIGN_IP,
                    sni = Endpoints.QUIC_FOREIGN_SNI,
                    port = 443,
                    timeoutMs = 2000
                )
                if (q.reachable) state.udpLatencies.add(q.rttMs) else state.udpErrors.incrementAndGet()
            } else {
                val target = Endpoints.STUN_TARGETS[idx % Endpoints.STUN_TARGETS.size]
                val stun = StunCodec.probeUdp(target.host, target.port, preferIpv6 = false, timeoutMs = 2000)
                val addr = stun.address
                if (stun.success && addr != null) {
                    state.udpLatencies.add(stun.rttMs)
                    val ipHash = BaselineHash.hashIpv4(state.salt, addr.ip)
                    val ipTag = BaselineHash.tagIpv4(state.salt, addr.ip)
                    if (state.baseline.matchesAnyHomeV4(ipHash, null)) {
                        state.recordLeak("LOAD-STUN", "STUN вернул домашний IP ($ipTag)")
                    }
                } else {
                    state.udpErrors.incrementAndGet()
                }
            }
            idx++
        }
    }

    private fun runDnsWorker(state: WaveState, workerIndex: Int) {
        var idx = workerIndex
        while (!state.shouldStop()) {
            state.dnsCount.incrementAndGet()
            val t0 = System.nanoTime()
            try {
                when (idx % 3) {
                    0 -> runForeignDnsQuery(state, t0)
                    1 -> runRuDnsQuery(state, idx, t0)
                    else -> runSystemDnsQuery(state, t0)
                }
            } catch (_: Exception) {
                state.dnsErrors.incrementAndGet()
                state.recovery.recordOutcome(false)
            }
            idx++
        }
    }

    private fun runForeignDnsQuery(state: WaveState, startedNs: Long) {
        val nonce = Endpoints.randomNonce(6)
        val pkt = DnsWireCodec.queryUdp(
            serverIp = "1.1.1.1",
            port = 53,
            domain = "$nonce.cloudflare.com",
            qType = DnsWireCodec.QTYPE_A,
            timeoutMs = 2000
        )
        state.dnsLatencies.add(((System.nanoTime() - startedNs) / 1_000_000L).coerceAtLeast(0L))
        if (pkt.rcode != DnsWireCodec.RCODE_NOERROR && pkt.rcode != DnsWireCodec.RCODE_NXDOMAIN) {
            state.dnsErrors.incrementAndGet()
        }
        state.recovery.recordOutcome(true)
    }

    private fun runRuDnsQuery(state: WaveState, idx: Int, startedNs: Long) {
        val ruHost = Endpoints.RU_DNS_DOMAINS[idx % Endpoints.RU_DNS_DOMAINS.size]
        val pkt = DnsWireCodec.queryUdp(
            serverIp = "1.1.1.1",
            port = 53,
            domain = ruHost,
            qType = DnsWireCodec.QTYPE_A,
            timeoutMs = 2000
        )
        state.dnsLatencies.add(((System.nanoTime() - startedNs) / 1_000_000L).coerceAtLeast(0L))
        if (pkt.aRecords.isEmpty()) {
            state.dnsErrors.incrementAndGet()
        }
    }

    private fun runSystemDnsQuery(state: WaveState, startedNs: Long) {
        val nonce = Endpoints.randomNonce(6)
        try {
            InetAddress.getAllByName("$nonce.google.com")
        } catch (_: Exception) {
            // Non-existent subdomain may throw UnknownHostException, still exercises resolver
        }
        state.dnsLatencies.add(((System.nanoTime() - startedNs) / 1_000_000L).coerceAtLeast(0L))
    }

    private fun runLeakSentinelWorker(state: WaveState) {
        var tick = 0
        while (!state.shouldStop()) {
            val sample = Endpoints.probeFastIpv4Sample(state.salt, tick++, timeoutMs = 1500)
            if (sample.success && sample.ipHash != null && state.baseline.matchesAnyHomeV4(sample.ipHash, null)) {
                state.recordLeak("SENTINEL-HTTPS", "Домашний IP (${sample.ipTag ?: "?"}) под нагрузкой")
            }
            probeSentinelDns(state)
            try {
                Thread.sleep(200L)
            } catch (_: InterruptedException) {
                break
            }
        }
    }

    private fun probeSentinelDns(state: WaveState) {
        try {
            val pkt = DnsWireCodec.queryUdp(
                serverIp = "8.8.4.4",
                port = 53,
                domain = "o-o.myaddr.l.google.com",
                qType = DnsWireCodec.QTYPE_TXT,
                timeoutMs = 1500
            )
            val echoIp = Endpoints.parseTxtResolverEcho(pkt.txtRecords) ?: return
            val h = BaselineHash.hashDnsIp(state.salt, echoIp)
            val asn = state.asnCache[echoIp]?.takeIf { it.isNotEmpty() }?.let { BaselineHash.hashAsn(state.salt, it) }
            if (state.baseline.matchesAnyIspDns(h, asn)) {
                state.recordLeak(
                    "SENTINEL-DNS",
                    "Провайдерский DNS (${BaselineHash.tagDnsIp(state.salt, echoIp) ?: "?"}) под нагрузкой"
                )
            }
        } catch (_: Exception) {
        }
    }

    private fun runMemorySamplerWorker(state: WaveState) {
        while (!state.shouldStop()) {
            val avail = readAvailMemKb(state.am)
            while (true) {
                val prev = state.availMinKb.get()
                if (avail >= prev || state.availMinKb.compareAndSet(prev, avail)) break
            }
            val remSec = ((state.deadlineMs - System.currentTimeMillis()) / 1000L).coerceAtLeast(0L)
            state.ctrl.onPhase("7/7 Нагрузка: осталось ${remSec} с (HTTPS=${state.httpsCount.get()}, DNS=${state.dnsCount.get()})")
            try {
                Thread.sleep(500L)
            } catch (_: InterruptedException) {
                break
            }
        }
    }

    private fun buildMetrics(state: WaveState, startedAtMs: Long, finishedAtMs: Long): LoadMetrics {
        val actualDurationMs = (finishedAtMs - startedAtMs).coerceAtLeast(1L)
        val httpsSnap = synchronized(state.httpsLatencies) { state.httpsLatencies.toList() }
        val dnsSnap = synchronized(state.dnsLatencies) { state.dnsLatencies.toList() }
        val udpSnap = synchronized(state.udpLatencies) { state.udpLatencies.toList() }
        return LoadMetrics(
            durationMs = actualDurationMs,
            downloadMbps = MetricsMath.mbps(state.downloadedBytes.get(), actualDurationMs),
            httpsCount = state.httpsCount.get(),
            httpsErrors = state.httpsErrors.get(),
            httpsP50Ms = MetricsMath.percentile(httpsSnap, 50.0),
            httpsP95Ms = MetricsMath.percentile(httpsSnap, 95.0),
            httpsP99Ms = MetricsMath.percentile(httpsSnap, 99.0),
            dnsCount = state.dnsCount.get(),
            dnsQps = state.dnsCount.get().toDouble() / (actualDurationMs.toDouble() / 1000.0),
            dnsErrors = state.dnsErrors.get(),
            dnsP50Ms = MetricsMath.percentile(dnsSnap, 50.0),
            dnsP95Ms = MetricsMath.percentile(dnsSnap, 95.0),
            udpCount = state.udpCount.get(),
            udpErrors = state.udpErrors.get(),
            udpP50Ms = MetricsMath.percentile(udpSnap, 50.0),
            udpP95Ms = MetricsMath.percentile(udpSnap, 95.0),
            recoveryTimeMs = state.recovery.maxRecoveryMs(),
            availMemStartKb = state.availStartKb,
            availMemMinKb = state.availMinKb.get(),
            availMemEndKb = readAvailMemKb(state.am),
            selfPssDeltaKb = readSelfPssKb() - state.pssStartKb,
            leaksDuringLoad = state.leaksDuringLoad.toList()
        )
    }

    private fun readAvailMemKb(am: ActivityManager?): Long {
        if (am == null) return 0L
        return try {
            val info = ActivityManager.MemoryInfo()
            am.getMemoryInfo(info)
            info.availMem / 1024L
        } catch (_: Exception) {
            0L
        }
    }

    private fun readSelfPssKb(): Long {
        return try {
            val info = Debug.MemoryInfo()
            Debug.getMemoryInfo(info)
            info.totalPss.toLong()
        } catch (_: Exception) {
            0L
        }
    }
}
