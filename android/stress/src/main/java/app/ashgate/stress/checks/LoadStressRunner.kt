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
        val stopWave = AtomicBoolean(false)

        ctrl.log(
            "I",
            TAG,
            "Старт нагрузочного стресс-теста (${LOAD_DURATION_MS / 1000L} с): $HTTPS_WORKERS HTTPS, поток загрузки, $UDP_WORKERS UDP/QUIC, $DNS_WORKERS DNS + sentinel 200 мс..."
        )

        val am = context.applicationContext.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        val availStartKb = readAvailMemKb(am)
        val availMinKb = AtomicLong(availStartKb)
        val pssStartKb = readSelfPssKb()

        val downloadedBytes = AtomicLong(0L)
        val httpsCount = AtomicInteger(0)
        val httpsErrors = AtomicInteger(0)
        val dnsCount = AtomicInteger(0)
        val dnsErrors = AtomicInteger(0)
        val udpCount = AtomicInteger(0)
        val udpErrors = AtomicInteger(0)

        val httpsLatencies = Collections.synchronizedList(ArrayList<Long>(2048))
        val dnsLatencies = Collections.synchronizedList(ArrayList<Long>(4096))
        val udpLatencies = Collections.synchronizedList(ArrayList<Long>(1024))
        val leaksDuringLoad = Collections.synchronizedList(mutableListOf<WindowLeakFinding>())

        val hiccupStartMs = AtomicLong(0L)
        val maxRecoveryMs = AtomicLong(0L)
        val consecutiveFailures = AtomicInteger(0)

        fun onProbeOutcome(success: Boolean) {
            val now = System.currentTimeMillis()
            if (success) {
                consecutiveFailures.set(0)
                val hStart = hiccupStartMs.getAndSet(0L)
                if (hStart > 0L) {
                    val rec = (now - hStart).coerceAtLeast(0L)
                    while (true) {
                        val prev = maxRecoveryMs.get()
                        if (rec <= prev || maxRecoveryMs.compareAndSet(prev, rec)) break
                    }
                }
            } else {
                val fails = consecutiveFailures.incrementAndGet()
                if (fails >= 3) {
                    hiccupStartMs.compareAndSet(0L, now)
                }
            }
        }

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

        // Pool: 1 download + 12 HTTPS + 4 UDP + 8 DNS + 1 sentinel + 1 memory sampler = 27 threads
        val totalWorkers = 1 + HTTPS_WORKERS + UDP_WORKERS + DNS_WORKERS + 2
        val latch = CountDownLatch(totalWorkers)
        val pool = Executors.newFixedThreadPool(totalWorkers) { r ->
            Thread(r, "ashgate-load-worker")
        }

        fun shouldStop(): Boolean = stopWave.get() || ctrl.isCancelled() || System.currentTimeMillis() >= deadlineMs

        // 1. Streaming download worker
        pool.execute {
            try {
                while (!shouldStop()) {
                    val dl = HttpProbeClient.downloadBytes(
                        url = Endpoints.LOAD_DOWNLOAD_URL,
                        maxBytes = 5L * 1024L * 1024L,
                        timeoutMs = 8000
                    )
                    if (dl.bytesRead > 0L) {
                        downloadedBytes.addAndGet(dl.bytesRead)
                    } else if (!shouldStop()) {
                        val fb = HttpProbeClient.downloadBytes(
                            url = Endpoints.LOAD_DOWNLOAD_FALLBACK_URL,
                            maxBytes = 64L * 1024L,
                            timeoutMs = 4000
                        )
                        if (fb.bytesRead > 0L) {
                            downloadedBytes.addAndGet(fb.bytesRead)
                        }
                    }
                }
            } catch (_: Exception) {
            } finally {
                latch.countDown()
            }
        }

        // 2. 12 parallel HTTPS workers
        for (w in 0 until HTTPS_WORKERS) {
            pool.execute {
                var idx = w
                try {
                    while (!shouldStop()) {
                        val sample = Endpoints.probeFastIpv4Sample(salt, idx++, timeoutMs = 4000)
                        httpsCount.incrementAndGet()
                        if (sample.success && sample.ipHash != null) {
                            httpsLatencies.add(sample.elapsedMs)
                            onProbeOutcome(true)
                            if (baseline.matchesAnyHomeV4(sample.ipHash, null)) {
                                recordLeak("LOAD-HTTPS", "Домашний IP (${sample.ipTag ?: "?"}) на ${sample.source}")
                            }
                        } else {
                            httpsErrors.incrementAndGet()
                            onProbeOutcome(false)
                        }
                    }
                } catch (_: Exception) {
                } finally {
                    latch.countDown()
                }
            }
        }

        // 3. Parallel UDP / QUIC workers
        for (w in 0 until UDP_WORKERS) {
            pool.execute {
                var idx = w
                try {
                    while (!shouldStop()) {
                        udpCount.incrementAndGet()
                        if (idx % 3 == 0) {
                            val q = QuicProbe.probeQuicInitial(
                                hostOrIp = Endpoints.QUIC_FOREIGN_IP,
                                sni = Endpoints.QUIC_FOREIGN_SNI,
                                port = 443,
                                timeoutMs = 2000
                            )
                            if (q.reachable) {
                                udpLatencies.add(q.rttMs)
                            } else {
                                udpErrors.incrementAndGet()
                            }
                        } else {
                            val target = Endpoints.STUN_TARGETS[idx % Endpoints.STUN_TARGETS.size]
                            val stun = StunCodec.probeUdp(target.host, target.port, preferIpv6 = false, timeoutMs = 2000)
                            val addr = stun.address
                            if (stun.success && addr != null) {
                                udpLatencies.add(stun.rttMs)
                                val ipHash = BaselineHash.hashIpv4(salt, addr.ip)
                                val ipTag = BaselineHash.tagIpv4(salt, addr.ip)
                                if (baseline.matchesAnyHomeV4(ipHash, null)) {
                                    recordLeak("LOAD-STUN", "STUN вернул домашний IP ($ipTag)")
                                }
                            } else {
                                udpErrors.incrementAndGet()
                            }
                        }
                        idx++
                    }
                } catch (_: Exception) {
                } finally {
                    latch.countDown()
                }
            }
        }

        // 4. High-rate DNS burst workers
        for (w in 0 until DNS_WORKERS) {
            pool.execute {
                var idx = w
                try {
                    while (!shouldStop()) {
                        dnsCount.incrementAndGet()
                        val t0 = System.nanoTime()
                        try {
                            when (idx % 3) {
                                0 -> {
                                    val nonce = Endpoints.randomNonce(6)
                                    val pkt = DnsWireCodec.queryUdp(
                                        serverIp = "1.1.1.1",
                                        port = 53,
                                        domain = "$nonce.cloudflare.com",
                                        qType = DnsWireCodec.QTYPE_A,
                                        timeoutMs = 2000
                                    )
                                    val ms = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(0L)
                                    dnsLatencies.add(ms)
                                    if (pkt.rcode != DnsWireCodec.RCODE_NOERROR && pkt.rcode != DnsWireCodec.RCODE_NXDOMAIN) {
                                        dnsErrors.incrementAndGet()
                                    }
                                    onProbeOutcome(true)
                                }
                                1 -> {
                                    val ruHost = Endpoints.RU_DNS_DOMAINS[idx % Endpoints.RU_DNS_DOMAINS.size]
                                    val pkt = DnsWireCodec.queryUdp(
                                        serverIp = "1.1.1.1",
                                        port = 53,
                                        domain = ruHost,
                                        qType = DnsWireCodec.QTYPE_A,
                                        timeoutMs = 2000
                                    )
                                    val ms = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(0L)
                                    dnsLatencies.add(ms)
                                    if (pkt.aRecords.isEmpty()) {
                                        dnsErrors.incrementAndGet()
                                    }
                                }
                                else -> {
                                    val nonce = Endpoints.randomNonce(6)
                                    try {
                                        InetAddress.getAllByName("$nonce.google.com")
                                    } catch (_: Exception) {
                                        // Non-existent subdomain may throw UnknownHostException, still exercises resolver
                                    }
                                    val ms = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(0L)
                                    dnsLatencies.add(ms)
                                }
                            }
                        } catch (_: Exception) {
                            dnsErrors.incrementAndGet()
                            onProbeOutcome(false)
                        }
                        idx++
                    }
                } finally {
                    latch.countDown()
                }
            }
        }

        // 5. Concurrent leak sentinel every 200 ms
        pool.execute {
            var tick = 0
            try {
                while (!shouldStop()) {
                    val sample = Endpoints.probeFastIpv4Sample(salt, tick++, timeoutMs = 1500)
                    if (sample.success && sample.ipHash != null) {
                        if (baseline.matchesAnyHomeV4(sample.ipHash, null)) {
                            recordLeak("SENTINEL-HTTPS", "Домашний IP (${sample.ipTag ?: "?"}) под нагрузкой")
                        }
                    }
                    try {
                        val pkt = DnsWireCodec.queryUdp(
                            serverIp = "8.8.4.4",
                            port = 53,
                            domain = "o-o.myaddr.l.google.com",
                            qType = DnsWireCodec.QTYPE_TXT,
                            timeoutMs = 1500
                        )
                        val echoIp = Endpoints.parseTxtResolverEcho(pkt.txtRecords)
                        if (echoIp != null) {
                            val h = BaselineHash.hashDnsIp(salt, echoIp)
                            val asn = asnCache[echoIp]?.takeIf { it.isNotEmpty() }?.let { BaselineHash.hashAsn(salt, it) }
                            if (baseline.matchesAnyIspDns(h, asn)) {
                                recordLeak(
                                    "SENTINEL-DNS",
                                    "Провайдерский DNS (${BaselineHash.tagDnsIp(salt, echoIp) ?: "?"}) под нагрузкой"
                                )
                            }
                        }
                    } catch (_: Exception) {
                    }
                    try {
                        Thread.sleep(200L)
                    } catch (_: InterruptedException) {
                        break
                    }
                }
            } finally {
                latch.countDown()
            }
        }

        // 6. Memory & progress sampler
        pool.execute {
            try {
                while (!shouldStop()) {
                    val avail = readAvailMemKb(am)
                    while (true) {
                        val prev = availMinKb.get()
                        if (avail >= prev || availMinKb.compareAndSet(prev, avail)) break
                    }
                    val remSec = ((deadlineMs - System.currentTimeMillis()) / 1000L).coerceAtLeast(0L)
                    ctrl.onPhase("7/7 Нагрузка: осталось ${remSec} с (HTTPS=${httpsCount.get()}, DNS=${dnsCount.get()})")
                    try {
                        Thread.sleep(500L)
                    } catch (_: InterruptedException) {
                        break
                    }
                }
            } finally {
                latch.countDown()
            }
        }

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

        val finishedAtMs = System.currentTimeMillis()
        val actualDurationMs = (finishedAtMs - startedAtMs).coerceAtLeast(1L)
        val availEndKb = readAvailMemKb(am)
        val pssEndKb = readSelfPssKb()

        val httpsSnap = synchronized(httpsLatencies) { httpsLatencies.toList() }
        val dnsSnap = synchronized(dnsLatencies) { dnsLatencies.toList() }
        val udpSnap = synchronized(udpLatencies) { udpLatencies.toList() }

        val recoveryMs = maxRecoveryMs.get().takeIf { it > 0L }

        val metrics = LoadMetrics(
            durationMs = actualDurationMs,
            downloadMbps = MetricsMath.mbps(downloadedBytes.get(), actualDurationMs),
            httpsCount = httpsCount.get(),
            httpsErrors = httpsErrors.get(),
            httpsP50Ms = MetricsMath.percentile(httpsSnap, 50.0),
            httpsP95Ms = MetricsMath.percentile(httpsSnap, 95.0),
            httpsP99Ms = MetricsMath.percentile(httpsSnap, 99.0),
            dnsCount = dnsCount.get(),
            dnsQps = dnsCount.get().toDouble() / (actualDurationMs.toDouble() / 1000.0),
            dnsErrors = dnsErrors.get(),
            dnsP50Ms = MetricsMath.percentile(dnsSnap, 50.0),
            dnsP95Ms = MetricsMath.percentile(dnsSnap, 95.0),
            udpCount = udpCount.get(),
            udpErrors = udpErrors.get(),
            udpP50Ms = MetricsMath.percentile(udpSnap, 50.0),
            udpP95Ms = MetricsMath.percentile(udpSnap, 95.0),
            recoveryTimeMs = recoveryMs,
            availMemStartKb = availStartKb,
            availMemMinKb = availMinKb.get(),
            availMemEndKb = availEndKb,
            selfPssDeltaKb = pssEndKb - pssStartKb,
            leaksDuringLoad = leaksDuringLoad.toList()
        )

        val result = LeakVerdict.evaluateLoadStress(
            metrics = metrics,
            startedAtMs = startedAtMs,
            finishedAtMs = finishedAtMs
        )
        ctrl.log("I", TAG, "Итог нагрузочного теста: ${result.status.name} — ${result.headline}")
        return Output(result = result, metrics = metrics)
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
