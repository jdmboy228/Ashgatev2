package app.ashgate.stress.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import app.ashgate.stress.R
import app.ashgate.stress.checks.BaselineCheck
import app.ashgate.stress.checks.DnsLeakCheck
import app.ashgate.stress.checks.LeakWindowRunner
import app.ashgate.stress.checks.LoadStressRunner
import app.ashgate.stress.checks.RuRoutingCheck
import app.ashgate.stress.checks.RunController
import app.ashgate.stress.checks.TunnelIpCheck
import app.ashgate.stress.checks.UdpWebRtcCheck
import app.ashgate.stress.data.BaselineStore
import app.ashgate.stress.model.CheckDetail
import app.ashgate.stress.model.CheckId
import app.ashgate.stress.model.CheckResult
import app.ashgate.stress.model.CheckStatus
import app.ashgate.stress.model.LeakVerdict
import app.ashgate.stress.model.LoadMetrics
import app.ashgate.stress.model.LogEntry
import app.ashgate.stress.model.StressReport
import app.ashgate.stress.model.WindowSummary
import app.ashgate.stress.security.ReportSanitizer
import app.ashgate.stress.ui.MainActivity
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Foreground service executing baseline capture, leak checks, leak-window monitoring,
 * and load stress runs in the background so tests continue with the screen off.
 */
class StressService : Service() {

    data class UiState(
        val isRunning: Boolean = false,
        val currentPhase: String = "Готово",
        val results: Map<CheckId, CheckResult> = emptyMap(),
        val logs: List<LogEntry> = emptyList(),
        val lastReport: StressReport? = null,
        val windowSummary: WindowSummary? = null,
        val loadMetrics: LoadMetrics? = null
    )

    private lateinit var networkMonitor: NetworkMonitor
    private lateinit var baselineStore: BaselineStore
    private val workerExecutor: ExecutorService = Executors.newSingleThreadExecutor { r ->
        Thread(r, "ashgate-stress-worker")
    }
    private var wakeLock: PowerManager.WakeLock? = null
    private val wakeLockGuard = Any()

    override fun onCreate() {
        super.onCreate()
        networkMonitor = NetworkMonitor(this)
        networkMonitor.start()
        baselineStore = BaselineStore(this)
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action ?: return START_NOT_STICKY
        if (action == ACTION_STOP) {
            requestStopInternal()
            return START_NOT_STICKY
        }

        ensureForeground(getString(R.string.notif_running_default))

        synchronized(runLock) {
            if (state.isRunning) {
                appendLog("W", TAG, "Предыдущий прогон ещё выполняется, новый запрос проигнорирован.")
                return START_NOT_STICKY
            }
            cancelRequested.set(false)
            updateState {
                copy(
                    isRunning = true,
                    currentPhase = "Подготовка...",
                    results = emptyMap(),
                    windowSummary = null,
                    loadMetrics = null
                )
            }
        }

        val customDnsDomain = intent.getStringExtra(EXTRA_CUSTOM_DNS_DOMAIN).orEmpty().trim()
        val windowDurationSec = intent.getIntExtra(EXTRA_WINDOW_SEC, 45).coerceIn(10, 300)
        val strictKillSwitch = intent.getBooleanExtra(EXTRA_STRICT_KILL_SWITCH, false)

        workerExecutor.execute {
            executeAction(action, customDnsDomain, windowDurationSec, strictKillSwitch)
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        cancelRequested.set(true)
        releaseWakeLock()
        try {
            networkMonitor.stop()
        } catch (_: Exception) {
        }
        workerExecutor.shutdownNow()
        super.onDestroy()
    }

    private fun executeAction(
        action: String,
        customDnsDomain: String,
        windowDurationSec: Int,
        strictKillSwitch: Boolean
    ) {
        acquireWakeLock()
        try {
            val ctrl = RunController(
                isCancelled = { cancelRequested.get() },
                log = { level, tag, msg -> appendLog(level, tag, msg) },
                onPhase = { phase ->
                    updateState { copy(currentPhase = phase) }
                    updateNotification(phase)
                }
            )

            when (action) {
                ACTION_BASELINE -> runBaselineFlow(ctrl)
                ACTION_QUICK -> runQuickFlow(ctrl, customDnsDomain)
                ACTION_FULL -> runFullFlow(ctrl, customDnsDomain, windowDurationSec, strictKillSwitch)
            }
        } catch (t: Throwable) {
            appendLog("E", TAG, "Сбой выполнения: ${formatThrowableBrief(t)}")
        } finally {
            releaseWakeLock()
            val finalPhase = if (cancelRequested.get()) "Остановлено пользователем" else "Завершено"
            updateState { copy(isRunning = false, currentPhase = finalPhase) }
            stopForegroundCompat()
            stopSelf()
        }
    }

    private fun runBaselineFlow(ctrl: RunController) {
        ctrl.onPhase("Снятие эталона сети...")
        setRunningRow(CheckId.BASELINE)
        val res = BaselineCheck.run(baselineStore, networkMonitor, ctrl)
        val resultsMap = linkedMapOf(CheckId.BASELINE to res)
        val snap = baselineStore.loadSnapshot()
        val net = networkMonitor.snapshot()
        val report = buildReport(
            runMode = "baseline",
            net = net,
            snap = snap,
            results = resultsMap,
            windowSummary = null,
            loadMetrics = null
        )
        updateState { copy(results = resultsMap, lastReport = report) }
    }

    private fun runQuickFlow(ctrl: RunController, customDnsDomain: String) {
        runChecks2To5(
            ctrl = ctrl,
            runMode = "quick",
            customDnsDomain = customDnsDomain,
            includeWindowsAndLoad = false,
            windowDurationSec = 0,
            strictKillSwitch = false
        )
    }

    private fun runFullFlow(
        ctrl: RunController,
        customDnsDomain: String,
        windowDurationSec: Int,
        strictKillSwitch: Boolean
    ) {
        runChecks2To5(
            ctrl = ctrl,
            runMode = "full_stress",
            customDnsDomain = customDnsDomain,
            includeWindowsAndLoad = true,
            windowDurationSec = windowDurationSec,
            strictKillSwitch = strictKillSwitch
        )
    }

    private fun runChecks2To5(
        ctrl: RunController,
        runMode: String,
        customDnsDomain: String,
        includeWindowsAndLoad: Boolean,
        windowDurationSec: Int,
        strictKillSwitch: Boolean
    ) {
        val snap = baselineStore.loadSnapshot()
        val salt = baselineStore.salt()
        val asnCache = java.util.Collections.synchronizedMap(HashMap<String, String?>())
        val resultsMap = linkedMapOf<CheckId, CheckResult>()

        val netStart = networkMonitor.snapshot()
        val t0 = System.currentTimeMillis()
        val baselineEval = LeakVerdict.evaluateBaseline(
            baseline = snap,
            currentNetwork = netStart.networkKind,
            vpnActive = netStart.vpnActive,
            startedAtMs = t0,
            finishedAtMs = System.currentTimeMillis()
        )
        resultsMap[CheckId.BASELINE] = baselineEval
        publishProgress(resultsMap, runMode, netStart, snap, null, null)

        if (!netStart.vpnActive) {
            appendLog("W", TAG, "Внимание: системный VPN сейчас не активен — результаты покажут прямой выход!")
        }
        if (snap.profiles.isEmpty()) {
            appendLog("W", TAG, "Эталон не снят: сначала отключите Ashgate и нажмите «Базовый замер».")
        } else if (!snap.hasProfileFor(netStart.networkKind)) {
            appendLog("W", TAG, "Нет эталона для текущей сети (${netStart.networkKind.labelRu}).")
        }

        // Check 2: Tunnel IP & IPv6
        var tunnelV4Hash: String? = null
        if (!ctrl.isCancelled()) {
            ctrl.onPhase("2/7 Выходной IP и IPv6...")
            setRunningRow(CheckId.TUNNEL_IP, resultsMap)
            val net = networkMonitor.snapshot()
            val tStart = System.currentTimeMillis()
            val res2 = try {
                val out2 = TunnelIpCheck.run(snap, salt, net, asnCache, ctrl)
                tunnelV4Hash = out2.tunnelV4Hash
                out2.result
            } catch (e: Exception) {
                failedCheckResult(CheckId.TUNNEL_IP, e, tStart)
            }
            resultsMap[CheckId.TUNNEL_IP] = res2
            publishProgress(resultsMap, runMode, net, snap, null, null)

            // Check 3: DNS Leaks
            if (!ctrl.isCancelled()) {
                ctrl.onPhase("3/7 Проверка утечек DNS...")
                setRunningRow(CheckId.DNS_LEAK, resultsMap)
                val net3 = networkMonitor.snapshot()
                val t3 = System.currentTimeMillis()
                val res3 = try {
                    DnsLeakCheck.run(snap, salt, net3, customDnsDomain, asnCache, ctrl)
                } catch (e: Exception) {
                    failedCheckResult(CheckId.DNS_LEAK, e, t3)
                }
                resultsMap[CheckId.DNS_LEAK] = res3
                publishProgress(resultsMap, runMode, net3, snap, null, null)
            }

            // Check 4: RU Routing & Shared CDN
            if (!ctrl.isCancelled()) {
                ctrl.onPhase("4/7 РФ-трафик и общий CDN...")
                setRunningRow(CheckId.RU_ROUTING, resultsMap)
                val net4 = networkMonitor.snapshot()
                val t4 = System.currentTimeMillis()
                val res4 = try {
                    RuRoutingCheck.run(snap, salt, tunnelV4Hash, asnCache, ctrl)
                } catch (e: Exception) {
                    failedCheckResult(CheckId.RU_ROUTING, e, t4)
                }
                resultsMap[CheckId.RU_ROUTING] = res4
                publishProgress(resultsMap, runMode, net4, snap, null, null)
            }

            // Check 5: UDP / WebRTC / QUIC
            if (!ctrl.isCancelled()) {
                ctrl.onPhase("5/7 UDP / WebRTC / QUIC...")
                setRunningRow(CheckId.UDP_WEBRTC, resultsMap)
                val net5 = networkMonitor.snapshot()
                val t5 = System.currentTimeMillis()
                val res5 = try {
                    UdpWebRtcCheck.run(snap, salt, net5, asnCache, ctrl)
                } catch (e: Exception) {
                    failedCheckResult(CheckId.UDP_WEBRTC, e, t5)
                }
                resultsMap[CheckId.UDP_WEBRTC] = res5
                publishProgress(resultsMap, runMode, net5, snap, null, null)
            }
        }

        var winSummary: WindowSummary? = null
        var loadMetrics: LoadMetrics? = null

        if (includeWindowsAndLoad) {
            if (!ctrl.isCancelled()) {
                ctrl.onPhase("6/7 Окна утечек (${windowDurationSec} с)...")
                setRunningRow(CheckId.LEAK_WINDOWS, resultsMap)
                val t6 = System.currentTimeMillis()
                val res6 = try {
                    val out6 = LeakWindowRunner.run(
                        baseline = snap,
                        salt = salt,
                        networkMonitor = networkMonitor,
                        customDnsEchoDomain = customDnsDomain,
                        windowDurationSec = windowDurationSec,
                        strictKillSwitch = strictKillSwitch,
                        asnCache = asnCache,
                        ctrl = ctrl
                    )
                    winSummary = out6.summary
                    out6.result
                } catch (e: Exception) {
                    failedCheckResult(CheckId.LEAK_WINDOWS, e, t6)
                }
                resultsMap[CheckId.LEAK_WINDOWS] = res6
                publishProgress(resultsMap, runMode, networkMonitor.snapshot(), snap, winSummary, null)
            }

            if (!ctrl.isCancelled()) {
                ctrl.onPhase("7/7 Нагрузочный стресс-тест...")
                setRunningRow(CheckId.LOAD_STRESS, resultsMap)
                val t7 = System.currentTimeMillis()
                val res7 = try {
                    val out7 = LoadStressRunner.run(
                        context = this,
                        baseline = snap,
                        salt = salt,
                        networkMonitor = networkMonitor,
                        asnCache = asnCache,
                        ctrl = ctrl
                    )
                    loadMetrics = out7.metrics
                    out7.result
                } catch (e: Exception) {
                    failedCheckResult(CheckId.LOAD_STRESS, e, t7)
                }
                resultsMap[CheckId.LOAD_STRESS] = res7
                publishProgress(resultsMap, runMode, networkMonitor.snapshot(), snap, winSummary, loadMetrics)
            }
        } else {
            val now = System.currentTimeMillis()
            resultsMap[CheckId.LEAK_WINDOWS] = CheckResult(
                id = CheckId.LEAK_WINDOWS,
                status = CheckStatus.SKIP,
                headline = "Пропущено в быстром режиме",
                explanation = "Запустите «Полный стресс-тест», чтобы проверить переключения сетей и перезапуск Ashgate.",
                subChecks = listOf(
                    CheckDetail("Режим", CheckStatus.SKIP, "Не запускалось в быстром режиме")
                ),
                startedAtMs = now,
                finishedAtMs = now
            )
            resultsMap[CheckId.LOAD_STRESS] = CheckResult(
                id = CheckId.LOAD_STRESS,
                status = CheckStatus.SKIP,
                headline = "Пропущено в быстром режиме",
                explanation = "Запустите «Полный стресс-тест», чтобы проверить нагрузку и деградацию туннеля.",
                subChecks = listOf(
                    CheckDetail("Режим", CheckStatus.SKIP, "Не запускалось в быстром режиме")
                ),
                startedAtMs = now,
                finishedAtMs = now
            )
        }

        val finalNet = networkMonitor.snapshot()
        publishProgress(resultsMap, runMode, finalNet, snap, winSummary, loadMetrics)
        appendLog("I", TAG, "Прогон ($runMode) завершён.")
    }

    private fun setRunningRow(id: CheckId, existing: Map<CheckId, CheckResult> = emptyMap()) {
        val next = LinkedHashMap(existing)
        next[id] = CheckResult(
            id = id,
            status = CheckStatus.RUNNING,
            headline = "Выполняется...",
            explanation = ""
        )
        updateState { copy(results = next) }
    }

    private fun publishProgress(
        resultsMap: Map<CheckId, CheckResult>,
        runMode: String,
        net: NetworkState,
        snap: app.ashgate.stress.model.BaselineSnapshot,
        winSummary: WindowSummary?,
        loadMetrics: LoadMetrics?
    ) {
        val copyMap = LinkedHashMap(resultsMap)
        val report = buildReport(runMode, net, snap, copyMap, winSummary, loadMetrics)
        updateState {
            copy(
                results = copyMap,
                windowSummary = winSummary,
                loadMetrics = loadMetrics,
                lastReport = report
            )
        }
    }

    private fun buildReport(
        runMode: String,
        net: NetworkState,
        snap: app.ashgate.stress.model.BaselineSnapshot,
        results: Map<CheckId, CheckResult>,
        windowSummary: WindowSummary?,
        loadMetrics: LoadMetrics?
    ): StressReport {
        val logsCopy = synchronized(logLock) { state.logs.toList() }
        return StressReport(
            appVersion = readAppVersion(),
            generatedAtMs = System.currentTimeMillis(),
            runMode = runMode,
            currentNetwork = net.networkKind,
            vpnActive = net.vpnActive,
            privateDnsActive = net.privateDnsActive,
            savedBaselineNetworks = snap.profiles.keys.toList(),
            missingCurrentBaseline = !snap.hasProfileFor(net.networkKind),
            ruRuleNote = getString(R.string.ru_rule_explanation),
            results = CheckId.entries.mapNotNull { results[it] },
            windowSummary = windowSummary,
            loadMetrics = loadMetrics,
            logs = logsCopy
        )
    }

    private fun failedCheckResult(id: CheckId, err: Throwable, startedAtMs: Long): CheckResult {
        val brief = formatThrowableBrief(err)
        appendLog("E", TAG, "Ошибка в проверке ${id.titleRu}: $brief")
        return CheckResult(
            id = id,
            status = CheckStatus.FAIL,
            headline = "Внутренняя ошибка проверки",
            explanation = brief,
            subChecks = listOf(CheckDetail("Исключение", CheckStatus.FAIL, brief)),
            startedAtMs = startedAtMs,
            finishedAtMs = System.currentTimeMillis()
        )
    }

    private fun formatThrowableBrief(t: Throwable): String {
        val appFrame = t.stackTrace.firstOrNull { it.className.startsWith("app.ashgate.stress.") }
        val loc = appFrame?.let {
            val file = it.fileName ?: it.className.substringAfterLast('.')
            " at $file:${it.lineNumber}"
        }.orEmpty()
        val msg = t.message?.takeIf { it.isNotBlank() }?.let { ": $it" }.orEmpty()
        return "${t::class.java.simpleName}$msg$loc"
    }

    @Suppress("DEPRECATION")
    private fun readAppVersion(): String {
        return try {
            val info = packageManager.getPackageInfo(packageName, 0)
            info.versionName ?: "0.1.2"
        } catch (_: Exception) {
            "0.1.2"
        }
    }

    private fun requestStopInternal() {
        cancelRequested.set(true)
        appendLog("W", TAG, "Получена команда остановки прогона.")
        updateState { copy(currentPhase = "Остановка...") }
    }

    private fun acquireWakeLock() {
        synchronized(wakeLockGuard) {
            try {
                val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return
                val wl = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "AshgateStress::RunWakeLock").apply {
                    setReferenceCounted(false)
                }
                wl.acquire(WAKE_LOCK_TIMEOUT_MS)
                wakeLock = wl
            } catch (_: Exception) {
            }
        }
    }

    private fun releaseWakeLock() {
        synchronized(wakeLockGuard) {
            try {
                val wl = wakeLock
                if (wl != null && wl.isHeld) {
                    wl.release()
                }
            } catch (_: Exception) {
            } finally {
                wakeLock = null
            }
        }
    }

    private fun ensureForeground(contentText: String) {
        val notification = buildNotification(contentText)
        try {
            if (Build.VERSION.SDK_INT >= 29) {
                startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
            } else {
                startForeground(NOTIF_ID, notification)
            }
        } catch (e: Exception) {
            appendLog("E", TAG, "startForeground ошибка: ${e.message ?: e::class.java.simpleName}")
        }
    }

    private fun updateNotification(contentText: String) {
        try {
            val nm = getSystemService(NotificationManager::class.java) ?: return
            nm.notify(NOTIF_ID, buildNotification(contentText))
        } catch (_: Exception) {
        }
    }

    @Suppress("DEPRECATION")
    private fun stopForegroundCompat() {
        try {
            if (Build.VERSION.SDK_INT >= 24) {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } else {
                stopForeground(true)
            }
        } catch (_: Exception) {
        }
    }

    @Suppress("DEPRECATION")
    private fun buildNotification(contentText: String): Notification {
        val builder = if (Build.VERSION.SDK_INT >= 26) {
            val nm = getSystemService(NotificationManager::class.java)
            nm?.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    getString(R.string.notif_channel_name),
                    NotificationManager.IMPORTANCE_LOW
                )
            )
            Notification.Builder(this, CHANNEL_ID)
        } else {
            Notification.Builder(this)
        }

        val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(
                Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            ),
            flags
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, StressService::class.java).setAction(ACTION_STOP),
            flags
        )

        return builder
            .setSmallIcon(R.drawable.ic_stat)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(ReportSanitizer.sanitizeText(contentText))
            .setContentIntent(openIntent)
            .setOngoing(true)
            .addAction(
                Notification.Action.Builder(null, getString(R.string.btn_stop), stopIntent).build()
            )
            .build()
    }

    companion object {
        private const val TAG = "StressService"
        private const val CHANNEL_ID = "ashgate_stress_run"
        private const val NOTIF_ID = 4101
        private const val MAX_LOGS = 2000
        private const val WAKE_LOCK_TIMEOUT_MS = 15 * 60 * 1000L

        private const val ACTION_BASELINE = "app.ashgate.stress.action.BASELINE"
        private const val ACTION_QUICK = "app.ashgate.stress.action.QUICK"
        private const val ACTION_FULL = "app.ashgate.stress.action.FULL"
        private const val ACTION_STOP = "app.ashgate.stress.action.STOP"

        private const val EXTRA_CUSTOM_DNS_DOMAIN = "custom_dns_domain"
        private const val EXTRA_WINDOW_SEC = "window_sec"
        private const val EXTRA_STRICT_KILL_SWITCH = "strict_kill_switch"

        private val runLock = Any()
        private val logLock = Any()
        private val cancelRequested = AtomicBoolean(false)
        private val listeners = CopyOnWriteArrayList<(UiState) -> Unit>()

        @Volatile
        private var state = UiState()

        fun currentState(): UiState = state

        fun addListener(listener: (UiState) -> Unit) {
            listeners.addIfAbsent(listener)
        }

        fun removeListener(listener: (UiState) -> Unit) {
            listeners.remove(listener)
        }

        fun runBaseline(context: Context) {
            val intent = Intent(context, StressService::class.java).setAction(ACTION_BASELINE)
            startServiceCompat(context, intent)
        }

        fun runQuickCheck(context: Context, customDnsEchoDomain: String = "") {
            val intent = Intent(context, StressService::class.java)
                .setAction(ACTION_QUICK)
                .putExtra(EXTRA_CUSTOM_DNS_DOMAIN, customDnsEchoDomain)
            startServiceCompat(context, intent)
        }

        fun runFullStress(
            context: Context,
            customDnsEchoDomain: String = "",
            windowDurationSec: Int = 45,
            strictKillSwitch: Boolean = false
        ) {
            val intent = Intent(context, StressService::class.java)
                .setAction(ACTION_FULL)
                .putExtra(EXTRA_CUSTOM_DNS_DOMAIN, customDnsEchoDomain)
                .putExtra(EXTRA_WINDOW_SEC, windowDurationSec)
                .putExtra(EXTRA_STRICT_KILL_SWITCH, strictKillSwitch)
            startServiceCompat(context, intent)
        }

        fun stop(context: Context) {
            cancelRequested.set(true)
            if (state.isRunning) {
                appendLog("W", TAG, "Запрос остановки теста...")
                updateState { copy(currentPhase = "Остановка...") }
                try {
                    val intent = Intent(context, StressService::class.java).setAction(ACTION_STOP)
                    context.startService(intent)
                } catch (_: Exception) {
                }
            }
        }

        fun clearLogs() {
            synchronized(logLock) {
                updateState { copy(logs = emptyList()) }
            }
        }

        private fun startServiceCompat(context: Context, intent: Intent) {
            val app = context.applicationContext
            if (Build.VERSION.SDK_INT >= 26) {
                app.startForegroundService(intent)
            } else {
                app.startService(intent)
            }
        }

        private fun appendLog(level: String, tag: String, rawMessage: String) {
            val clean = ReportSanitizer.sanitizeText(rawMessage)
            val entry = LogEntry(
                timestampMs = System.currentTimeMillis(),
                level = level,
                tag = tag,
                message = clean
            )
            synchronized(logLock) {
                val updated = ArrayList<LogEntry>(minOf(state.logs.size + 1, MAX_LOGS))
                if (state.logs.size >= MAX_LOGS) {
                    updated.addAll(state.logs.subList(state.logs.size - MAX_LOGS + 1, state.logs.size))
                } else {
                    updated.addAll(state.logs)
                }
                updated.add(entry)
                state = state.copy(logs = updated)
            }
            notifyListeners()
        }

        private fun updateState(transform: UiState.() -> UiState) {
            synchronized(logLock) {
                state = state.transform()
            }
            notifyListeners()
        }

        private fun notifyListeners() {
            val snapshot = state
            for (listener in listeners) {
                listener(snapshot)
            }
        }
    }
}
