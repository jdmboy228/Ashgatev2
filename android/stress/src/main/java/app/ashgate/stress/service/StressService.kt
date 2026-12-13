package app.ashgate.stress.service

import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.IBinder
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
import app.ashgate.stress.model.BaselineSnapshot
import app.ashgate.stress.model.CheckId
import app.ashgate.stress.model.CheckResult
import app.ashgate.stress.model.LoadMetrics
import app.ashgate.stress.model.LogEntry
import app.ashgate.stress.model.StressReport
import app.ashgate.stress.model.WindowSummary
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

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
    private lateinit var notifications: StressNotificationHelper
    private lateinit var suiteRunner: StressSuiteRunner

    private val workerExecutor: ExecutorService = Executors.newSingleThreadExecutor { r ->
        Thread(r, "ashgate-stress-worker")
    }

    override fun onCreate() {
        super.onCreate()
        networkMonitor = NetworkMonitor(this)
        networkMonitor.start()
        baselineStore = BaselineStore(this)
        notifications = StressNotificationHelper(
            service = this,
            stopAction = ACTION_STOP,
            logError = { msg -> stateStore.appendLog("E", TAG, msg) }
        )
        suiteRunner = StressSuiteRunner(
            stateStore = stateStore,
            deps = ServiceSuiteDeps(),
            tag = TAG
        )
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action ?: return START_NOT_STICKY
        if (action == ACTION_STOP) {
            requestStopInternal()
            return START_NOT_STICKY
        }

        notifications.ensureForeground(getString(R.string.notif_running_default))

        val started = stateStore.tryBeginRun(
            alreadyRunningTag = TAG,
            alreadyRunningMessage = "Предыдущий прогон ещё выполняется, новый запрос проигнорирован."
        )
        if (!started) {
            return START_NOT_STICKY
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
        stateStore.requestCancel()
        notifications.releaseWakeLock()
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
        notifications.acquireWakeLock()
        try {
            val ctrl = RunController(
                isCancelled = { stateStore.isCancelRequested() },
                log = { level, tag, msg -> stateStore.appendLog(level, tag, msg) },
                onPhase = { phase ->
                    stateStore.updateState { copy(currentPhase = phase) }
                    notifications.updateNotification(phase)
                }
            )

            when (action) {
                ACTION_BASELINE -> suiteRunner.runBaselineFlow(ctrl)
                ACTION_QUICK -> suiteRunner.runQuickFlow(ctrl, customDnsDomain)
                ACTION_FULL -> suiteRunner.runFullFlow(ctrl, customDnsDomain, windowDurationSec, strictKillSwitch)
            }
        } catch (t: Throwable) {
            stateStore.appendLog("E", TAG, "Сбой выполнения: ${StressSuiteRunner.formatThrowableBrief(t)}")
        } finally {
            notifications.releaseWakeLock()
            val finalPhase = if (stateStore.isCancelRequested()) "Остановлено пользователем" else "Завершено"
            stateStore.updateState { copy(isRunning = false, currentPhase = finalPhase) }
            notifications.stopForegroundCompat()
            stopSelf()
        }
    }

    private fun requestStopInternal() {
        stateStore.requestCancel()
        stateStore.appendLog("W", TAG, "Получена команда остановки прогона.")
        stateStore.updateState { copy(currentPhase = "Остановка...") }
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

    private inner class ServiceSuiteDeps : StressSuiteDeps {
        override fun loadBaseline(): BaselineSnapshot = baselineStore.loadSnapshot()
        override fun salt(): ByteArray = baselineStore.salt()
        override fun networkSnapshot(): NetworkState = networkMonitor.snapshot()
        override fun appVersion(): String = readAppVersion()
        override fun ruRuleNote(): String = getString(R.string.ru_rule_explanation)

        override fun runBaseline(ctrl: RunController): CheckResult =
            BaselineCheck.run(baselineStore, networkMonitor, ctrl)

        override fun runTunnelIp(
            baseline: BaselineSnapshot,
            salt: ByteArray,
            net: NetworkState,
            asnCache: MutableMap<String, String?>,
            ctrl: RunController
        ): TunnelIpCheck.Output = TunnelIpCheck.run(baseline, salt, net, asnCache, ctrl)

        override fun runDnsLeak(
            baseline: BaselineSnapshot,
            salt: ByteArray,
            net: NetworkState,
            customDnsDomain: String,
            asnCache: MutableMap<String, String?>,
            ctrl: RunController
        ): CheckResult = DnsLeakCheck.run(baseline, salt, net, customDnsDomain, asnCache, ctrl)

        override fun runRuRouting(
            baseline: BaselineSnapshot,
            salt: ByteArray,
            tunnelV4Hash: String?,
            asnCache: MutableMap<String, String?>,
            ctrl: RunController
        ): CheckResult = RuRoutingCheck.run(baseline, salt, tunnelV4Hash, asnCache, ctrl)

        override fun runUdpWebRtc(
            baseline: BaselineSnapshot,
            salt: ByteArray,
            net: NetworkState,
            asnCache: MutableMap<String, String?>,
            ctrl: RunController
        ): CheckResult = UdpWebRtcCheck.run(baseline, salt, net, asnCache, ctrl)

        override fun runLeakWindows(
            baseline: BaselineSnapshot,
            salt: ByteArray,
            customDnsDomain: String,
            windowDurationSec: Int,
            strictKillSwitch: Boolean,
            asnCache: MutableMap<String, String?>,
            ctrl: RunController
        ): LeakWindowRunner.Output = LeakWindowRunner.run(
            baseline = baseline,
            salt = salt,
            networkMonitor = networkMonitor,
            customDnsEchoDomain = customDnsDomain,
            windowDurationSec = windowDurationSec,
            strictKillSwitch = strictKillSwitch,
            asnCache = asnCache,
            ctrl = ctrl
        )

        override fun runLoadStress(
            baseline: BaselineSnapshot,
            salt: ByteArray,
            asnCache: MutableMap<String, String?>,
            ctrl: RunController
        ): LoadStressRunner.Output = LoadStressRunner.run(
            context = this@StressService,
            baseline = baseline,
            salt = salt,
            networkMonitor = networkMonitor,
            asnCache = asnCache,
            ctrl = ctrl
        )
    }

    companion object {
        private const val TAG = "StressService"

        private const val ACTION_BASELINE = "app.ashgate.stress.action.BASELINE"
        private const val ACTION_QUICK = "app.ashgate.stress.action.QUICK"
        private const val ACTION_FULL = "app.ashgate.stress.action.FULL"
        private const val ACTION_STOP = "app.ashgate.stress.action.STOP"

        private const val EXTRA_CUSTOM_DNS_DOMAIN = "custom_dns_domain"
        private const val EXTRA_WINDOW_SEC = "window_sec"
        private const val EXTRA_STRICT_KILL_SWITCH = "strict_kill_switch"

        internal val stateStore = StressStateStore()

        fun currentState(): UiState = stateStore.currentState()

        fun addListener(listener: (UiState) -> Unit) = stateStore.addListener(listener)

        fun removeListener(listener: (UiState) -> Unit) = stateStore.removeListener(listener)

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
            val wasRunning = stateStore.markStopRequested(TAG, "Запрос остановки теста...")
            if (wasRunning) {
                try {
                    val intent = Intent(context, StressService::class.java).setAction(ACTION_STOP)
                    context.startService(intent)
                } catch (_: Exception) {
                }
            }
        }

        fun clearLogs() = stateStore.clearLogs()

        private fun startServiceCompat(context: Context, intent: Intent) {
            val app = context.applicationContext
            if (Build.VERSION.SDK_INT >= 26) {
                app.startForegroundService(intent)
            } else {
                app.startService(intent)
            }
        }
    }
}
