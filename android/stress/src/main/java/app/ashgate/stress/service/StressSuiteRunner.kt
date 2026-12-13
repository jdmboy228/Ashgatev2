package app.ashgate.stress.service

import app.ashgate.stress.checks.LeakWindowRunner
import app.ashgate.stress.checks.LoadStressRunner
import app.ashgate.stress.checks.RunController
import app.ashgate.stress.checks.TunnelIpCheck
import app.ashgate.stress.model.BaselineSnapshot
import app.ashgate.stress.model.CheckDetail
import app.ashgate.stress.model.CheckId
import app.ashgate.stress.model.CheckResult
import app.ashgate.stress.model.CheckStatus
import app.ashgate.stress.model.LeakVerdict
import app.ashgate.stress.model.LoadMetrics
import app.ashgate.stress.model.StressReport
import app.ashgate.stress.model.WindowSummary
import java.util.Collections

internal interface StressSuiteDeps {
    fun loadBaseline(): BaselineSnapshot
    fun salt(): ByteArray
    fun networkSnapshot(): NetworkState
    fun appVersion(): String
    fun ruRuleNote(): String
    fun nowMs(): Long = System.currentTimeMillis()
    fun runBaseline(ctrl: RunController): CheckResult
    fun runTunnelIp(
        baseline: BaselineSnapshot,
        salt: ByteArray,
        net: NetworkState,
        asnCache: MutableMap<String, String?>,
        ctrl: RunController
    ): TunnelIpCheck.Output
    fun runDnsLeak(
        baseline: BaselineSnapshot,
        salt: ByteArray,
        net: NetworkState,
        customDnsDomain: String,
        asnCache: MutableMap<String, String?>,
        ctrl: RunController
    ): CheckResult
    fun runRuRouting(
        baseline: BaselineSnapshot,
        salt: ByteArray,
        tunnelV4Hash: String?,
        asnCache: MutableMap<String, String?>,
        ctrl: RunController
    ): CheckResult
    fun runUdpWebRtc(
        baseline: BaselineSnapshot,
        salt: ByteArray,
        net: NetworkState,
        asnCache: MutableMap<String, String?>,
        ctrl: RunController
    ): CheckResult
    fun runLeakWindows(
        baseline: BaselineSnapshot,
        salt: ByteArray,
        customDnsDomain: String,
        windowDurationSec: Int,
        strictKillSwitch: Boolean,
        asnCache: MutableMap<String, String?>,
        ctrl: RunController
    ): LeakWindowRunner.Output
    fun runLoadStress(
        baseline: BaselineSnapshot,
        salt: ByteArray,
        asnCache: MutableMap<String, String?>,
        ctrl: RunController
    ): LoadStressRunner.Output
}

/**
 * Pure-Kotlin orchestrator for baseline, quick (checks 2–5), and full stress (checks 2–7)
 * runs. Zero `android.*` dependencies so step ordering, cancellation, and error isolation
 * are unit-tested directly on JVM.
 */
internal class StressSuiteRunner(
    private val stateStore: StressStateStore,
    private val deps: StressSuiteDeps,
    private val tag: String = "StressService"
) {

    fun runBaselineFlow(ctrl: RunController) {
        ctrl.onPhase("Снятие эталона сети...")
        setRunningRow(CheckId.BASELINE)
        val res = deps.runBaseline(ctrl)
        val resultsMap = linkedMapOf(CheckId.BASELINE to res)
        val snap = deps.loadBaseline()
        val net = deps.networkSnapshot()
        val report = buildReport(
            runMode = "baseline",
            net = net,
            snap = snap,
            results = resultsMap,
            windowSummary = null,
            loadMetrics = null
        )
        stateStore.updateState { copy(results = resultsMap, lastReport = report) }
    }

    fun runQuickFlow(ctrl: RunController, customDnsDomain: String) {
        runChecks2To5(
            ctrl = ctrl,
            runMode = "quick",
            customDnsDomain = customDnsDomain,
            includeWindowsAndLoad = false,
            windowDurationSec = 0,
            strictKillSwitch = false
        )
    }

    fun runFullFlow(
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

    fun runChecks2To5(
        ctrl: RunController,
        runMode: String,
        customDnsDomain: String,
        includeWindowsAndLoad: Boolean,
        windowDurationSec: Int,
        strictKillSwitch: Boolean
    ) {
        val snap = deps.loadBaseline()
        val salt = deps.salt()
        val asnCache = Collections.synchronizedMap(HashMap<String, String?>())
        val resultsMap = linkedMapOf<CheckId, CheckResult>()

        val netStart = deps.networkSnapshot()
        val t0 = deps.nowMs()
        resultsMap[CheckId.BASELINE] = LeakVerdict.evaluateBaseline(
            baseline = snap,
            currentNetwork = netStart.networkKind,
            vpnActive = netStart.vpnActive,
            startedAtMs = t0,
            finishedAtMs = deps.nowMs()
        )
        publishProgress(resultsMap, runMode, netStart, snap, null, null)
        logPreFlightWarnings(netStart, snap)

        var tunnelV4Hash: String? = null
        var winSummary: WindowSummary? = null
        var loadMetrics: LoadMetrics? = null

        runStep(CheckId.TUNNEL_IP, "2/7 Выходной IP и IPv6...", ctrl, resultsMap, runMode, snap, { winSummary }, { loadMetrics }) { net ->
            val out2 = deps.runTunnelIp(snap, salt, net, asnCache, ctrl)
            tunnelV4Hash = out2.tunnelV4Hash
            out2.result
        }
        runStep(CheckId.DNS_LEAK, "3/7 Проверка утечек DNS...", ctrl, resultsMap, runMode, snap, { winSummary }, { loadMetrics }) { net ->
            deps.runDnsLeak(snap, salt, net, customDnsDomain, asnCache, ctrl)
        }
        runStep(CheckId.RU_ROUTING, "4/7 РФ-трафик и общий CDN...", ctrl, resultsMap, runMode, snap, { winSummary }, { loadMetrics }) {
            deps.runRuRouting(snap, salt, tunnelV4Hash, asnCache, ctrl)
        }
        runStep(CheckId.UDP_WEBRTC, "5/7 UDP / WebRTC / QUIC...", ctrl, resultsMap, runMode, snap, { winSummary }, { loadMetrics }) { net ->
            deps.runUdpWebRtc(snap, salt, net, asnCache, ctrl)
        }

        if (includeWindowsAndLoad) {
            runStep(CheckId.LEAK_WINDOWS, "6/7 Окна утечек (${windowDurationSec} с)...", ctrl, resultsMap, runMode, snap, { winSummary }, { loadMetrics }) {
                val out6 = deps.runLeakWindows(snap, salt, customDnsDomain, windowDurationSec, strictKillSwitch, asnCache, ctrl)
                winSummary = out6.summary
                out6.result
            }
            runStep(CheckId.LOAD_STRESS, "7/7 Нагрузочный стресс-тест...", ctrl, resultsMap, runMode, snap, { winSummary }, { loadMetrics }) {
                val out7 = deps.runLoadStress(snap, salt, asnCache, ctrl)
                loadMetrics = out7.metrics
                out7.result
            }
        } else {
            val now = deps.nowMs()
            resultsMap[CheckId.LEAK_WINDOWS] = skippedInQuickMode(
                CheckId.LEAK_WINDOWS,
                "Запустите «Полный стресс-тест», чтобы проверить переключения сетей и перезапуск Ashgate.",
                now
            )
            resultsMap[CheckId.LOAD_STRESS] = skippedInQuickMode(
                CheckId.LOAD_STRESS,
                "Запустите «Полный стресс-тест», чтобы проверить нагрузку и деградацию туннеля.",
                now
            )
        }

        publishProgress(resultsMap, runMode, deps.networkSnapshot(), snap, winSummary, loadMetrics)
        stateStore.appendLog("I", tag, "Прогон ($runMode) завершён.")
    }

    private fun logPreFlightWarnings(netStart: NetworkState, snap: BaselineSnapshot) {
        if (!netStart.vpnActive) {
            stateStore.appendLog("W", tag, "Внимание: системный VPN сейчас не активен — результаты покажут прямой выход!")
        }
        if (snap.profiles.isEmpty()) {
            stateStore.appendLog("W", tag, "Эталон не снят: сначала отключите Ashgate и нажмите «Базовый замер».")
        } else if (!snap.hasProfileFor(netStart.networkKind)) {
            stateStore.appendLog("W", tag, "Нет эталона для текущей сети (${netStart.networkKind.labelRu}).")
        }
    }

    private inline fun runStep(
        id: CheckId,
        phase: String,
        ctrl: RunController,
        resultsMap: LinkedHashMap<CheckId, CheckResult>,
        runMode: String,
        snap: BaselineSnapshot,
        winSummary: () -> WindowSummary?,
        loadMetrics: () -> LoadMetrics?,
        block: (NetworkState) -> CheckResult
    ) {
        if (ctrl.isCancelled()) return
        ctrl.onPhase(phase)
        setRunningRow(id, resultsMap)
        val net = deps.networkSnapshot()
        val tStart = deps.nowMs()
        val res = try {
            block(net)
        } catch (e: Exception) {
            failedCheckResult(id, e, tStart)
        }
        resultsMap[id] = res
        val netAfter = if (id == CheckId.LEAK_WINDOWS || id == CheckId.LOAD_STRESS) deps.networkSnapshot() else net
        publishProgress(resultsMap, runMode, netAfter, snap, winSummary(), loadMetrics())
    }

    private fun skippedInQuickMode(id: CheckId, explanation: String, nowMs: Long): CheckResult =
        CheckResult(
            id = id,
            status = CheckStatus.SKIP,
            headline = "Пропущено в быстром режиме",
            explanation = explanation,
            subChecks = listOf(CheckDetail("Режим", CheckStatus.SKIP, "Не запускалось в быстром режиме")),
            startedAtMs = nowMs,
            finishedAtMs = nowMs
        )

    private fun setRunningRow(id: CheckId, existing: Map<CheckId, CheckResult> = emptyMap()) {
        val next = LinkedHashMap(existing)
        next[id] = CheckResult(
            id = id,
            status = CheckStatus.RUNNING,
            headline = "Выполняется...",
            explanation = ""
        )
        stateStore.updateState { copy(results = next) }
    }

    private fun publishProgress(
        resultsMap: Map<CheckId, CheckResult>,
        runMode: String,
        net: NetworkState,
        snap: BaselineSnapshot,
        winSummary: WindowSummary?,
        loadMetrics: LoadMetrics?
    ) {
        val copyMap = LinkedHashMap(resultsMap)
        val report = buildReport(runMode, net, snap, copyMap, winSummary, loadMetrics)
        stateStore.updateState {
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
        snap: BaselineSnapshot,
        results: Map<CheckId, CheckResult>,
        windowSummary: WindowSummary?,
        loadMetrics: LoadMetrics?
    ): StressReport {
        val logsCopy = stateStore.logsSnapshot()
        return StressReport(
            appVersion = deps.appVersion(),
            generatedAtMs = deps.nowMs(),
            runMode = runMode,
            currentNetwork = net.networkKind,
            vpnActive = net.vpnActive,
            privateDnsActive = net.privateDnsActive,
            savedBaselineNetworks = snap.profiles.keys.toList(),
            missingCurrentBaseline = !snap.hasProfileFor(net.networkKind),
            ruRuleNote = deps.ruRuleNote(),
            results = CheckId.entries.mapNotNull { results[it] },
            windowSummary = windowSummary,
            loadMetrics = loadMetrics,
            logs = logsCopy
        )
    }

    private fun failedCheckResult(id: CheckId, err: Throwable, startedAtMs: Long): CheckResult {
        val brief = formatThrowableBrief(err)
        stateStore.appendLog("E", tag, "Ошибка в проверке ${id.titleRu}: $brief")
        return CheckResult(
            id = id,
            status = CheckStatus.FAIL,
            headline = "Внутренняя ошибка проверки",
            explanation = brief,
            subChecks = listOf(CheckDetail("Исключение", CheckStatus.FAIL, brief)),
            startedAtMs = startedAtMs,
            finishedAtMs = deps.nowMs()
        )
    }

    companion object {
        fun formatThrowableBrief(t: Throwable): String {
            val appFrame = t.stackTrace.firstOrNull { it.className.startsWith("app.ashgate.stress.") }
            val loc = appFrame?.let {
                val file = it.fileName ?: it.className.substringAfterLast('.')
                " at $file:${it.lineNumber}"
            }.orEmpty()
            val msg = t.message?.takeIf { it.isNotBlank() }?.let { ": $it" }.orEmpty()
            return "${t::class.java.simpleName}$msg$loc"
        }
    }
}
