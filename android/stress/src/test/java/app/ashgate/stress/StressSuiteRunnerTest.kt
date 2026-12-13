package app.ashgate.stress

import app.ashgate.stress.checks.LeakWindowRunner
import app.ashgate.stress.checks.LoadStressRunner
import app.ashgate.stress.checks.RunController
import app.ashgate.stress.checks.TunnelIpCheck
import app.ashgate.stress.model.BaselineSnapshot
import app.ashgate.stress.model.CheckId
import app.ashgate.stress.model.CheckResult
import app.ashgate.stress.model.CheckStatus
import app.ashgate.stress.model.LoadMetrics
import app.ashgate.stress.model.NetworkKind
import app.ashgate.stress.model.WindowSummary
import app.ashgate.stress.service.NetworkState
import app.ashgate.stress.service.StressStateStore
import app.ashgate.stress.service.StressSuiteDeps
import app.ashgate.stress.service.StressSuiteRunner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicBoolean

/** Pure-JVM unit tests for [StressSuiteRunner] orchestration, error isolation, and cancellation. */
class StressSuiteRunnerTest {

    private class FakeDeps(
        val failOn: CheckId? = null,
        val cancelAfter: CheckId? = null,
        val cancelFlag: AtomicBoolean = AtomicBoolean(false)
    ) : StressSuiteDeps {
        val executed = mutableListOf<CheckId>()
        var observedTunnelHashInRu: String? = null

        private fun okResult(id: CheckId): CheckResult = CheckResult(
            id = id,
            status = CheckStatus.PASS,
            headline = "ok ${id.name}",
            explanation = "passed"
        )

        private fun step(id: CheckId): CheckResult {
            executed += id
            if (failOn == id) throw IllegalStateException("boom-$id")
            if (cancelAfter == id) cancelFlag.set(true)
            return okResult(id)
        }

        override fun loadBaseline(): BaselineSnapshot = BaselineSnapshot()
        override fun salt(): ByteArray = ByteArray(16) { 1 }
        override fun networkSnapshot(): NetworkState = NetworkState(networkKind = NetworkKind.WIFI, hasNetwork = true, vpnActive = true)
        override fun appVersion(): String = "0.1.2"
        override fun ruRuleNote(): String = "RU direct"
        override fun nowMs(): Long = 1_765_000_000_000L

        override fun runBaseline(ctrl: RunController): CheckResult = step(CheckId.BASELINE)

        override fun runTunnelIp(
            baseline: BaselineSnapshot,
            salt: ByteArray,
            net: NetworkState,
            asnCache: MutableMap<String, String?>,
            ctrl: RunController
        ): TunnelIpCheck.Output {
            val res = step(CheckId.TUNNEL_IP)
            return TunnelIpCheck.Output(res, "hash-tunnel-v4", asnCache)
        }

        override fun runDnsLeak(
            baseline: BaselineSnapshot,
            salt: ByteArray,
            net: NetworkState,
            customDnsDomain: String,
            asnCache: MutableMap<String, String?>,
            ctrl: RunController
        ): CheckResult = step(CheckId.DNS_LEAK)

        override fun runRuRouting(
            baseline: BaselineSnapshot,
            salt: ByteArray,
            tunnelV4Hash: String?,
            asnCache: MutableMap<String, String?>,
            ctrl: RunController
        ): CheckResult {
            observedTunnelHashInRu = tunnelV4Hash
            return step(CheckId.RU_ROUTING)
        }

        override fun runUdpWebRtc(
            baseline: BaselineSnapshot,
            salt: ByteArray,
            net: NetworkState,
            asnCache: MutableMap<String, String?>,
            ctrl: RunController
        ): CheckResult = step(CheckId.UDP_WEBRTC)

        override fun runLeakWindows(
            baseline: BaselineSnapshot,
            salt: ByteArray,
            customDnsDomain: String,
            windowDurationSec: Int,
            strictKillSwitch: Boolean,
            asnCache: MutableMap<String, String?>,
            ctrl: RunController
        ): LeakWindowRunner.Output {
            val res = step(CheckId.LEAK_WINDOWS)
            return LeakWindowRunner.Output(
                result = res,
                summary = WindowSummary(10_000L, 10, 4, 3, 3, 0, 0, emptyList(), emptyList(), 0L, emptyList())
            )
        }

        override fun runLoadStress(
            baseline: BaselineSnapshot,
            salt: ByteArray,
            asnCache: MutableMap<String, String?>,
            ctrl: RunController
        ): LoadStressRunner.Output {
            val res = step(CheckId.LOAD_STRESS)
            return LoadStressRunner.Output(
                result = res,
                metrics = LoadMetrics(22_000L, 10.0, 10, 0, 10, 20, 30, 10, 1.0, 0, 5, 10, 5, 0, 5, 10, null, 100, 90, 95, 0, emptyList())
            )
        }
    }

    private fun controller(store: StressStateStore, cancelFlag: AtomicBoolean): RunController =
        RunController(
            isCancelled = { cancelFlag.get() },
            log = { l, t, m -> store.appendLog(l, t, m) },
            onPhase = { p -> store.updateState { copy(currentPhase = p) } }
        )

    @Test
    fun quickFlowRunsChecks2To5Skips6And7AndPropagatesTunnelHash() {
        val store = StressStateStore()
        val deps = FakeDeps()
        val runner = StressSuiteRunner(store, deps)

        runner.runQuickFlow(controller(store, deps.cancelFlag), customDnsDomain = "")

        assertEquals(
            listOf(CheckId.TUNNEL_IP, CheckId.DNS_LEAK, CheckId.RU_ROUTING, CheckId.UDP_WEBRTC),
            deps.executed
        )
        assertEquals("hash-tunnel-v4", deps.observedTunnelHashInRu)
        val st = store.currentState()
        assertEquals(CheckStatus.SKIP, st.results[CheckId.LEAK_WINDOWS]?.status)
        assertEquals(CheckStatus.SKIP, st.results[CheckId.LOAD_STRESS]?.status)
        assertNull(st.windowSummary)
        assertNull(st.loadMetrics)
        assertEquals("quick", st.lastReport?.runMode)
    }

    @Test
    fun fullFlowRunsChecks2To7AndPopulatesWindowAndLoadArtifacts() {
        val store = StressStateStore()
        val deps = FakeDeps()
        val runner = StressSuiteRunner(store, deps)

        runner.runFullFlow(controller(store, deps.cancelFlag), "", windowDurationSec = 30, strictKillSwitch = true)

        assertEquals(
            listOf(
                CheckId.TUNNEL_IP,
                CheckId.DNS_LEAK,
                CheckId.RU_ROUTING,
                CheckId.UDP_WEBRTC,
                CheckId.LEAK_WINDOWS,
                CheckId.LOAD_STRESS
            ),
            deps.executed
        )
        val st = store.currentState()
        assertNotNull(st.windowSummary)
        assertNotNull(st.loadMetrics)
        assertEquals("full_stress", st.lastReport?.runMode)
    }

    @Test
    fun exceptionInSingleCheckIsIsolatedAndRemainingChecksContinue() {
        val store = StressStateStore()
        val deps = FakeDeps(failOn = CheckId.DNS_LEAK)
        val runner = StressSuiteRunner(store, deps)

        runner.runQuickFlow(controller(store, deps.cancelFlag), "")

        val st = store.currentState()
        assertEquals(CheckStatus.PASS, st.results[CheckId.TUNNEL_IP]?.status)
        assertEquals(CheckStatus.FAIL, st.results[CheckId.DNS_LEAK]?.status)
        assertEquals("Внутренняя ошибка проверки", st.results[CheckId.DNS_LEAK]?.headline)
        assertEquals(CheckStatus.PASS, st.results[CheckId.RU_ROUTING]?.status)
        assertEquals(CheckStatus.PASS, st.results[CheckId.UDP_WEBRTC]?.status)
    }

    @Test
    fun cancellationStopsExecutionOfSubsequentSteps() {
        val store = StressStateStore()
        val deps = FakeDeps(cancelAfter = CheckId.DNS_LEAK)
        val runner = StressSuiteRunner(store, deps)

        runner.runFullFlow(controller(store, deps.cancelFlag), "", 30, false)

        assertEquals(listOf(CheckId.TUNNEL_IP, CheckId.DNS_LEAK), deps.executed)
        assertNull(store.currentState().results[CheckId.RU_ROUTING])
    }

    @Test
    fun formatThrowableBriefIncludesMessageAndAppFrame() {
        val text = StressSuiteRunner.formatThrowableBrief(IllegalArgumentException("bad input"))
        assertTrue(text.startsWith("IllegalArgumentException: bad input"))
        assertTrue(text.contains("StressSuiteRunnerTest.kt"))
    }
}
