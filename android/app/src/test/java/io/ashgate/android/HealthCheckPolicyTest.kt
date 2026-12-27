package io.ashgate.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.util.concurrent.CancellationException
import java.util.concurrent.TimeoutException

class HealthCheckPolicyTest {
    private val policy = HealthCheckPolicy()

    /** Builds a context where the physical path changed [settledMs] ago; no wall clock is read. */
    private fun context(
        failures: Int = 0,
        deferrals: Int = 0,
        deferralAgeMs: Long = 0L,
        lateMs: Long = 0L,
        physicalKnown: Boolean = true,
        physicalValidated: Boolean = true,
        settledMs: Long = 60_000L,
        inDoze: Boolean = false,
        tunDead: Boolean = false,
        coreDead: Boolean = false,
    ) = HealthContext(
        failures = failures,
        deferrals = deferrals,
        deferralAgeMs = deferralAgeMs,
        lateMs = lateMs,
        physicalKnown = physicalKnown,
        physicalValidated = physicalValidated,
        sinceChangeMs = settledMs,
        inDoze = inDoze,
        tunDead = tunDead,
        coreDead = coreDead,
    )

    @Test
    fun deadNativeReaderBypassesNetworkDeferralAndRestartsImmediately() {
        for (msg in listOf("VLESS: локальный интерфейс TUN остановился", "tun остановился", "tun_dead")) {
            assertEquals(FailureClass.TUN, policy.classifyFailure(Exception(msg)))
        }
        val ctx = context(coreDead = true, physicalKnown = false)
        assertNull(policy.preflightDefer(ctx))
        assertEquals(HealthDecision.Action.SOFT_RESTART, policy.decide(ctx).action)
        assertEquals(0L, policy.decide(ctx).delayMs)
        assertEquals(HealthDecision.Action.FULL_RESTART, policy.decide(ctx.copy(tunDead = true)).action)
    }

    @Test
    fun tunDeadRebuildsTheInterface() {
        val d = policy.decide(context(tunDead = true))

        assertEquals(HealthDecision.Action.FULL_RESTART, d.action)
        assertEquals(HealthCheckPolicy.REASON_TUN_DEAD, d.reason)
        assertEquals(0L, d.delayMs)
    }

    @Test
    fun noPhysicalNetworkDefersUnderTheCapAndNeverBlocks() {
        val d = policy.decide(
            context(failures = 99, deferrals = 5, physicalKnown = false),
        )

        assertEquals(HealthDecision.Action.DEFER, d.action)
        assertEquals(HealthCheckPolicy.REASON_NO_PHYSICAL, d.reason)
        assertEquals(5_000L, d.delayMs)
        assertNotEquals(HealthDecision.Action.FULL_RESTART, d.action)
    }

    @Test
    fun unvalidatedNetworkDefersInsteadOfCountingAFailure() {
        val d = policy.decide(context(physicalValidated = false))

        assertEquals(HealthDecision.Action.DEFER, d.action)
        assertEquals(HealthCheckPolicy.REASON_NOT_VALIDATED, d.reason)
        assertEquals(5_000L, d.delayMs)
    }

    @Test
    fun recentlyChangedNetworkDefersEvenWhenValidated() {
        val d = policy.decide(context(settledMs = 3_000L))

        assertEquals(HealthDecision.Action.DEFER, d.action)
        assertEquals(HealthCheckPolicy.REASON_JUST_CHANGED, d.reason)
        assertEquals(5_000L, d.delayMs)
    }

    @Test
    fun justChangedWinsOverADozeLateCheck() {
        val d = policy.decide(context(lateMs = 90_000L, settledMs = 1_000L, inDoze = false))

        assertEquals(HealthDecision.Action.DEFER, d.action)
        assertEquals(HealthCheckPolicy.REASON_JUST_CHANGED, d.reason)
    }

    @Test
    fun dozeLateCheckSoftRestartsOnAValidatedNetwork() {
        val d = policy.decide(context(lateMs = 61_000L, inDoze = false))

        assertEquals(HealthDecision.Action.SOFT_RESTART, d.action)
        assertEquals(HealthCheckPolicy.REASON_DOZE_RESUME, d.reason)
        assertEquals(0L, d.delayMs)
    }

    @Test
    fun dozeLateCheckDefersWhenTheNetworkIsNotValidated() {
        val d = policy.decide(context(lateMs = 61_000L, physicalValidated = false, inDoze = false))

        assertEquals(HealthDecision.Action.DEFER, d.action)
        assertEquals(HealthCheckPolicy.REASON_DOZE, d.reason)
        assertEquals(5_000L, d.delayMs)
    }

    @Test
    fun twoRetriesStayOnTheSameTunnel() {
        for (failures in 0..1) {
            val d = policy.decide(context(failures = failures))

            assertEquals("retry ${failures + 1}", HealthDecision.Action.RETRY, d.action)
            assertEquals(HealthCheckPolicy.REASON_HEALTH_CHECK, d.reason)
            assertEquals(5_000L, d.delayMs)
        }
    }

    @Test
    fun thirdFailureSoftRestarts() {
        val d = policy.decide(context(failures = 2))

        assertEquals(HealthDecision.Action.SOFT_RESTART, d.action)
        assertEquals(HealthCheckPolicy.REASON_HEALTH_CHECK, d.reason)
        assertEquals(0L, d.delayMs)
    }

    @Test
    fun fiveDeferralsStillDeferAndTheSixthProbes() {
        val under = context(deferrals = 5, physicalKnown = false)
        assertEquals(HealthDecision.Action.DEFER, policy.decide(under).action)
        assertEquals(HealthDecision.Action.DEFER, policy.preflightDefer(under)?.action)

        val capped = context(deferrals = 6, physicalKnown = false)
        assertNull(policy.preflightDefer(capped))
        val d = policy.decide(capped)
        assertEquals(HealthDecision.Action.RETRY, d.action)
        assertEquals(HealthCheckPolicy.REASON_HEALTH_CHECK, d.reason)
    }

    @Test
    fun deferralAgeSixtySecondsStillDefersAndSixtyOneProbes() {
        val atLimit = context(deferralAgeMs = 60_000L, physicalKnown = false)
        assertEquals(HealthDecision.Action.DEFER, policy.decide(atLimit).action)
        assertEquals(HealthDecision.Action.DEFER, policy.preflightDefer(atLimit)?.action)

        val overLimit = context(deferralAgeMs = 60_001L, physicalKnown = false)
        assertNull(policy.preflightDefer(overLimit))
        assertEquals(HealthDecision.Action.RETRY, policy.decide(overLimit).action)
    }

    @Test
    fun deferralCapBypassesEveryNetworkDeferReason() {
        val noPhysical = context(deferrals = 6, physicalKnown = false)
        assertNull(policy.preflightDefer(noPhysical))
        assertEquals(HealthCheckPolicy.REASON_HEALTH_CHECK, policy.decide(noPhysical).reason)

        val notValidated = context(deferrals = 6, physicalValidated = false)
        assertNull(policy.preflightDefer(notValidated))
        assertEquals(HealthCheckPolicy.REASON_HEALTH_CHECK, policy.decide(notValidated).reason)

        val justChanged = context(deferrals = 6, settledMs = 5_000L)
        assertNull(policy.preflightDefer(justChanged))
        assertEquals(HealthCheckPolicy.REASON_HEALTH_CHECK, policy.decide(justChanged).reason)
    }

    @Test
    fun deferralCapBypassesDozeWithoutValidation() {
        val capped = context(deferrals = 6, lateMs = 61_000L, physicalValidated = false)
        assertEquals(HealthDecision.Action.RETRY, policy.decide(capped).action)

        val aged = context(deferralAgeMs = 60_001L, lateMs = 61_000L, physicalValidated = false)
        assertEquals(HealthDecision.Action.RETRY, policy.decide(aged).action)

        // Under the cap, Doze without validation still defers.
        val under = context(deferrals = 5, lateMs = 61_000L, physicalValidated = false)
        assertEquals(HealthCheckPolicy.REASON_DOZE, policy.decide(under).reason)
    }

    @Test
    fun deadTunAndCoreIgnoreTheDeferralCap() {
        val tun = policy.decide(
            context(tunDead = true, deferrals = 100, physicalKnown = false),
        )
        assertEquals(HealthDecision.Action.FULL_RESTART, tun.action)
        assertEquals(HealthCheckPolicy.REASON_TUN_DEAD, tun.reason)

        val core = policy.decide(
            context(coreDead = true, deferrals = 100, physicalValidated = false),
        )
        assertEquals(HealthDecision.Action.SOFT_RESTART, core.action)
        assertEquals(HealthCheckPolicy.REASON_CORE_DEAD, core.reason)
    }

    @Test
    fun freshCountersDeferAgainAfterAReset() {
        // The service resets both counters after success or a non-DEFER
        // decision; a fresh context is deferrable again.
        val fresh = context(deferrals = 0, deferralAgeMs = 0L, physicalKnown = false)

        assertEquals(HealthDecision.Action.DEFER, policy.decide(fresh).action)
        assertEquals(HealthDecision.Action.DEFER, policy.preflightDefer(fresh)?.action)
    }

    @Test
    fun afterASuccessTheRetrySequenceStartsOver() {
        // The service resets its counters when a check succeeds; the policy
        // then sees failures = 0 and probes again instead of restarting.
        assertEquals(HealthDecision.Action.SOFT_RESTART, policy.decide(context(failures = 2)).action)

        val afterSuccess = policy.decide(context(failures = 0))

        assertEquals(HealthDecision.Action.RETRY, afterSuccess.action)
        assertEquals(HealthCheckPolicy.REASON_HEALTH_CHECK, afterSuccess.reason)
    }

    @Test
    fun policyIsStatelessSoThereIsNothingToCleanUp() {
        // Same context, same answer, and the context is not mutated: the
        // service owns failures/deferrals and resets them explicitly.
        val ctx = context(failures = 2, deferrals = 4, lateMs = 7_000L)

        val first = policy.decide(ctx)
        val second = policy.decide(ctx)

        assertEquals(first, second)
        assertEquals(2, ctx.failures)
        assertEquals(4, ctx.deferrals)
    }

    @Test
    fun timingConstantsMatchTheAgreedBudget() {
        assertEquals(10_000L, HealthCheckPolicy.DEFAULT_SETTLE_MS)
        assertEquals(2, HealthCheckPolicy.DEFAULT_MAX_RETRIES)
        assertEquals(5_000L, HealthCheckPolicy.DEFAULT_RETRY_DELAY_MS)
        assertEquals(5_000L, HealthCheckPolicy.DEFAULT_DEFER_DELAY_MS)
        assertEquals(60_000L, HealthCheckPolicy.DEFAULT_DOZE_LATE_MS)
        assertEquals(6, HealthCheckPolicy.DEFAULT_DEFERRAL_COUNT_LIMIT)
        assertEquals(60_000L, HealthCheckPolicy.DEFAULT_DEFERRAL_AGE_LIMIT_MS)
    }

    @Test
    fun dozeOverridesDeferralCapsButNeverLocalRecovery() {
        val ctx = context(inDoze = true, failures = 2, deferrals = 6, deferralAgeMs = 90_000L, lateMs = 61_000L)
        val defer = HealthDecision(HealthDecision.Action.DEFER, 5_000L, HealthCheckPolicy.REASON_IN_DOZE)
        assertEquals(defer, policy.preflightDefer(ctx))
        assertEquals(defer, policy.decide(ctx))
        assertEquals(defer, policy.decide(ctx.copy(physicalKnown = false)))
        assertNull(policy.preflightDefer(ctx.copy(coreDead = true)))
        assertEquals(HealthDecision.Action.SOFT_RESTART, policy.decide(ctx.copy(coreDead = true)).action)
        assertEquals(HealthDecision.Action.FULL_RESTART, policy.decide(ctx.copy(tunDead = true)).action)
    }

    @Test
    fun passiveEvidenceOnlySkipsHealthyTrackedSessions() {
        val idle = context().copy(trafficTrackingAvailable = true)
        val active = idle.copy(proxyTxDelta = 12L, proxyRxDelta = 20L)
        assertEquals(HealthCheckPolicy.REASON_IDLE, policy.passiveSkipReason(idle))
        assertEquals(HealthCheckPolicy.REASON_TRAFFIC_OK, policy.passiveSkipReason(active))
        assertEquals(HealthCheckPolicy.REASON_TRAFFIC_OK, policy.passiveSkipReason(active.copy(proxyTxDelta = 0L)))
        assertNull(policy.passiveSkipReason(active.copy(proxyRxDelta = 0L)))
        assertNull(policy.passiveSkipReason(context()))
        for (ctx in listOf(idle, active)) {
            assertNull(policy.passiveSkipReason(ctx.copy(previousCheckFailed = true)))
            assertNull(policy.passiveSkipReason(ctx.copy(failures = 1)))
            assertNull(policy.passiveSkipReason(ctx.copy(tunDead = true)))
            assertNull(policy.passiveSkipReason(ctx.copy(coreDead = true)))
            assertNull(policy.passiveSkipReason(ctx.copy(inDoze = true)))
        }
    }

    @Test
    fun cancelledRetriesCapAtThirtySeconds() {
        assertEquals(listOf(2_000L, 5_000L, 15_000L, 30_000L, 30_000L), (1..5).map(policy::cancelledDelayMs))
    }

    // ---- Boundaries ----

    @Test
    fun settleWindowBoundaryIsAlreadySettled() {
        // sinceChange == settle is settled; only strictly less defers.
        assertNull(policy.preflightDefer(context(settledMs = 10_000L)))
        assertEquals(HealthDecision.Action.RETRY, policy.decide(context(settledMs = 10_000L)).action)
    }

    @Test
    fun oneMillisecondBeforeTheSettleBoundaryStillDefers() {
        val d = policy.decide(context(settledMs = 9_999L))

        assertEquals(HealthDecision.Action.DEFER, d.action)
        assertEquals(HealthCheckPolicy.REASON_JUST_CHANGED, d.reason)
    }

    @Test
    fun dozeThresholdIsStrictlyMoreThanSixtySeconds() {
        // 60 000 is an ordinary failed probe; 60 001 is a suspended process.
        assertEquals(HealthDecision.Action.RETRY, policy.decide(context(lateMs = 60_000L)).action)

        val late = policy.decide(context(lateMs = 60_001L))
        assertEquals(HealthDecision.Action.SOFT_RESTART, late.action)
        assertEquals(HealthCheckPolicy.REASON_DOZE_RESUME, late.reason)
    }

    // ---- Local failure and unknown-tracker fallbacks ----

    @Test
    fun deadCoreSoftRestartsEvenWithoutAValidatedNetwork() {
        val d = policy.decide(
            context(coreDead = true, physicalValidated = false, lateMs = 100_000L),
        )

        assertEquals(HealthDecision.Action.SOFT_RESTART, d.action)
        assertEquals(HealthCheckPolicy.REASON_CORE_DEAD, d.reason)
        assertEquals(0L, d.delayMs)
    }

    @Test
    fun tunDeadBeatsCoreDeadAndAMissingNetwork() {
        val d = policy.decide(
            context(
                tunDead = true,
                coreDead = true,
                physicalKnown = false,
                physicalValidated = false,
            ),
        )

        assertEquals(HealthDecision.Action.FULL_RESTART, d.action)
        assertEquals(HealthCheckPolicy.REASON_TUN_DEAD, d.reason)
    }

    @Test
    fun preflightDefersFromTheSnapshotWithoutAProbe() {
        assertEquals(
            HealthCheckPolicy.REASON_NO_PHYSICAL,
            policy.preflightDefer(context(physicalKnown = false))?.reason,
        )
        assertEquals(
            HealthCheckPolicy.REASON_JUST_CHANGED,
            policy.preflightDefer(context(settledMs = 5_000L))?.reason,
        )
        assertEquals(
            HealthCheckPolicy.REASON_NOT_VALIDATED,
            policy.preflightDefer(context(physicalValidated = false))?.reason,
        )
    }

    @Test
    fun preflightLetsTheCallerProbeOnAUsableOrLocalFailurePath() {
        assertNull(policy.preflightDefer(context()))
        // Dead TUN/core is a restart, not a network deferral.
        assertNull(policy.preflightDefer(context(tunDead = true, physicalKnown = false)))
        assertNull(policy.preflightDefer(context(coreDead = true, physicalKnown = false)))
    }

    @Test
    fun trackerUnavailableFallsBackToLegacyProbing() {
        // netTracker == null must not look like a lost physical network, or
        // the service would stay ON with a dead core and never restart it.
        val ctx = policy.trackerUnavailableContext(
            failures = 0,
            deferrals = 500,
            lateMs = 0L,
            inDoze = false,
        )

        assertTrue(ctx.physicalKnown)
        assertTrue(ctx.physicalValidated)
        assertNull(policy.preflightDefer(ctx))
        val d = policy.decide(ctx)
        assertEquals(HealthDecision.Action.RETRY, d.action)
        assertEquals(HealthCheckPolicy.REASON_HEALTH_CHECK, d.reason)
    }

    // ---- Failure classification ----

    @Test
    fun classifiesNetworkExceptionTypes() {
        assertEquals(FailureClass.TIMEOUT, policy.classifyFailure(SocketTimeoutException()))
        assertEquals(FailureClass.TIMEOUT, policy.classifyFailure(TimeoutException()))
        assertEquals(FailureClass.REFUSED, policy.classifyFailure(ConnectException()))
        assertEquals(FailureClass.DNS, policy.classifyFailure(UnknownHostException("x.example.com")))
        assertEquals(FailureClass.NO_NETWORK, policy.classifyFailure(NoRouteToHostException()))
        assertEquals(
            FailureClass.NO_NETWORK,
            policy.classifyFailure(SocketException("Network is unreachable")),
        )
    }

    @Test
    fun classifiesMessagesFromTheGoBridge() {
        assertEquals(FailureClass.TUN, policy.classifyFailure(Exception("Туннель не запущен")))
        assertEquals(FailureClass.CANCELLED, policy.classifyFailure(CancellationException("x")))
        assertEquals(FailureClass.CANCELLED, policy.classifyFailure(Exception("Подключение отменено")))
        assertEquals(FailureClass.AUTH, policy.classifyFailure(Exception("401 Unauthorized")))
        assertEquals(FailureClass.TIMEOUT, policy.classifyFailure(Exception("dial host:40301 timeout")))
        assertEquals(FailureClass.TIMEOUT, policy.classifyFailure(Exception("authentication timeout")))
        assertEquals(FailureClass.AUTH, policy.classifyFailure(Exception("authentication failed")))
        assertEquals(FailureClass.OTHER, policy.classifyFailure(Exception("unknown certificate authority")))
        assertEquals(FailureClass.TIMEOUT, policy.classifyFailure(Exception("VLESS: нет ответа от сервера (таймаут)")))
        assertEquals(FailureClass.OTHER, policy.classifyFailure(RuntimeException("boom")))
        assertEquals(FailureClass.OTHER, policy.classifyFailure(null))
    }

    @Test
    fun classifiesRussianRefusalAndNetworkMessages() {
        // The Go core wraps a refused server as "сервер отклонил соединение"
        // (VLESS and the legacy proxy wording); the old "отказано" match
        // missed it, so a refusal was logged as OTHER.
        assertEquals(
            FailureClass.REFUSED,
            policy.classifyFailure(Exception("VLESS: сервер отклонил соединение")),
        )
        assertEquals(
            FailureClass.REFUSED,
            policy.classifyFailure(Exception("Прокси: сервер отклонил соединение")),
        )
        // "нет сети" is not a substring of "нет подключения к сети".
        assertEquals(
            FailureClass.NO_NETWORK,
            policy.classifyFailure(Exception("VLESS: нет подключения к сети")),
        )
        // AUTH stays ahead of REFUSED and "отклонена" is not "отклонил".
        assertEquals(
            FailureClass.AUTH,
            policy.classifyFailure(Exception("VLESS: отклонена авторизация прокси")),
        )
        // TIMEOUT stays ahead of REFUSED for a message that also says "нет ответа".
        assertEquals(
            FailureClass.TIMEOUT,
            policy.classifyFailure(Exception("VLESS: нет ответа от сервера (таймаут)")),
        )
    }

    @Test
    fun classifiesAWrappedCause() {
        val wrapped = RuntimeException("start failed", SocketTimeoutException("read timed out"))

        assertEquals(FailureClass.TIMEOUT, policy.classifyFailure(wrapped))
    }
}
