package io.ashgate.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BlockedRetryPolicyTest {
    @Test
    fun changedAllowlistForcesFullRebuildOnFirstRetry() {
        val decision = BlockedRetryPolicy().onRetryFired(
            1, 15_000L, trackerAvailable = true, physicalKnown = true, tunPresent = true, routingDirty = true,
        )
        assertEquals(BlockedRetryPolicy.FireDecision.Execute(1, 15_000L, full = true), decision)
    }

    @Test
    fun backoffSequenceAndFullRebuildThreshold() {
        val policy = BlockedRetryPolicy()

        val p1 = policy.nextSchedule()
        assertEquals(1, p1.attempt)
        assertEquals(15_000L, p1.delayMs)
        assertEquals(120_000L, p1.maxDelayMs)
        val d1 = policy.onRetryFired(p1.attempt, p1.delayMs, trackerAvailable = true, physicalKnown = true, tunPresent = true)
        assertEquals(BlockedRetryPolicy.FireDecision.Execute(1, 15_000L, full = false), d1)

        val p2 = policy.nextSchedule()
        assertEquals(2, p2.attempt)
        assertEquals(30_000L, p2.delayMs)
        val d2 = policy.onRetryFired(p2.attempt, p2.delayMs, trackerAvailable = true, physicalKnown = true, tunPresent = true)
        assertEquals(BlockedRetryPolicy.FireDecision.Execute(2, 30_000L, full = false), d2)

        val p3 = policy.nextSchedule()
        assertEquals(3, p3.attempt)
        assertEquals(60_000L, p3.delayMs)
        val d3 = policy.onRetryFired(p3.attempt, p3.delayMs, trackerAvailable = true, physicalKnown = true, tunPresent = true)
        assertEquals(BlockedRetryPolicy.FireDecision.Execute(3, 60_000L, full = true), d3)

        val p4 = policy.nextSchedule()
        assertEquals(4, p4.attempt)
        assertEquals(120_000L, p4.delayMs)
        val d4 = policy.onRetryFired(p4.attempt, p4.delayMs, trackerAvailable = true, physicalKnown = true, tunPresent = true)
        assertEquals(BlockedRetryPolicy.FireDecision.Execute(4, 120_000L, full = true), d4)

        val p5 = policy.nextSchedule()
        assertEquals(5, p5.attempt)
        assertEquals(120_000L, p5.delayMs)
    }

    @Test
    fun lostTunForcesFullRebuildEvenOnFirstAttempt() {
        val policy = BlockedRetryPolicy()
        val plan = policy.nextSchedule()

        val decision = policy.onRetryFired(
            attempt = plan.attempt,
            delayMs = plan.delayMs,
            trackerAvailable = true,
            physicalKnown = true,
            tunPresent = false,
        )

        assertEquals(BlockedRetryPolicy.FireDecision.Execute(1, 15_000L, full = true), decision)
    }

    @Test
    fun seededAndSameValidatedCallbacksNeverUnblockAlreadyValidatedNetwork() {
        val policy = BlockedRetryPolicy()
        val tracker = NetworkChangeTracker(clock = { 0L })

        val seeded = tracker.onAvailable("net-1", validated = true)
        assertEquals(NetworkChangeTracker.Kind.SEEDED, seeded.kind)
        val seededAction = policy.onBlockedNetworkEvent(seeded)
        assertFalse(seededAction.shouldRestart)
        assertFalse(seededAction.shouldScheduleRetry)

        val rssiUpdate = tracker.onCapabilitiesChanged("net-1", validated = true)
        assertEquals(NetworkChangeTracker.Kind.SAME, rssiUpdate.kind)
        val sameAction = policy.onBlockedNetworkEvent(rssiUpdate)
        assertFalse(sameAction.shouldRestart)
        assertFalse(sameAction.shouldScheduleRetry)
    }

    @Test
    fun seededFromCapabilitiesWhenAvailableDroppedNeverUnblocksAlreadyValidatedNetwork() {
        val policy = BlockedRetryPolicy()
        val tracker = NetworkChangeTracker(clock = { 0L })

        val seeded = tracker.onCapabilitiesChanged("net-1", validated = true)
        assertEquals(NetworkChangeTracker.Kind.SEEDED, seeded.kind)
        assertFalse(policy.onBlockedNetworkEvent(seeded).shouldRestart)

        val same = tracker.onCapabilitiesChanged("net-1", validated = true)
        assertEquals(NetworkChangeTracker.Kind.SAME, same.kind)
        assertFalse(policy.onBlockedNetworkEvent(same).shouldRestart)
    }

    @Test
    fun unvalidatedNetworkValidatingUnblocksOnceAndResetsBackoff() {
        val policy = BlockedRetryPolicy()
        val tracker = NetworkChangeTracker(clock = { 0L })

        val p1 = policy.nextSchedule()
        policy.onRetryFired(p1.attempt, p1.delayMs, trackerAvailable = true, physicalKnown = true, tunPresent = true)
        assertEquals(1, policy.attemptCount)

        val seeded = tracker.onAvailable("net-1", validated = false)
        assertEquals(NetworkChangeTracker.Kind.SEEDED, seeded.kind)
        assertFalse(policy.onBlockedNetworkEvent(seeded).shouldRestart)

        val validated = tracker.onCapabilitiesChanged("net-1", validated = true)
        assertEquals(NetworkChangeTracker.Kind.VALIDATED, validated.kind)
        val action = policy.onBlockedNetworkEvent(validated)
        assertTrue(action.shouldRestart)
        assertEquals(TunnelLogRules.NETWORK_VALIDATED, action.restartReason)
        assertEquals(0, policy.attemptCount)

        // Subsequent RSSI/bandwidth updates on the same validated network stay on backoff.
        val rssi = tracker.onCapabilitiesChanged("net-1", validated = true)
        assertEquals(NetworkChangeTracker.Kind.SAME, rssi.kind)
        assertFalse(policy.onBlockedNetworkEvent(rssi).shouldRestart)
    }

    @Test
    fun api24UnvalidatedNetworkValidatingUnblocksOnceAndIgnoresSubsequentSame() {
        val policy = BlockedRetryPolicy()
        val tracker = NetworkChangeTracker(selectBest = true, clock = { 0L })

        val seeded = tracker.onAvailable("net-1", validated = false, transport = "WIFI")
        assertEquals(NetworkChangeTracker.Kind.SEEDED, seeded.kind)
        assertFalse(policy.onBlockedNetworkEvent(seeded).shouldRestart)

        val validated = tracker.onCapabilitiesChanged("net-1", validated = true, transport = "WIFI")
        assertEquals(NetworkChangeTracker.Kind.VALIDATED, validated.kind)
        val action = policy.onBlockedNetworkEvent(validated)
        assertTrue(action.shouldRestart)
        assertEquals(TunnelLogRules.NETWORK_VALIDATED, action.restartReason)

        val same = tracker.onCapabilitiesChanged("net-1", validated = true, transport = "WIFI")
        assertEquals(NetworkChangeTracker.Kind.SAME, same.kind)
        assertFalse(policy.onBlockedNetworkEvent(same).shouldRestart)
    }

    @Test
    fun validatedWithPendingRestartDefersToTracker() {
        var now = 0L
        val policy = BlockedRetryPolicy()
        val tracker = NetworkChangeTracker(settleMs = 1000L, clock = { now })
        tracker.onAvailable("net-1", validated = true)

        now = 100L
        tracker.onAvailable("net-2", validated = false)

        // Validated before settleMs finishes: pendingRestart is still true, so
        // VALIDATED must not emit a duplicate NETWORK_VALIDATED restart.
        now = 500L
        val validated = tracker.onCapabilitiesChanged("net-2", validated = true)
        assertEquals(NetworkChangeTracker.Kind.VALIDATED, validated.kind)
        assertFalse(validated.restart)
        assertTrue(validated.pendingRestart)
        assertFalse(policy.onBlockedNetworkEvent(validated).shouldRestart)
    }

    @Test
    fun retryDefersWithoutBurningBackoffWhenTrackerReportsNoPhysicalNetwork() {
        val policy = BlockedRetryPolicy()

        val p1 = policy.nextSchedule()
        assertEquals(1, p1.attempt)
        assertEquals(15_000L, p1.delayMs)

        val deferred = policy.onRetryFired(
            attempt = p1.attempt,
            delayMs = p1.delayMs,
            trackerAvailable = true,
            physicalKnown = false,
            tunPresent = true,
        )
        assertEquals(
            BlockedRetryPolicy.FireDecision.Defer(1, 15_000L, TunnelLogRules.NO_PHYSICAL),
            deferred,
        )
        assertTrue(policy.deferredNoPhysical)
        assertEquals(0, policy.attemptCount)

        // Next schedule still starts at 15s (attempt 1) since no attempt executed.
        val retryAfterDefer = policy.nextSchedule()
        assertEquals(1, retryAfterDefer.attempt)
        assertEquals(15_000L, retryAfterDefer.delayMs)
    }

    @Test
    fun retryProceedsNormallyWhenTrackerUnavailable() {
        val policy = BlockedRetryPolicy()
        val plan = policy.nextSchedule()

        val decision = policy.onRetryFired(
            attempt = plan.attempt,
            delayMs = plan.delayMs,
            trackerAvailable = false,
            physicalKnown = false,
            tunPresent = true,
        )

        assertEquals(BlockedRetryPolicy.FireDecision.Execute(1, 15_000L, full = false), decision)
        assertFalse(policy.deferredNoPhysical)
        assertEquals(1, policy.attemptCount)
    }

    @Test
    fun lostActivePausesWithoutBurningBackoffAndReturningNetworkRestartsViaSwitched() {
        var now = 0L
        val policy = BlockedRetryPolicy()
        val tracker = NetworkChangeTracker(settleMs = 1000L, tombstoneMs = 2000L, clock = { now })

        tracker.onAvailable("net-1", validated = true)
        val p1 = policy.nextSchedule()
        policy.onRetryFired(p1.attempt, p1.delayMs, trackerAvailable = true, physicalKnown = true, tunPresent = true)
        assertEquals(1, policy.attemptCount)

        // Schedule attempt 2 (30s), then active network is lost before timer fires.
        policy.nextSchedule()
        now = 100L
        val lost = tracker.onLost("net-1")
        assertEquals(NetworkChangeTracker.Kind.LOST_ACTIVE, lost.kind)
        assertFalse(lost.snapshot.known)
        assertTrue(policy.onLostActiveWhileBlocked())
        assertFalse(policy.onLostActiveWhileBlocked()) // idempotent
        assertEquals(1, policy.attemptCount)

        // Same netId returns after tombstone via onCapabilitiesChanged: tracker
        // emits SWITCHED restart once settleMs passes.
        now = 2500L
        val returned = tracker.onCapabilitiesChanged("net-1", validated = true)
        assertEquals(NetworkChangeTracker.Kind.SWITCHED, returned.kind)
        assertFalse(returned.restart)
        assertTrue(returned.pendingRestart)

        now = 3500L
        val tick = tracker.tick()
        assertEquals(NetworkChangeTracker.Kind.SWITCHED, tick?.kind)
        assertEquals(true, tick?.restart)
        assertEquals(NetworkChangeTracker.REASON_NETWORK_CHANGE, tick?.restartReason)
    }

    @Test
    fun seededAfterOfflineDeferralUnblocksValidatedOrSchedulesRetryIfUnvalidated() {
        val policy = BlockedRetryPolicy()
        val tracker = NetworkChangeTracker(clock = { 0L })

        // fail() happened while offline; timer fired and deferred with no_physical.
        val p1 = policy.nextSchedule()
        val deferred = policy.onRetryFired(
            attempt = p1.attempt,
            delayMs = p1.delayMs,
            trackerAvailable = true,
            physicalKnown = false,
            tunPresent = true,
        )
        assertTrue(deferred is BlockedRetryPolicy.FireDecision.Defer)
        assertTrue(policy.deferredNoPhysical)

        // Validated physical network arrives as SEEDED -> immediate unblock.
        val seededValidated = tracker.onAvailable("net-1", validated = true)
        assertEquals(NetworkChangeTracker.Kind.SEEDED, seededValidated.kind)
        val action = policy.onBlockedNetworkEvent(seededValidated)
        assertTrue(action.shouldRestart)
        assertEquals(TunnelLogRules.NETWORK_CHANGE, action.restartReason)
        assertFalse(policy.deferredNoPhysical)

        // Second scenario: deferred offline, then unvalidated SEEDED arrives ->
        // schedule normal backoff retry (and VALIDATED can still unblock earlier).
        val tracker2 = NetworkChangeTracker(clock = { 0L })
        val p2 = policy.nextSchedule()
        policy.onRetryFired(p2.attempt, p2.delayMs, trackerAvailable = true, physicalKnown = false, tunPresent = true)
        val seededUnvalidated = tracker2.onAvailable("net-2", validated = false)
        val action2 = policy.onBlockedNetworkEvent(seededUnvalidated)
        assertFalse(action2.shouldRestart)
        assertNull(action2.restartReason)
        assertTrue(action2.shouldScheduleRetry)
        assertFalse(policy.deferredNoPhysical)
    }
}
