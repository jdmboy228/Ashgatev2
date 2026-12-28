package io.ashgate.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkChangeTrackerTest {
    @Test
    fun lateCallbacksCannotSeedALostNetworkBeforeFirstSelection() {
        for (best in listOf(false, true)) {
            val tracker = NetworkChangeTracker(selectBest = best, clock = { 0L })
            tracker.onLost("lost")
            assertFalse(tracker.onCapabilitiesChanged("lost", true).snapshot.known)
            assertFalse(tracker.onLinkPropertiesChanged("lost", "wifi", "addr", validated = true).snapshot.known)
            assertEquals(NetworkChangeTracker.Kind.SEEDED, tracker.onAvailable("lost", true).kind)
            assertEquals(0, tracker.tombstoneCount())
        }
    }

    @Test
    fun lossesAreBoundedAndUnrelatedCallbacksPruneExpiredTombstones() {
        for (best in listOf(false, true)) {
            var time = 0L
            val tracker = NetworkChangeTracker(selectBest = best, clock = { time })
            repeat(1000) { tracker.onLost("lost-$it") }
            assertEquals(64, tracker.tombstoneCount())
            time = NetworkChangeTracker.DEFAULT_TOMBSTONE_MS - 1
            // Refresh the oldest retained entry so it must move behind the expiring ones.
            tracker.onLost("lost-936")
            time++
            tracker.onAvailable("fresh", true)
            assertEquals(1, tracker.tombstoneCount())
            time += NetworkChangeTracker.DEFAULT_TOMBSTONE_MS
            tracker.onCapabilitiesChanged("fresh", true)
            assertEquals(0, tracker.tombstoneCount())
        }
    }

    @Test
    fun blockedValidationSharesCooldownWithTrackerRestarts() {
        var now = 0L
        val tracker = NetworkChangeTracker(settleMs = 0L, cooldownMs = 5_000L, clock = { now })
        tracker.onAvailable("a", true)
        assertFalse(tracker.claimBlockedRestart("other"))
        assertTrue(tracker.claimBlockedRestart("a"))
        assertFalse(tracker.claimBlockedRestart("a"))
        assertFalse(tracker.onAvailable("b", true).restart)
        now = 5_000L
        assertTrue(tracker.tick()?.restart == true)
        tracker.takePendingRestart()
        assertFalse(tracker.claimBlockedRestart("b"))
        now = 10_000L
        assertTrue(tracker.claimBlockedRestart("b"))
    }

    private var now = 0L

    private fun tracker(
        settleMs: Long = 1000L,
        validationTimeoutMs: Long = 5000L,
        cooldownMs: Long = 5000L,
    ) = NetworkChangeTracker(
        settleMs = settleMs,
        validationTimeoutMs = validationTimeoutMs,
        cooldownMs = cooldownMs,
        clock = { now },
    )

    /** API 24-30 mode: every matching physical network is reported. */
    private fun setTracker(
        settleMs: Long = 1000L,
        validationTimeoutMs: Long = 5000L,
        cooldownMs: Long = 5000L,
        tombstoneMs: Long = 2000L,
    ) = NetworkChangeTracker(
        settleMs = settleMs,
        validationTimeoutMs = validationTimeoutMs,
        cooldownMs = cooldownMs,
        selectBest = true,
        tombstoneMs = tombstoneMs,
        clock = { now },
    )

    @Test
    fun firstPhysicalNetworkSeedsWithoutRestart() {
        val t = tracker()

        val d = t.onAvailable("net-1", validated = false)

        assertEquals(NetworkChangeTracker.Kind.SEEDED, d.kind)
        assertFalse(d.restart)
        assertNull(d.restartReason)
        assertTrue(d.snapshot.known)
        assertEquals("net-1", d.snapshot.netId)
        assertEquals(0L, d.snapshot.sinceChangeMs)
    }

    @Test
    fun sameNetworkIsSameAndNeverRestarts() {
        val t = tracker()
        t.onAvailable("net-1", validated = true)

        now = 10
        val d = t.onAvailable("net-1", validated = true)

        assertEquals(NetworkChangeTracker.Kind.SAME, d.kind)
        assertFalse(d.restart)
        assertFalse(d.pendingRestart)
    }

    @Test
    fun lateCallbacksOfAnotherNetworkDoNotLookLikeASwitch() {
        val t = tracker()
        t.onAvailable("net-1", validated = true, ifname = "wlan0", addressSignature = "wlan0|203.0.113.2/24")

        val caps = t.onCapabilitiesChanged("net-2", validated = true)
        assertEquals(NetworkChangeTracker.Kind.SAME, caps.kind)
        assertFalse(caps.restart)

        val link = t.onLinkPropertiesChanged(
            "net-2",
            ifname = "rmnet0",
            addressSignature = "rmnet0|203.0.113.3/24",
        )
        assertEquals(NetworkChangeTracker.Kind.SAME, link.kind)
        assertFalse(link.restart)
        assertEquals("net-1", t.snapshot().netId)
    }

    @Test
    fun vpnIsIgnoredAndSnapshotIsUntouched() {
        val t = tracker()
        t.onAvailable("net-1", validated = true)
        val before = t.snapshot()

        val d = t.onCapabilitiesChanged("vpn-0", validated = true, vpn = true)

        assertEquals(NetworkChangeTracker.Kind.IGNORED_VPN, d.kind)
        assertFalse(d.restart)
        assertEquals(before, t.snapshot())

        val a = t.onAvailable("vpn-0", validated = true, vpn = true)
        assertEquals(NetworkChangeTracker.Kind.IGNORED_VPN, a.kind)
        assertEquals(before, t.snapshot())
    }

    @Test
    fun switchWithoutValidationWaitsThenValidatedRestarts() {
        val t = tracker(settleMs = 1000L, validationTimeoutMs = 5000L)
        t.onAvailable("net-1", validated = true)

        now = 100
        val switched = t.onAvailable("net-2", validated = false)
        assertEquals(NetworkChangeTracker.Kind.SWITCHED, switched.kind)
        assertFalse(switched.restart)
        assertTrue(switched.pendingRestart)
        assertEquals("net-2", switched.snapshot.netId)

        now = 1100
        val validated = t.onCapabilitiesChanged("net-2", validated = true)
        assertEquals(NetworkChangeTracker.Kind.VALIDATED, validated.kind)
        assertTrue(validated.restart)
        assertEquals(NetworkChangeTracker.REASON_NETWORK_CHANGE, validated.restartReason)
        assertTrue(validated.snapshot.validated)
    }

    @Test
    fun unvalidatedSwitchRestartsAtValidationTimeout() {
        val t = tracker(settleMs = 1000L, validationTimeoutMs = 5000L)
        t.onAvailable("net-1", validated = true)

        now = 100
        val switched = t.onAvailable("net-2", validated = false)
        assertFalse(switched.restart)

        now = 2000
        val early = requireNotNull(t.tick())
        assertFalse(early.restart)

        now = 5100
        val timedOut = requireNotNull(t.tick())
        assertTrue(timedOut.restart)
        assertEquals(NetworkChangeTracker.REASON_NETWORK_CHANGE_UNVALIDATED, timedOut.restartReason)
    }

    @Test
    fun localAddressChangeRestartsEvenOnTheSameNetwork() {
        val t = tracker()
        t.onAvailable(
            "net-1",
            validated = true,
            ifname = "wlan0",
            addressSignature = "wlan0|203.0.113.2/24",
        )

        now = 10
        val d = t.onLinkPropertiesChanged(
            "net-1",
            ifname = "wlan0",
            addressSignature = "wlan0|203.0.113.3/24",
        )

        assertEquals(NetworkChangeTracker.Kind.ADDRESS_CHANGED, d.kind)
        assertTrue(d.restart)
        assertEquals(NetworkChangeTracker.REASON_NETWORK_CHANGE, d.restartReason)
        assertEquals("wlan0", d.snapshot.ifname)
    }

    @Test
    fun firstAddressSignatureNeverCountsAsAChange() {
        val t = tracker()
        t.onAvailable("net-1", validated = true, ifname = "", addressSignature = "")

        now = 10
        val d = t.onLinkPropertiesChanged(
            "net-1",
            ifname = "wlan0",
            addressSignature = "wlan0|203.0.113.2/24",
        )

        assertEquals(NetworkChangeTracker.Kind.SAME, d.kind)
        assertFalse(d.restart)
        assertEquals("wlan0|203.0.113.2/24", d.snapshot.addressSignature)
    }

    @Test
    fun losingTheActiveNetworkForgetsItWithoutRestart() {
        val t = tracker()
        t.onAvailable("net-1", validated = true)

        now = 10
        val d = t.onLost("net-1")

        assertEquals(NetworkChangeTracker.Kind.LOST_ACTIVE, d.kind)
        assertFalse(d.restart)
        assertFalse(t.snapshot().known)
    }

    @Test
    fun otherAndVpnLossesAreNotActive() {
        val t = tracker()
        t.onAvailable("net-1", validated = true)

        val other = t.onLost("net-2")
        assertEquals(NetworkChangeTracker.Kind.LOST_OTHER, other.kind)
        assertFalse(other.restart)
        assertTrue(t.snapshot().known)

        val vpn = t.onLost("vpn-0", vpn = true)
        assertEquals(NetworkChangeTracker.Kind.LOST_OTHER, vpn.kind)
        assertFalse(vpn.restart)
        assertTrue(t.snapshot().known)
    }

    @Test
    fun cooldownSuppressesTheSecondRestartUntilItExpires() {
        val t = tracker(settleMs = 0L, validationTimeoutMs = 5000L, cooldownMs = 5000L)
        t.onAvailable(
            "net-1",
            validated = true,
            ifname = "wlan0",
            addressSignature = "wlan0|203.0.113.2/24",
        )

        now = 100
        val first = t.onLinkPropertiesChanged(
            "net-1",
            ifname = "wlan0",
            addressSignature = "wlan0|203.0.113.3/24",
        )
        assertTrue(first.restart)
        assertNotNull(t.takePendingRestart())

        now = 1100
        val second = t.onLinkPropertiesChanged(
            "net-1",
            ifname = "wlan0",
            addressSignature = "wlan0|203.0.113.4/24",
        )
        assertFalse(second.restart)
        assertTrue(second.pendingRestart)

        now = 5100
        val afterCooldown = requireNotNull(t.tick())
        assertTrue(afterCooldown.restart)
        assertEquals(NetworkChangeTracker.REASON_NETWORK_CHANGE, afterCooldown.restartReason)
    }

    @Test
    fun pendingRestartSurvivesUntilTheCallerTakesIt() {
        val t = tracker(settleMs = 0L, validationTimeoutMs = 5000L)
        t.onAvailable("net-1", validated = true)

        now = 10
        val switched = t.onAvailable("net-2", validated = true)
        assertTrue(switched.restart)

        // The tunnel was STARTING: the service did not consume the restart.
        val again = t.onCapabilitiesChanged("net-2", validated = true)
        assertFalse(again.restart)

        now = 500
        val pending = requireNotNull(t.takePendingRestart())
        assertEquals(NetworkChangeTracker.REASON_NETWORK_CHANGE, pending.reason)
        assertEquals(NetworkChangeTracker.Kind.SWITCHED, pending.kind)
        assertEquals("net-2", pending.netId)

        assertNull(t.takePendingRestart())
    }

    // -----------------------------------------------------------------------
    // API 24-30 mode: every matching physical network is reported
    // -----------------------------------------------------------------------

    @Test
    fun setModePrefersWifiRegardlessOfArrivalOrder() {
        // Cellular first, Wi-Fi last: both are part of the startup burst, so
        // the better transport wins and there is no restart.
        val cellFirst = setTracker()
        val seed = cellFirst.onAvailable("net-cell", validated = true, transport = "CELLULAR")
        assertEquals(NetworkChangeTracker.Kind.SEEDED, seed.kind)
        val switched = cellFirst.onAvailable("net-wifi", validated = true, transport = "WIFI")
        assertFalse(switched.restart)
        assertEquals("net-wifi", cellFirst.snapshot().netId)
        assertEquals("WIFI", cellFirst.selectedTransport())

        // Wi-Fi first, cellular last: the lower-priority arrival changes nothing.
        val wifiFirst = setTracker()
        wifiFirst.onAvailable("net-wifi", validated = true, transport = "WIFI")
        val same = wifiFirst.onAvailable("net-cell", validated = true, transport = "CELLULAR")
        assertEquals(NetworkChangeTracker.Kind.SAME, same.kind)
        assertFalse(same.restart)
        assertEquals("net-wifi", wifiFirst.snapshot().netId)
    }

    @Test
    fun setModeCellularLossWithWifiUpDoesNotRestart() {
        val t = setTracker()
        t.onAvailable("net-wifi", validated = true, transport = "WIFI")
        t.onAvailable("net-cell", validated = true, transport = "CELLULAR")

        now = 2000
        val d = t.onLost("net-cell")

        assertEquals(NetworkChangeTracker.Kind.LOST_OTHER, d.kind)
        assertFalse(d.restart)
        assertEquals("net-wifi", t.snapshot().netId)
        assertEquals("WIFI", t.selectedTransport())
    }

    @Test
    fun setModeWifiLossPromotesCellularAndRestarts() {
        val t = setTracker()
        t.onAvailable("net-wifi", validated = true, transport = "WIFI")
        t.onAvailable("net-cell", validated = true, transport = "CELLULAR")

        now = 2000
        val d = t.onLost("net-wifi")

        assertEquals(NetworkChangeTracker.Kind.SWITCHED, d.kind)
        assertTrue(d.restart)
        assertEquals(NetworkChangeTracker.REASON_NETWORK_CHANGE, d.restartReason)
        assertEquals("net-cell", d.snapshot.netId)
        assertEquals("CELLULAR", t.selectedTransport())

        val pending = requireNotNull(t.takePendingRestart())
        assertEquals(NetworkChangeTracker.REASON_NETWORK_CHANGE, pending.reason)
        assertEquals("net-cell", pending.netId)
    }

    @Test
    fun setModeLateCallbacksFromLostNetworkAreIgnored() {
        val t = setTracker()
        t.onAvailable("net-wifi", validated = true, transport = "WIFI")
        t.onAvailable("net-cell", validated = true, transport = "CELLULAR")

        now = 2000
        t.onLost("net-wifi")
        assertNotNull(t.takePendingRestart())

        val caps = t.onCapabilitiesChanged("net-wifi", validated = true, transport = "WIFI")
        assertEquals(NetworkChangeTracker.Kind.SAME, caps.kind)
        assertFalse(caps.restart)
        assertEquals("net-cell", t.snapshot().netId)

        val link = t.onLinkPropertiesChanged(
            "net-wifi",
            ifname = "wlan0",
            addressSignature = "wlan0|203.0.113.9/24",
            validated = true,
            transport = "WIFI",
        )
        assertEquals(NetworkChangeTracker.Kind.SAME, link.kind)
        assertFalse(link.restart)
        assertEquals("net-cell", t.snapshot().netId)
        assertNull(t.takePendingRestart())
    }

    @Test
    fun setModeAdoptsValidatedNetworkWhoseAvailableWasDropped() {
        val t = setTracker()
        t.onAvailable("net-wifi", validated = true, transport = "WIFI")

        now = 2000
        // No onAvailable for the ethernet network (caps were null then); a
        // validated capability callback adopts it and it wins the selection.
        val adopted = t.onCapabilitiesChanged("net-eth", validated = true, transport = "ETHERNET")
        assertEquals("net-eth", adopted.snapshot.netId)
        assertTrue(adopted.pendingRestart)
        assertEquals("ETHERNET", t.selectedTransport())

        // An unvalidated unknown network is not adopted while one is selected.
        val ignored = t.onCapabilitiesChanged("net-cell", validated = false, transport = "CELLULAR")
        assertEquals(NetworkChangeTracker.Kind.SAME, ignored.kind)
        assertEquals("net-eth", t.snapshot().netId)
    }

    @Test
    fun setModeResetForgetsSelectionAndSet() {
        val t = setTracker()
        t.onAvailable("net-wifi", validated = true, transport = "WIFI")
        t.onAvailable("net-cell", validated = true, transport = "CELLULAR")

        t.reset()

        assertFalse(t.snapshot().known)
        assertEquals("", t.selectedTransport())

        val d = t.onAvailable("net-cell", validated = true, transport = "CELLULAR")
        assertEquals(NetworkChangeTracker.Kind.SEEDED, d.kind)
        assertFalse(d.restart)
        assertEquals("net-cell", d.snapshot.netId)
        assertEquals("CELLULAR", t.selectedTransport())
    }

    @Test
    fun setModeNextCheckInMsHonoursValidationTimeout() {
        val t = setTracker(settleMs = 1000L, validationTimeoutMs = 5000L)
        t.onAvailable("net-cell", validated = false, transport = "CELLULAR")

        now = 2000
        val switched = t.onAvailable("net-wifi", validated = false, transport = "WIFI")
        assertEquals(NetworkChangeTracker.Kind.SWITCHED, switched.kind)
        assertFalse(switched.restart)
        assertEquals(5000L, requireNotNull(t.nextCheckInMs()))

        now = 7000
        val timedOut = requireNotNull(t.tick())
        assertTrue(timedOut.restart)
        assertEquals(NetworkChangeTracker.REASON_NETWORK_CHANGE_UNVALIDATED, timedOut.restartReason)
    }

    @Test
    fun setModeCooldownSuppressesSwitchRestart() {
        val t = setTracker(settleMs = 100L, validationTimeoutMs = 5000L, cooldownMs = 5000L)
        t.onAvailable("net-wifi", validated = true, transport = "WIFI")
        t.onAvailable("net-cell", validated = true, transport = "CELLULAR")

        now = 200
        val promoted = t.onLost("net-wifi")
        assertTrue(promoted.restart)
        assertNotNull(t.takePendingRestart())

        // A better network arrives while the promotion restart is cooling down.
        now = 1000
        val switched = t.onAvailable("net-eth", validated = true, transport = "ETHERNET")
        assertEquals("net-eth", switched.snapshot.netId)
        assertFalse(switched.restart)
        assertTrue(switched.pendingRestart)
        assertEquals(4200L, requireNotNull(t.nextCheckInMs()))

        now = 5200
        val afterCooldown = requireNotNull(t.tick())
        assertTrue(afterCooldown.restart)
        assertEquals(NetworkChangeTracker.REASON_NETWORK_CHANGE, afterCooldown.restartReason)
    }

    @Test
    fun setModeConsumedPendingDoesNotEmitAgain() {
        val t = setTracker(settleMs = 0L)
        t.onAvailable("net-wifi", validated = true, transport = "WIFI")

        now = 2000
        val switched = t.onAvailable("net-eth", validated = true, transport = "ETHERNET")
        assertTrue(switched.restart)
        assertNotNull(t.takePendingRestart())

        val again = t.onCapabilitiesChanged("net-eth", validated = true, transport = "ETHERNET")
        assertEquals(NetworkChangeTracker.Kind.SAME, again.kind)
        assertFalse(again.restart)
        assertFalse(again.pendingRestart)
        assertNull(t.takePendingRestart())
    }

    @Test
    fun capabilitiesAfterValidatedSeededReturnsSameNotValidated() {
        val single = tracker()
        val seedSingle = single.onAvailable("net-1", validated = true)
        assertEquals(NetworkChangeTracker.Kind.SEEDED, seedSingle.kind)
        val capsSingle = single.onCapabilitiesChanged("net-1", validated = true)
        assertEquals(NetworkChangeTracker.Kind.SAME, capsSingle.kind)
        assertFalse(capsSingle.restart)
        assertFalse(capsSingle.pendingRestart)

        val set = setTracker()
        val seedSet = set.onAvailable("net-1", validated = true, transport = "WIFI")
        assertEquals(NetworkChangeTracker.Kind.SEEDED, seedSet.kind)
        val capsSet = set.onCapabilitiesChanged("net-1", validated = true, transport = "WIFI")
        assertEquals(NetworkChangeTracker.Kind.SAME, capsSet.kind)
        assertFalse(capsSet.restart)
        assertFalse(capsSet.pendingRestart)
    }

    @Test
    fun validationTransitionOnSeededNetworkReturnsValidatedOnceInBothModes() {
        val single = tracker()
        assertEquals(NetworkChangeTracker.Kind.SEEDED, single.onAvailable("net-1", validated = false).kind)
        val singleValidated = single.onCapabilitiesChanged("net-1", validated = true)
        assertEquals(NetworkChangeTracker.Kind.VALIDATED, singleValidated.kind)
        assertFalse(singleValidated.restart)
        assertFalse(singleValidated.pendingRestart)
        assertEquals(NetworkChangeTracker.Kind.SAME, single.onCapabilitiesChanged("net-1", validated = true).kind)

        val set = setTracker()
        assertEquals(
            NetworkChangeTracker.Kind.SEEDED,
            set.onAvailable("net-1", validated = false, transport = "WIFI").kind,
        )
        val setValidated = set.onCapabilitiesChanged("net-1", validated = true, transport = "WIFI")
        assertEquals(NetworkChangeTracker.Kind.VALIDATED, setValidated.kind)
        assertFalse(setValidated.restart)
        assertFalse(setValidated.pendingRestart)
        assertEquals(
            NetworkChangeTracker.Kind.SAME,
            set.onCapabilitiesChanged("net-1", validated = true, transport = "WIFI").kind,
        )
    }

    @Test
    fun lostActiveThenSameNetIdReturnsAfterTombstoneTriggersSwitchedRestart() {
        // API 31+ mode
        val single = tracker(settleMs = 1000L)
        single.onAvailable("net-1", validated = true)
        now = 100
        assertEquals(NetworkChangeTracker.Kind.LOST_ACTIVE, single.onLost("net-1").kind)
        assertFalse(single.snapshot().known)

        // Within tombstone, late onCapabilitiesChanged is suppressed.
        now = 500
        assertEquals(NetworkChangeTracker.Kind.SAME, single.onCapabilitiesChanged("net-1", validated = true).kind)
        assertFalse(single.snapshot().known)

        // After tombstone, returning same netId triggers SWITCHED and restarts.
        now = 2500
        val returnedSingle = single.onCapabilitiesChanged("net-1", validated = true)
        assertEquals(NetworkChangeTracker.Kind.SWITCHED, returnedSingle.kind)
        assertTrue(returnedSingle.snapshot.known)
        assertTrue(returnedSingle.pendingRestart)
        now = 3500
        val singleTick = requireNotNull(single.tick())
        assertTrue(singleTick.restart)
        assertEquals(NetworkChangeTracker.REASON_NETWORK_CHANGE, singleTick.restartReason)

        // API 24-30 mode
        now = 0
        val set = setTracker(settleMs = 1000L, tombstoneMs = 2000L)
        set.onAvailable("net-1", validated = true, transport = "WIFI")
        now = 100
        assertEquals(NetworkChangeTracker.Kind.LOST_ACTIVE, set.onLost("net-1").kind)
        assertFalse(set.snapshot().known)

        now = 2500
        val returnedSet = set.onCapabilitiesChanged("net-1", validated = true, transport = "WIFI")
        assertEquals(NetworkChangeTracker.Kind.SWITCHED, returnedSet.kind)
        assertTrue(returnedSet.snapshot.known)
        assertTrue(returnedSet.pendingRestart)
        now = 3500
        val setTick = requireNotNull(set.tick())
        assertTrue(setTick.restart)
        assertEquals(NetworkChangeTracker.REASON_NETWORK_CHANGE, setTick.restartReason)
    }
}
