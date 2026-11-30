package io.ashgate.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkChangeTrackerTest {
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
        t.onAvailable("net-1", validated = true, ifname = "wlan0", addressSignature = "wlan0|10.255.0.2/24")

        val caps = t.onCapabilitiesChanged("net-2", validated = true)
        assertEquals(NetworkChangeTracker.Kind.SAME, caps.kind)
        assertFalse(caps.restart)

        val link = t.onLinkPropertiesChanged(
            "net-2",
            ifname = "rmnet0",
            addressSignature = "rmnet0|10.255.0.3/24",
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
            addressSignature = "wlan0|10.255.0.2/24",
        )

        now = 10
        val d = t.onLinkPropertiesChanged(
            "net-1",
            ifname = "wlan0",
            addressSignature = "wlan0|10.255.0.3/24",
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
            addressSignature = "wlan0|10.255.0.2/24",
        )

        assertEquals(NetworkChangeTracker.Kind.SAME, d.kind)
        assertFalse(d.restart)
        assertEquals("wlan0|10.255.0.2/24", d.snapshot.addressSignature)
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
            addressSignature = "wlan0|10.255.0.2/24",
        )

        now = 100
        val first = t.onLinkPropertiesChanged(
            "net-1",
            ifname = "wlan0",
            addressSignature = "wlan0|10.255.0.3/24",
        )
        assertTrue(first.restart)
        assertNotNull(t.takePendingRestart())

        now = 1100
        val second = t.onLinkPropertiesChanged(
            "net-1",
            ifname = "wlan0",
            addressSignature = "wlan0|10.255.0.4/24",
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
}
