package io.ashgate.android

import io.ashgate.android.TunnelService.State
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnStatusTest {
    @Test fun alwaysOnAloneDoesNotImplyLockdown() {
        val status = vpnStatus(State.ON, true, false, alwaysOn = true, lockdown = false)
        assertTrue(status.interfaceUp)
        assertEquals(ProxyStatus.RUNNING, status.proxy)
        assertEquals(true, status.alwaysOn)
        assertEquals(Lockdown.DISABLED, status.lockdown)
    }

    @Test fun unavailablePlatformQueriesStayUnknown() {
        val status = vpnStatus(State.ON, true, false, null, null)
        assertNull(status.alwaysOn)
        assertEquals(Lockdown.UNKNOWN, status.lockdown)
        assertEquals(Lockdown.UNKNOWN, vpnStatus(State.ON, true, false, true, null).lockdown)
    }

    @Test fun blockedKeepsTheInterfaceAndStopsXrayRegardlessOfPolicy() {
        for (enabled in listOf(false, true)) {
            val status = vpnStatus(State.BLOCKED, true, false, true, enabled)
            assertTrue(status.interfaceUp)
            assertEquals(ProxyStatus.STOPPED, status.proxy)
            assertEquals(if (enabled) Lockdown.ENABLED else Lockdown.DISABLED, status.lockdown)
        }
    }

    @Test fun failedProbeDoesNotRemoveTheInterfaceOrLockdown() {
        val status = vpnStatus(State.ON, true, true, true, true)
        assertTrue(status.interfaceUp)
        assertEquals(ProxyStatus.CHECK_FAILED, status.proxy)
        assertEquals(Lockdown.ENABLED, status.lockdown)
    }

    @Test fun offDiscardsStaleInterfaceAndProbeState() {
        val status = vpnStatus(State.OFF, true, true, null, null)
        assertFalse(status.interfaceUp)
        assertEquals(ProxyStatus.STOPPED, status.proxy)
    }
}
