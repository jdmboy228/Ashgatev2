package io.ashgate.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TunnelLogRulesTest {
    @Test
    fun wasUpOnlyForOn() {
        assertTrue(TunnelLogRules.wasUp("ON"))
        assertFalse(TunnelLogRules.wasUp("STARTING"))
        assertFalse(TunnelLogRules.wasUp("BLOCKED"))
        assertFalse(TunnelLogRules.wasUp("OFF"))
    }

    @Test
    fun explicitStartReasonWinsOverHeuristic() {
        assertEquals(
            TunnelLogRules.PROFILE_SWITCH,
            TunnelLogRules.resolveStartReason("profile_switch", TunnelLogRules.USER_CONNECT),
        )
        assertEquals(
            TunnelLogRules.RULES_CHANGED,
            TunnelLogRules.resolveStartReason("  rules_changed  ", TunnelLogRules.USER_CONNECT),
        )
    }

    @Test
    fun missingExplicitStartReasonFallsBackToHeuristic() {
        assertEquals(
            TunnelLogRules.SYSTEM_START,
            TunnelLogRules.resolveStartReason(null, TunnelLogRules.SYSTEM_START),
        )
        assertEquals(
            TunnelLogRules.USER_RETRY,
            TunnelLogRules.resolveStartReason("", TunnelLogRules.USER_RETRY),
        )
        assertEquals(
            TunnelLogRules.USER_DISCONNECT,
            TunnelLogRules.resolveStartReason("   ", TunnelLogRules.USER_DISCONNECT),
        )
    }

    @Test
    fun reasonOrDefaultIsNeverBlank() {
        assertEquals(TunnelLogRules.VPN_REVOKED, TunnelLogRules.reasonOrDefault("vpn_revoked", "x"))
        assertEquals(TunnelLogRules.USER_DISCONNECT, TunnelLogRules.reasonOrDefault(null, TunnelLogRules.USER_DISCONNECT))
        assertEquals(TunnelLogRules.USER_DISCONNECT, TunnelLogRules.reasonOrDefault("  ", TunnelLogRules.USER_DISCONNECT))
    }
}
