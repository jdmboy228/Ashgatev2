package io.ashgate.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** A core event's explicit conn_id wins; only an absent key falls back. */
class ConnIdDecisionTest {
    @Test
    fun explicitIdIsUsedAsIs() {
        assertEquals("old-session", ConnIdDecision.resolve(true, "old-session", "new-session"))
    }

    @Test
    fun explicitEmptyIdStaysUnbound() {
        assertNull(ConnIdDecision.resolve(true, "", "new-session"))
        assertNull(ConnIdDecision.resolve(true, null, "new-session"))
    }

    @Test
    fun absentKeyFallsBackToTheCurrentConnection() {
        assertEquals("new-session", ConnIdDecision.resolve(false, null, "new-session"))
        assertNull(ConnIdDecision.resolve(false, null, null))
    }
}
