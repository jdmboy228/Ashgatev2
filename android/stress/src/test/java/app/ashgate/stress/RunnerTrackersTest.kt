package app.ashgate.stress

import app.ashgate.stress.checks.RecoveryTracker
import app.ashgate.stress.checks.WindowScheduleTracker
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Pure-JVM unit tests for [RecoveryTracker] and [WindowScheduleTracker]. */
class RunnerTrackersTest {

    @Test
    fun recoveryTrackerIgnoresShortFailureBurstsAndTracksMaxRecovery() {
        val tracker = RecoveryTracker(failureThreshold = 3)
        assertNull(tracker.maxRecoveryMs())

        // 2 failures < threshold -> no hiccup recorded
        tracker.recordOutcome(false, nowMs = 1_000L)
        tracker.recordOutcome(false, nowMs = 1_100L)
        tracker.recordOutcome(true, nowMs = 1_500L)
        assertNull(tracker.maxRecoveryMs())

        // 3 failures start hiccup at the 3rd failure (t=2_200L); recovery at t=2_850L -> 650 ms
        tracker.recordOutcome(false, nowMs = 2_000L)
        tracker.recordOutcome(false, nowMs = 2_100L)
        tracker.recordOutcome(false, nowMs = 2_200L)
        tracker.recordOutcome(false, nowMs = 2_400L) // hiccupStartMs stays 2_200L
        tracker.recordOutcome(true, nowMs = 2_850L)
        assertEquals(650L, tracker.maxRecoveryMs())

        // Shorter second hiccup (200 ms) does not overwrite max (650 ms)
        tracker.recordOutcome(false, nowMs = 3_000L)
        tracker.recordOutcome(false, nowMs = 3_100L)
        tracker.recordOutcome(false, nowMs = 3_200L)
        tracker.recordOutcome(true, nowMs = 3_400L)
        assertEquals(650L, tracker.maxRecoveryMs())

        // Longer third hiccup (1_200 ms) becomes new max
        tracker.recordOutcome(false, nowMs = 4_000L)
        tracker.recordOutcome(false, nowMs = 4_100L)
        tracker.recordOutcome(false, nowMs = 4_200L)
        tracker.recordOutcome(true, nowMs = 5_400L)
        assertEquals(1_200L, tracker.maxRecoveryMs())
    }

    @Test
    fun windowScheduleTrackerAccumulatesVpnAbsenceAndEmitsFourPromptsOnce() {
        val start = 10_000L
        val duration = 40_000L // prompts at +1s (11_000), +10s (20_000), +20s (30_000), +30s (40_000)
        val tracker = WindowScheduleTracker(startedAtMs = start, durationMsTarget = duration, initialVpnActive = true)

        assertFalse(tracker.isFinished(start))
        assertEquals(40L, tracker.remainingSec(start))
        assertEquals(0L, tracker.vpnAbsentDurationMs())

        // Tick at +500ms with VPN ON -> no prompts, 0ms absent
        assertTrue(tracker.advance(start + 500L, currentVpnActive = true).isEmpty())
        assertEquals(0L, tracker.vpnAbsentDurationMs())

        // Tick at +1_000ms with VPN OFF -> 500ms absent (transition interval), prompt #1 fires
        val p1 = tracker.advance(start + 1_000L, currentVpnActive = false)
        assertEquals(listOf(WindowScheduleTracker.PROMPTS[0]), p1)
        assertEquals(500L, tracker.vpnAbsentDurationMs())

        // Tick at +1_500ms with VPN ON -> lastVpnActive was false, so +500ms absent (total 1_000ms), no new prompts
        assertTrue(tracker.advance(start + 1_500L, currentVpnActive = true).isEmpty())
        assertEquals(1_000L, tracker.vpnAbsentDurationMs())

        // Jump to +21_000ms with VPN ON -> both 25% and 50% prompts fire once, absent stays 1_000ms
        val p23 = tracker.advance(start + 21_000L, currentVpnActive = true)
        assertEquals(listOf(WindowScheduleTracker.PROMPTS[1], WindowScheduleTracker.PROMPTS[2]), p23)
        assertEquals(1_000L, tracker.vpnAbsentDurationMs())

        // +30_000ms -> 75% prompt fires once
        val p4 = tracker.advance(start + 30_000L, currentVpnActive = true)
        assertEquals(listOf(WindowScheduleTracker.PROMPTS[3]), p4)
        assertEquals(10L, tracker.remainingSec(start + 30_000L))

        // Repeat tick at +35_000ms -> no duplicate prompts
        assertTrue(tracker.advance(start + 35_000L, currentVpnActive = true).isEmpty())
        assertFalse(tracker.isFinished(start + 39_999L))
        assertTrue(tracker.isFinished(start + 40_000L))
        assertEquals(0L, tracker.remainingSec(start + 45_000L))
    }
}
