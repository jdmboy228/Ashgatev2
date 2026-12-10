package io.ashgate.android

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AnrWatchdogGateTest {
    @Test
    fun blocksWithZeroWakeupsInBackgroundAndWakesOnForeground() {
        val gate = AnrWatchdogGate()
        assertFalse(gate.isForeground)

        val wakeups = AtomicInteger(0)
        val wokeLatch = CountDownLatch(1)
        val worker = Thread {
            try {
                gate.awaitForeground()
                wakeups.incrementAndGet()
                wokeLatch.countDown()
            } catch (_: InterruptedException) {
            }
        }
        worker.isDaemon = true
        worker.start()

        // While in the background, awaitForeground must stay parked with 0 wakeups.
        Thread.sleep(100)
        assertEquals(0, wakeups.get())

        // Transitioning to foreground wakes the parked thread immediately.
        gate.setForeground(true)
        assertTrue(wokeLatch.await(1, TimeUnit.SECONDS))
        assertEquals(1, wakeups.get())
        assertTrue(gate.isForeground)

        gate.setForeground(false)
        assertFalse(gate.isForeground)
        worker.join(1000)
    }
}
