package app.ashgate.stress

import app.ashgate.stress.service.StressService
import app.ashgate.stress.service.StressStateStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Pure-JVM unit tests for [StressStateStore], including the lock-order
 * invariant guaranteeing that listeners are never invoked while holding
 * `runLock` or `logLock`.
 */
class StressStateStoreTest {

    @Test
    fun listenersRunStrictlyOutsideRunLockAndLogLock() {
        val store = StressStateStore(maxLogs = 100)
        val crossThreadCompleted = AtomicInteger(0)
        val reentering = AtomicBoolean(false)

        store.addListener { _ ->
            if (!reentering.compareAndSet(false, true)) return@addListener
            try {
                // Spawn a separate thread that acquires both runLock and logLock.
                // If the notifying thread still held either monitor, this join would deadlock.
                val done = CountDownLatch(1)
                val worker = Thread {
                    store.tryBeginRun("T", "already running")
                    store.appendLog("I", "T", "from-other-thread")
                    store.updateState { copy(currentPhase = "reentrant-ok") }
                    store.clearLogs()
                    crossThreadCompleted.incrementAndGet()
                    done.countDown()
                }
                worker.start()
                assertTrue(
                    "Deadlock detected: listener invoked while StressStateStore lock was held!",
                    done.await(3, TimeUnit.SECONDS)
                )
            } finally {
                reentering.set(false)
            }
        }

        // Exercise every notifying entry point: tryBeginRun (idle + busy), appendLog, updateState, clearLogs, markStopRequested.
        assertTrue(store.tryBeginRun("T", "busy"))
        assertFalse(store.tryBeginRun("T", "busy"))
        store.appendLog("I", "T", "hello")
        store.updateState { copy(currentPhase = "p2") }
        store.clearLogs()
        assertTrue(store.markStopRequested("T", "stopping"))

        assertTrue("Expected cross-thread lock acquisitions to succeed", crossThreadCompleted.get() >= 6)
    }

    @Test
    fun tryBeginRunPreventsConcurrentStartAndLogsWarning() {
        var clock = 1_000L
        val store = StressStateStore(maxLogs = 5, nowMs = { clock++ })

        assertTrue(store.tryBeginRun("StressService", "busy"))
        assertTrue(store.currentState().isRunning)
        assertEquals("Подготовка...", store.currentState().currentPhase)

        assertFalse(store.tryBeginRun("StressService", "busy"))
        assertEquals(1, store.currentState().logs.size)
        assertEquals("W", store.currentState().logs[0].level)
        assertEquals("busy", store.currentState().logs[0].message)
    }

    @Test
    fun appendLogSanitizesCapsAtMaxLogsAndClearLogsEmptiesBuffer() {
        var clock = 5_000L
        val store = StressStateStore(maxLogs = 3, nowMs = { clock++ })

        store.appendLog("I", "T", "ip 198.51.100.42")
        store.appendLog("I", "T", "msg-2")
        store.appendLog("I", "T", "msg-3")
        store.appendLog("I", "T", "msg-4")

        val snap = store.logsSnapshot()
        assertEquals(3, snap.size)
        assertEquals(listOf("msg-2", "msg-3", "msg-4"), snap.map { it.message })

        store.clearLogs()
        assertTrue(store.currentState().logs.isEmpty())
        assertTrue(store.logsSnapshot().isEmpty())
    }

    @Test
    fun markStopRequestedOnlyNotifiesWhenRunning() {
        val store = StressStateStore()
        var notifications = 0
        store.addListener { notifications++ }

        assertFalse(store.markStopRequested("T", "stop"))
        assertTrue(store.isCancelRequested())
        assertEquals(0, notifications)

        assertTrue(store.tryBeginRun("T", "busy"))
        assertFalse(store.isCancelRequested())
        val before = notifications
        assertTrue(store.markStopRequested("T", "stop"))
        assertTrue(store.isCancelRequested())
        assertEquals(before + 1, notifications)
        assertEquals("Остановка...", store.currentState().currentPhase)
    }

    @Test
    fun lazySnapshotMaterializesLatestLogsAfterInterleavedStateUpdates() {
        var clock = 10_000L
        val store = StressStateStore(maxLogs = 4, nowMs = { clock++ })

        // Append logs with zero listeners, interleave updateState, then read currentState().
        store.appendLog("I", "T", "l1")
        store.appendLog("I", "T", "l2")
        store.updateState { copy(currentPhase = "phase-a") }
        store.appendLog("I", "T", "l3")
        store.appendLog("I", "T", "l4")
        store.appendLog("I", "T", "l5")

        val snap = store.currentState()
        assertEquals("phase-a", snap.currentPhase)
        assertEquals(listOf("l2", "l3", "l4", "l5"), snap.logs.map { it.message })
    }
}
