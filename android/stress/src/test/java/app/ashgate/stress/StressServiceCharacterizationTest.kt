package app.ashgate.stress

import app.ashgate.stress.service.StressService
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Characterization tests and JVM microbenchmark for [StressService]'s companion
 * state/log management prior to extracting `StressStateStore.kt` in S1 and
 * switching to `ArrayDeque(2000)` in P16.
 */
class StressServiceCharacterizationTest {

    private fun invokeAppendLog(level: String, tag: String, rawMessage: String) {
        StressService.stateStore.appendLog(level, tag, rawMessage)
    }

    @Test
    fun appendLogSanitizesCapsAt2000AndNotifiesListeners() {
        val seen = CopyOnWriteArrayList<Int>()
        val listener: (StressService.UiState) -> Unit = { st -> seen.add(st.logs.size) }
        StressService.clearLogs()
        StressService.addListener(listener)
        try {
            invokeAppendLog("I", "Test", "Connected via 198.51.100.42 token=mysecret")
            val logs = StressService.currentState().logs
            assertEquals(1, logs.size)
            assertFalse(logs[0].message.contains("198.51.100.42"))
            assertFalse(logs[0].message.contains("mysecret"))
            assertTrue(seen.isNotEmpty())

            // Exceed 2000 cap -> oldest entries evicted in FIFO order.
            repeat(2_010) { idx ->
                invokeAppendLog("I", "Test", "line-$idx")
            }
            val capped = StressService.currentState().logs
            assertEquals(2000, capped.size)
            assertEquals("line-10", capped.first().message)
            assertEquals("line-2009", capped.last().message)
        } finally {
            StressService.removeListener(listener)
            StressService.clearLogs()
        }
    }

    @Test
    fun benchmarkStressServiceAppendLog() {
        val maxLogs = 2_000
        val iters = 3_000

        // Same-JVM legacy baseline: copies 2000-element ArrayList on every appendLog (pre-P16).
        val legacyLock = Any()
        var legacyLogs: List<app.ashgate.stress.model.LogEntry> = emptyList()
        fun legacyAppend(msg: String) {
            val clean = app.ashgate.stress.security.ReportSanitizer.sanitizeText(msg)
            val entry = app.ashgate.stress.model.LogEntry(System.currentTimeMillis(), "I", "Bench", clean)
            synchronized(legacyLock) {
                val updated = ArrayList<app.ashgate.stress.model.LogEntry>(minOf(legacyLogs.size + 1, maxLogs))
                if (legacyLogs.size >= maxLogs) {
                    updated.addAll(legacyLogs.subList(legacyLogs.size - maxLogs + 1, legacyLogs.size))
                } else {
                    updated.addAll(legacyLogs)
                }
                updated.add(entry)
                legacyLogs = updated
            }
        }

        StressService.clearLogs()
        try {
            // Seed both to cap=2000 so every measured call exercises eviction at cap.
            repeat(maxLogs) { idx ->
                legacyAppend("seed-$idx")
                invokeAppendLog("I", "Bench", "seed-$idx")
            }

            // Warmup
            repeat(500) { idx ->
                legacyAppend("warm-$idx")
                invokeAppendLog("I", "Bench", "warm-$idx")
            }

            var beforeNs = 0L
            var afterNoListenerNs = 0L
            val rounds = 3
            val perRound = iters / rounds
            repeat(rounds) { r ->
                val t0 = System.nanoTime()
                repeat(perRound) { i -> legacyAppend("msg-$r-$i") }
                beforeNs += System.nanoTime() - t0

                val t1 = System.nanoTime()
                repeat(perRound) { i -> invokeAppendLog("I", "Bench", "msg-$r-$i") }
                afterNoListenerNs += System.nanoTime() - t1
            }

            // Also isolate pure ring-buffer storage cost (without regex sanitization) before vs after.
            val ringEntries = Array(iters) { idx ->
                app.ashgate.stress.model.LogEntry(idx.toLong(), "I", "Bench", "clean-$idx")
            }
            var legacyRing = ArrayList<app.ashgate.stress.model.LogEntry>(maxLogs).apply {
                repeat(maxLogs) { add(ringEntries[0]) }
            }
            val dequeRing = ArrayDeque<app.ashgate.stress.model.LogEntry>(maxLogs).apply {
                repeat(maxLogs) { addLast(ringEntries[0]) }
            }
            val tRing0 = System.nanoTime()
            for (e in ringEntries) {
                val next = ArrayList<app.ashgate.stress.model.LogEntry>(maxLogs)
                next.addAll(legacyRing.subList(1, legacyRing.size))
                next.add(e)
                legacyRing = next
            }
            val ringBeforeNs = System.nanoTime() - tRing0

            val tRing1 = System.nanoTime()
            for (e in ringEntries) {
                if (dequeRing.size >= maxLogs) dequeRing.removeFirst()
                dequeRing.addLast(e)
            }
            val ringAfterNs = System.nanoTime() - tRing1

            assertEquals(maxLogs, legacyLogs.size)
            assertEquals(maxLogs, StressService.currentState().logs.size)
            assertEquals(maxLogs, legacyRing.size)
            assertEquals(maxLogs, dequeRing.size)
            println(
                "[BENCH] StressStateStore.appendLog before=${beforeNs / iters}ns/op after=${afterNoListenerNs / iters}ns/op | " +
                    "ringOnly before=${ringBeforeNs / iters}ns/op after=${ringAfterNs / iters}ns/op ($iters iters @ cap=$maxLogs)"
            )
        } finally {
            StressService.clearLogs()
        }
    }
}
