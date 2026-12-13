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
        val m = StressService.Companion::class.java.getDeclaredMethod(
            "appendLog",
            String::class.java,
            String::class.java,
            String::class.java
        )
        m.isAccessible = true
        m.invoke(StressService.Companion, level, tag, rawMessage)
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
        StressService.clearLogs()
        try {
            // Fill to cap first so every subsequent append exercises the 2000-entry ring.
            repeat(2_000) { idx ->
                invokeAppendLog("I", "Bench", "seed-$idx")
            }

            val iters = 3_000
            val t0 = System.nanoTime()
            repeat(iters) { idx ->
                invokeAppendLog("I", "Bench", "msg-$idx")
            }
            val noListenerNs = System.nanoTime() - t0

            var lastSize = 0
            val listener: (StressService.UiState) -> Unit = { st -> lastSize = st.logs.size }
            StressService.addListener(listener)
            val t1 = System.nanoTime()
            try {
                repeat(iters) { idx ->
                    invokeAppendLog("I", "Bench", "with-listener-$idx")
                }
            } finally {
                StressService.removeListener(listener)
            }
            val withListenerNs = System.nanoTime() - t1

            assertEquals(2000, lastSize)
            println(
                "[BENCH] StressService.appendLog noListener=${noListenerNs / iters}ns/op withListener=${withListenerNs / iters}ns/op ($iters iters @ cap=2000)"
            )
        } finally {
            StressService.clearLogs()
        }
    }
}
