package io.ashgate.android

/**
 * Coordinates the ANR watchdog thread with foreground transitions so the thread
 * blocks cleanly via [Object.wait] in the background (0 wakeups) instead of
 * polling on a periodic `Thread.sleep` timer.
 *
 * Pure Kotlin: no `android.*` imports, so it runs in plain JVM tests.
 */
internal class AnrWatchdogGate {
    private val lock = Object()

    @Volatile
    private var foreground = false

    val isForeground: Boolean
        get() = foreground

    fun setForeground(value: Boolean) {
        synchronized(lock) {
            if (foreground == value) return
            foreground = value
            if (value) {
                lock.notifyAll()
            }
        }
    }

    /** Blocks until [isForeground] becomes true or the thread is interrupted. */
    @Throws(InterruptedException::class)
    fun awaitForeground() {
        synchronized(lock) {
            while (!foreground) {
                lock.wait()
            }
        }
    }
}
