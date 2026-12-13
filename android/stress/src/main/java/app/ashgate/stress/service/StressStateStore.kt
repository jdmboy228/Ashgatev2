package app.ashgate.stress.service

import app.ashgate.stress.model.LogEntry
import app.ashgate.stress.security.ReportSanitizer
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Thread-safe, pure-Kotlin state and log store for [StressService].
 *
 * Uses an O(1) bounded [ArrayDeque] ring buffer ([MAX_LOGS]) with lazy immutable
 * snapshot materialization so burst logging without active UI listeners does not
 * copy 2000 elements per log line (P16).
 *
 * Lock-order invariant: [notifyListeners] is ALWAYS invoked strictly outside
 * both [runLock] and [logLock], preventing deadlocks when a listener triggers
 * reentrant reads or state updates.
 */
internal class StressStateStore(
    private val maxLogs: Int = MAX_LOGS,
    private val nowMs: () -> Long = System::currentTimeMillis
) {
    private val runLock = Any()
    private val logLock = Any()
    private val cancelRequested = AtomicBoolean(false)
    private val listeners = CopyOnWriteArrayList<(StressService.UiState) -> Unit>()
    private val logBuffer = ArrayDeque<LogEntry>(maxLogs)

    @Volatile
    private var state = StressService.UiState()

    @Volatile
    private var logsDirty = false

    fun currentState(): StressService.UiState {
        if (!logsDirty) return state
        return synchronized(logLock) {
            materializeStateLocked()
        }
    }

    fun isCancelRequested(): Boolean = cancelRequested.get()

    fun requestCancel() {
        cancelRequested.set(true)
    }

    fun addListener(listener: (StressService.UiState) -> Unit) {
        listeners.addIfAbsent(listener)
    }

    fun removeListener(listener: (StressService.UiState) -> Unit) {
        listeners.remove(listener)
    }

    /**
     * Atomically transitions from idle to running. When already running, appends
     * a warning log instead. Listeners are notified strictly after releasing locks.
     */
    fun tryBeginRun(alreadyRunningTag: String, alreadyRunningMessage: String): Boolean {
        val snapshotToNotify: StressService.UiState?
        val started: Boolean
        synchronized(runLock) {
            synchronized(logLock) {
                if (state.isRunning) {
                    started = false
                    appendLogLocked("W", alreadyRunningTag, alreadyRunningMessage)
                    snapshotToNotify = if (listeners.isNotEmpty()) materializeStateLocked() else null
                } else {
                    cancelRequested.set(false)
                    started = true
                    val base = if (listeners.isNotEmpty()) materializeStateLocked() else state
                    state = base.copy(
                        isRunning = true,
                        currentPhase = "Подготовка...",
                        results = emptyMap(),
                        windowSummary = null,
                        loadMetrics = null
                    )
                    snapshotToNotify = if (listeners.isNotEmpty()) state else null
                }
            }
        }
        snapshotToNotify?.let(::notifyListeners)
        return started
    }

    fun appendLog(level: String, tag: String, rawMessage: String) {
        val clean = ReportSanitizer.sanitizeText(rawMessage)
        val entry = LogEntry(
            timestampMs = nowMs(),
            level = level,
            tag = tag,
            message = clean
        )
        val snapshotToNotify = synchronized(logLock) {
            appendLogEntryLocked(entry)
            if (listeners.isNotEmpty()) materializeStateLocked() else null
        }
        snapshotToNotify?.let(::notifyListeners)
    }

    fun clearLogs() {
        val snapshotToNotify = synchronized(logLock) {
            logBuffer.clear()
            logsDirty = false
            state = state.copy(logs = emptyList())
            if (listeners.isNotEmpty()) state else null
        }
        snapshotToNotify?.let(::notifyListeners)
    }

    fun logsSnapshot(): List<LogEntry> = synchronized(logLock) {
        materializeStateLocked().logs
    }

    fun updateState(transform: StressService.UiState.() -> StressService.UiState) {
        val snapshotToNotify = synchronized(logLock) {
            val base = if (listeners.isNotEmpty()) materializeStateLocked() else state
            state = base.transform()
            if (listeners.isNotEmpty()) state else null
        }
        snapshotToNotify?.let(::notifyListeners)
    }

    fun markStopRequested(tag: String, logMessage: String, phase: String = "Остановка..."): Boolean {
        cancelRequested.set(true)
        var snapshotToNotify: StressService.UiState? = null
        val wasRunning: Boolean
        synchronized(logLock) {
            wasRunning = state.isRunning
            if (wasRunning) {
                appendLogLocked("W", tag, logMessage)
                val base = if (listeners.isNotEmpty()) materializeStateLocked() else state
                state = base.copy(currentPhase = phase)
                snapshotToNotify = if (listeners.isNotEmpty()) state else null
            }
        }
        snapshotToNotify?.let(::notifyListeners)
        return wasRunning
    }

    private fun appendLogLocked(level: String, tag: String, rawMessage: String) {
        val clean = ReportSanitizer.sanitizeText(rawMessage)
        val entry = LogEntry(
            timestampMs = nowMs(),
            level = level,
            tag = tag,
            message = clean
        )
        appendLogEntryLocked(entry)
    }

    private fun appendLogEntryLocked(entry: LogEntry) {
        if (logBuffer.size >= maxLogs) {
            logBuffer.removeFirst()
        }
        logBuffer.addLast(entry)
        logsDirty = true
    }

    private fun materializeStateLocked(): StressService.UiState {
        if (logsDirty) {
            state = state.copy(logs = logBuffer.toList())
            logsDirty = false
        }
        return state
    }

    private fun notifyListeners(snapshot: StressService.UiState) {
        for (listener in listeners) {
            listener(snapshot)
        }
    }

    companion object {
        const val MAX_LOGS = 2000
    }
}
