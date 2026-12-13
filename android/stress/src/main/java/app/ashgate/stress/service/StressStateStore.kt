package app.ashgate.stress.service

import app.ashgate.stress.model.LogEntry
import app.ashgate.stress.security.ReportSanitizer
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Thread-safe, pure-Kotlin state and log store for [StressService].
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

    @Volatile
    private var state = StressService.UiState()

    fun currentState(): StressService.UiState = state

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
        val snapshotToNotify: StressService.UiState
        val started: Boolean
        synchronized(runLock) {
            synchronized(logLock) {
                if (state.isRunning) {
                    started = false
                    snapshotToNotify = appendLogLocked("W", alreadyRunningTag, alreadyRunningMessage)
                } else {
                    cancelRequested.set(false)
                    started = true
                    state = state.copy(
                        isRunning = true,
                        currentPhase = "Подготовка...",
                        results = emptyMap(),
                        windowSummary = null,
                        loadMetrics = null
                    )
                    snapshotToNotify = state
                }
            }
        }
        notifyListeners(snapshotToNotify)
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
        val snapshot = synchronized(logLock) {
            appendLogEntryLocked(entry)
        }
        notifyListeners(snapshot)
    }

    fun clearLogs() {
        val snapshot = synchronized(logLock) {
            state = state.copy(logs = emptyList())
            state
        }
        notifyListeners(snapshot)
    }

    fun logsSnapshot(): List<LogEntry> = synchronized(logLock) {
        state.logs.toList()
    }

    fun updateState(transform: StressService.UiState.() -> StressService.UiState) {
        val snapshot = synchronized(logLock) {
            state = state.transform()
            state
        }
        notifyListeners(snapshot)
    }

    fun markStopRequested(tag: String, logMessage: String, phase: String = "Остановка..."): Boolean {
        cancelRequested.set(true)
        var snapshotToNotify: StressService.UiState? = null
        val wasRunning: Boolean
        synchronized(logLock) {
            wasRunning = state.isRunning
            if (wasRunning) {
                appendLogLocked("W", tag, logMessage)
                state = state.copy(currentPhase = phase)
                snapshotToNotify = state
            }
        }
        snapshotToNotify?.let(::notifyListeners)
        return wasRunning
    }

    private fun appendLogLocked(level: String, tag: String, rawMessage: String): StressService.UiState {
        val clean = ReportSanitizer.sanitizeText(rawMessage)
        val entry = LogEntry(
            timestampMs = nowMs(),
            level = level,
            tag = tag,
            message = clean
        )
        return appendLogEntryLocked(entry)
    }

    private fun appendLogEntryLocked(entry: LogEntry): StressService.UiState {
        val updated = ArrayList<LogEntry>(minOf(state.logs.size + 1, maxLogs))
        if (state.logs.size >= maxLogs) {
            updated.addAll(state.logs.subList(state.logs.size - maxLogs + 1, state.logs.size))
        } else {
            updated.addAll(state.logs)
        }
        updated.add(entry)
        state = state.copy(logs = updated)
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
