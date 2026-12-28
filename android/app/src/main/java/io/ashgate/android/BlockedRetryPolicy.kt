package io.ashgate.android

/**
 * Pure-Kotlin state and decisions for reconnecting from [TunnelService.State.BLOCKED]
 * and coordinating network-monitor events with the backoff timer.
 *
 * No `android.*` imports, so the whole state machine runs in plain JVM tests.
 */
internal class BlockedRetryPolicy(
    private val backoffMs: LongArray = DEFAULT_BACKOFF_MS,
    private val minValidatedRestartIntervalMs: Long = 30_000L,
    private val jitterFn: (Long) -> Long = { 0L },
) {
    /** Plan returned by [nextSchedule] for the next delayed retry timer. */
    data class SchedulePlan(
        /** 1-based attempt number this timer would execute. */
        val attempt: Int,
        val delayMs: Long,
        val maxDelayMs: Long,
    )

    /** Outcome when a scheduled retry timer fires. */
    sealed class FireDecision {
        /** Run Xray reconnect with [attempt]; [full] rebuilds the TUN interface. */
        data class Execute(
            val attempt: Int,
            val delayMs: Long,
            val full: Boolean,
        ) : FireDecision()

        /** Skip starting Xray and wait for a physical network to return. */
        data class Defer(
            val attempt: Int,
            val delayMs: Long,
            val reason: String,
        ) : FireDecision()
    }

    /** Action when a network-monitor decision arrives while `BLOCKED`. */
    data class NetworkAction(
        val shouldRestart: Boolean,
        val restartReason: String? = null,
        val shouldScheduleRetry: Boolean = false,
    )

    private var executedAttempts = 0
    private var selectedNetId: String? = null
    private var lastValidatedNetId: String? = null
    private var lastValidatedMs = 0L
    var pausedFatal = false
        private set

    fun pauseFatal() {
        pausedFatal = true
        deferredNoPhysical = false
    }

    /** Remember the path in use when entering BLOCKED, before any validation flap. */
    fun rememberNetwork(netId: String?) {
        if (selectedNetId == null) selectedNetId = netId
    }

    fun onNetworkSelected(netId: String) {
        if (pausedFatal) return
        if (netId != selectedNetId) {
            executedAttempts = 0
            selectedNetId = netId
        }
        deferredNoPhysical = false
    }

    /** True when a blocked retry was paused/deferred because no physical network was known. */
    var deferredNoPhysical: Boolean = false
        private set

    /** Number of attempts actually executed since the last reset. */
    val attemptCount: Int
        get() = executedAttempts

    /** Resets backoff and deferral state (on connect, ON, stop, or network switch). */
    fun reset() {
        executedAttempts = 0
        selectedNetId = null
        lastValidatedNetId = null
        pausedFatal = false
        deferredNoPhysical = false
    }

    /**
     * Computes the delay and 1-based attempt number for the next blocked retry
     * without burning backoff before it actually executes.
     */
    fun nextSchedule(): SchedulePlan {
        deferredNoPhysical = false
        val idx = executedAttempts.coerceAtMost(backoffMs.lastIndex)
        val attempt = executedAttempts + 1
        val base = backoffMs[idx]
        val bound = base * 15 / 100
        val jitter = jitterFn(base).coerceIn(-bound, bound)
        return SchedulePlan(
            attempt = attempt,
            delayMs = (base + jitter).coerceAtMost(backoffMs.last()),
            maxDelayMs = backoffMs.last(),
        )
    }

    /**
     * Decides whether a scheduled retry timer that just fired should execute
     * Xray or defer because the network monitor knows no physical network exists.
     *
     * When [trackerAvailable] is false (monitor registration failed), retries
     * always execute so the tunnel can never get stuck.
     */
    fun onRetryFired(
        attempt: Int,
        delayMs: Long,
        trackerAvailable: Boolean,
        physicalKnown: Boolean,
        tunPresent: Boolean,
        routingDirty: Boolean = false,
    ): FireDecision {
        if (pausedFatal) return FireDecision.Defer(attempt, delayMs, "fatal")
        if (trackerAvailable && !physicalKnown) {
            deferredNoPhysical = true
            return FireDecision.Defer(
                attempt = attempt,
                delayMs = delayMs,
                reason = TunnelLogRules.NO_PHYSICAL,
            )
        }
        deferredNoPhysical = false
        executedAttempts = attempt
        return FireDecision.Execute(
            attempt = attempt,
            delayMs = delayMs,
            full = routingDirty || !tunPresent,
        )
    }

    /**
     * Marks retries as deferred when [NetworkChangeTracker.Kind.LOST_ACTIVE]
     * arrives while `BLOCKED`, without burning backoff. Returns true if this
     * call transitioned into the deferred state.
     */
    fun onLostActiveWhileBlocked(): Boolean {
        if (pausedFatal) return false
        val newlyDeferred = !deferredNoPhysical
        deferredNoPhysical = true
        return newlyDeferred
    }

    /** Tracker-owned pending switches are consumed separately, after settling. */
    fun onBlockedNetworkEvent(
        decision: NetworkChangeTracker.Decision,
        nowMs: Long = System.nanoTime() / 1_000_000L,
        claimRestart: (String) -> Boolean = { true },
    ): NetworkAction {
        val ignore = NetworkAction(false)
        if (pausedFatal || !decision.snapshot.known) return ignore
        val id = decision.snapshot.netId ?: return ignore
        if (decision.restart) {
            onNetworkSelected(id)
            return ignore
        }
        if (decision.pendingRestart) return ignore
        return when (decision.kind) {
            NetworkChangeTracker.Kind.VALIDATED -> {
                if (id == lastValidatedNetId && nowMs - lastValidatedMs < minValidatedRestartIntervalMs) {
                    return ignore
                }
                if (!claimRestart(id)) return ignore
                rememberNetwork(id)
                lastValidatedNetId = id
                lastValidatedMs = nowMs
                deferredNoPhysical = false
                NetworkAction(true, TunnelLogRules.NETWORK_VALIDATED)
            }
            NetworkChangeTracker.Kind.SEEDED -> {
                val changed = selectedNetId != null && id != selectedNetId
                val resume = changed || deferredNoPhysical
                rememberNetwork(id)
                if (!resume) return ignore
                onNetworkSelected(id)
                if ((changed || decision.snapshot.validated) && claimRestart(id)) {
                    NetworkAction(true, TunnelLogRules.NETWORK_CHANGE)
                } else {
                    NetworkAction(false, shouldScheduleRetry = true)
                }
            }
            else -> ignore
        }
    }

    companion object {
        val DEFAULT_BACKOFF_MS = longArrayOf(15_000L, 30_000L, 60_000L, 120_000L, 300_000L, 600_000L)
    }
}
