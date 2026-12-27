package io.ashgate.android

/**
 * Pure-Kotlin state and decisions for reconnecting from [TunnelService.State.BLOCKED]
 * and coordinating network-monitor events with the backoff timer.
 *
 * No `android.*` imports, so the whole state machine runs in plain JVM tests.
 */
internal class BlockedRetryPolicy(
    private val backoffMs: LongArray = DEFAULT_BACKOFF_MS,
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

    /** True when a blocked retry was paused/deferred because no physical network was known. */
    var deferredNoPhysical: Boolean = false
        private set

    /** Number of attempts actually executed since the last reset. */
    val attemptCount: Int
        get() = executedAttempts

    /** Resets backoff and deferral state (on connect, ON, stop, or network switch). */
    fun reset() {
        executedAttempts = 0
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
        return SchedulePlan(
            attempt = attempt,
            delayMs = backoffMs[idx],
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
            full = routingDirty || attempt > 2 || !tunPresent,
        )
    }

    /**
     * Marks retries as deferred when [NetworkChangeTracker.Kind.LOST_ACTIVE]
     * arrives while `BLOCKED`, without burning backoff. Returns true if this
     * call transitioned into the deferred state.
     */
    fun onLostActiveWhileBlocked(): Boolean {
        val newlyDeferred = !deferredNoPhysical
        deferredNoPhysical = true
        return newlyDeferred
    }

    /**
     * Decides what a `BLOCKED` tunnel should do for a [NetworkChangeTracker.Decision].
     *
     * - [NetworkChangeTracker.Kind.VALIDATED]: unblocks with
     *   [TunnelLogRules.NETWORK_VALIDATED] only when no restart is already
     *   emitted or pending (`false -> true` transition on the selected network,
     *   never on `SEEDED` or `SAME`).
     * - [NetworkChangeTracker.Kind.SEEDED]: unblocks only if retries had previously
     *   been deferred due to missing physical network (e.g. `fail()` happened while
     *   offline before the monitor ever saw a network).
     */
    fun onBlockedNetworkEvent(decision: NetworkChangeTracker.Decision): NetworkAction {
        if (decision.restart || decision.pendingRestart) {
            if (decision.restart) reset()
            return NetworkAction(shouldRestart = false)
        }
        return when (decision.kind) {
            NetworkChangeTracker.Kind.VALIDATED -> {
                reset()
                NetworkAction(
                    shouldRestart = true,
                    restartReason = TunnelLogRules.NETWORK_VALIDATED,
                )
            }
            NetworkChangeTracker.Kind.SEEDED -> {
                if (!deferredNoPhysical) {
                    NetworkAction(shouldRestart = false)
                } else if (decision.snapshot.validated) {
                    reset()
                    NetworkAction(
                        shouldRestart = true,
                        restartReason = TunnelLogRules.NETWORK_CHANGE,
                    )
                } else {
                    deferredNoPhysical = false
                    NetworkAction(
                        shouldRestart = false,
                        shouldScheduleRetry = true,
                    )
                }
            }
            else -> NetworkAction(shouldRestart = false)
        }
    }

    companion object {
        val DEFAULT_BACKOFF_MS = longArrayOf(15_000L, 30_000L, 60_000L, 120_000L)
    }
}
