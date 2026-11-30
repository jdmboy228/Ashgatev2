package io.ashgate.android

/**
 * State machine behind the physical-network monitor of [TunnelService].
 *
 * The tunnel lives on top of the real (physical) network. Android reports
 * every network change as an unrelated sequence of `onAvailable`,
 * `onCapabilitiesChanged`, `onLinkPropertiesChanged` and `onLost` calls; this
 * class turns that sequence into a small, stable snapshot plus a decision:
 * whether the physical network really changed and whether Xray must be
 * restarted, and why.
 *
 * Two things are easy to get wrong and are handled here:
 *
 * - The VPN interface is itself a `Network`. Its callbacks are dropped
 *   ([Kind.IGNORED_VPN]) so they can never look like a physical switch.
 * - A local IP change on the same `Network` (DHCP renew, IPv6 prefix change)
 *   does not produce `onAvailable`; only the link-properties address
 *   signature reveals it ([Kind.ADDRESS_CHANGED]).
 *
 * A switch is only recommended once the new network is validated, or once
 * [validationTimeoutMs] has passed without validation (Android sometimes never
 * sets `NET_CAPABILITY_VALIDATED` on captive portals). A local address change
 * restarts at once: the path is already the new one. [settleMs] is a short
 * grace period that coalesces the burst of callbacks a single switch produces.
 * [cooldownMs] keeps a flapping network from restarting Xray over and over.
 *
 * A restart is a recommendation, not a consumed event: the pending change
 * stays in the tracker until the caller calls [takePendingRestart]. This is
 * what lets [TunnelService] replay a change that arrived while the tunnel was
 * still `STARTING` and therefore could not be restarted yet.
 *
 * Pure Kotlin: no `android.*` imports, so the whole state machine runs in
 * JVM unit tests with an injected clock.
 */
class NetworkChangeTracker(
    private val settleMs: Long = DEFAULT_SETTLE_MS,
    private val validationTimeoutMs: Long = DEFAULT_VALIDATION_TIMEOUT_MS,
    private val cooldownMs: Long = DEFAULT_COOLDOWN_MS,
    private val clock: () -> Long = { System.nanoTime() / 1_000_000L },
) {
    /** Outcome of one input; the caller logs it and acts on [restart]. */
    enum class Kind {
        /** A VPN (our own TUN) callback; the physical snapshot is untouched. */
        IGNORED_VPN,

        /** First physical network seen since the monitor started; this is not a change. */
        SEEDED,

        /** Same physical network, same address signature, validation unchanged. */
        SAME,

        /** A different physical network became current. */
        SWITCHED,

        /** The current physical network became validated. */
        VALIDATED,

        /** Same physical network, but its local addresses or interface name changed. */
        ADDRESS_CHANGED,

        /** The active physical network disappeared. */
        LOST_ACTIVE,

        /** Some other network (VPN, or a non-active physical one) disappeared. */
        LOST_OTHER,
    }

    /**
     * The current physical network, if any. [sinceChangeMs] is the clock time
     * at which this network (or, after [Kind.ADDRESS_CHANGED], its address
     * set) became current; it is what the settle and validation windows are
     * measured against.
     */
    data class PhysicalSnapshot(
        val known: Boolean = false,
        val validated: Boolean = false,
        val sinceChangeMs: Long = 0L,
        val netId: String? = null,
        val ifname: String = "",
        val addressSignature: String = "",
    )

    /**
     * A restart the tracker recommended and the caller has not consumed yet.
     * [reason] is one of [REASON_NETWORK_CHANGE] or
     * [REASON_NETWORK_CHANGE_UNVALIDATED].
     */
    data class PendingRestart(
        val reason: String,
        val kind: Kind,
        val netId: String?,
        val sinceChangeMs: Long,
    )

    /** One tracker decision. [restart] is true at most once per pending change. */
    data class Decision(
        val kind: Kind,
        val snapshot: PhysicalSnapshot,
        val restart: Boolean = false,
        val restartReason: String? = null,
        val pendingRestart: Boolean = false,
    )

    private class Pending(
        val kind: Kind,
        val sinceMs: Long,
        val netId: String?,
        var emitted: Boolean = false,
        var emittedReason: String? = null,
    )

    private var seeded = false
    private var current = PhysicalSnapshot()
    private var pending: Pending? = null
    private var lastRestartMs: Long? = null

    /** Drops all state; called when the monitor is unregistered. */
    @Synchronized
    fun reset() {
        seeded = false
        current = PhysicalSnapshot()
        pending = null
        lastRestartMs = null
    }

    /** The current physical snapshot; safe to read from any thread. */
    @Synchronized
    fun snapshot(): PhysicalSnapshot = current

    /** `onAvailable`: a network became available. */
    @Synchronized
    fun onAvailable(
        netId: String,
        validated: Boolean,
        ifname: String = "",
        addressSignature: String = "",
        vpn: Boolean = false,
    ): Decision {
        val now = clock()
        if (vpn) return ignored()
        return enter(now, netId, validated, ifname, addressSignature)
    }

    /** `onCapabilitiesChanged`: validation and transport of a known network changed. */
    @Synchronized
    fun onCapabilitiesChanged(
        netId: String,
        validated: Boolean,
        vpn: Boolean = false,
    ): Decision {
        val now = clock()
        if (vpn) return ignored()
        if (!seeded) return enter(now, netId, validated, "", "")
        if (current.known && current.netId == netId) {
            return sameNetwork(now, validated, "", "")
        }
        // A capability change for a network that is not current is a late
        // callback of the network we just left; `onAvailable` is the switch
        // signal. After a loss there is no current network, so adopt it here
        // in case `onAvailable` was dropped (caps == null).
        if (!current.known) return enter(now, netId, validated, "", "")
        return decision(Kind.SAME)
    }

    /**
     * `onLinkPropertiesChanged`: the addresses or DNS of a network changed.
     * [addressSignature] is expected to combine the interface name and the
     * sorted local addresses; an empty signature means "not known yet" and
     * never triggers a change.
     */
    @Synchronized
    fun onLinkPropertiesChanged(
        netId: String,
        ifname: String,
        addressSignature: String,
        vpn: Boolean = false,
        validated: Boolean? = null,
    ): Decision {
        val now = clock()
        if (vpn) return ignored()
        if (!seeded) return enter(now, netId, validated ?: false, ifname, addressSignature)
        if (current.known && current.netId == netId) {
            return sameNetwork(now, validated ?: current.validated, ifname, addressSignature)
        }
        // Link properties of a network we already left are a late callback;
        // only `onAvailable` switches, or an unknown state after a loss.
        if (!current.known) return enter(now, netId, validated ?: false, ifname, addressSignature)
        return decision(Kind.SAME)
    }

    /** `onLost`: a network disappeared. */
    @Synchronized
    fun onLost(netId: String, vpn: Boolean = false): Decision {
        val now = clock()
        if (vpn) return decision(Kind.LOST_OTHER)
        if (seeded && current.known && current.netId == netId) {
            current = current.copy(known = false, sinceChangeMs = now)
            // A change that was waiting for this network no longer applies.
            pending = null
            return decision(Kind.LOST_ACTIVE)
        }
        return decision(Kind.LOST_OTHER)
    }

    /**
     * Re-evaluates a pending change. Call it from a timer at
     * [nextCheckInMs]; without it an unvalidated switch would never reach its
     * validation timeout and a change suppressed by the cooldown would be
     * forgotten. Returns null when nothing is pending.
     */
    @Synchronized
    fun tick(now: Long = clock()): Decision? {
        val p = pending ?: return null
        if (!current.known || p.emitted) return null
        return maybeEmit(p, p.kind, now)
    }

    /**
     * How long until [tick] could change something, or null when no check is
     * needed. Used by the service to schedule a single delayed tick.
     */
    @Synchronized
    fun nextCheckInMs(now: Long = clock()): Long? {
        val p = pending ?: return null
        if (p.emitted || !current.known) return null
        val elapsed = (now - p.sinceMs).coerceAtLeast(0L)
        val target = when {
            p.kind == Kind.ADDRESS_CHANGED -> 0L
            current.validated -> settleMs
            else -> validationTimeoutMs
        }
        var wait = (target - elapsed).coerceAtLeast(0L)
        val cooldownLeft = cooldownRemainingMs(now)
        if (wait < cooldownLeft) wait = cooldownLeft
        return wait
    }

    /**
     * Consumes the restart that [Decision.restart] announced. A caller that
     * cannot act on it yet (the tunnel is `STARTING`) simply leaves it here
     * and calls this again after the tunnel is up.
     */
    @Synchronized
    fun takePendingRestart(): PendingRestart? {
        val p = pending ?: return null
        if (!p.emitted) return null
        pending = null
        return PendingRestart(
            reason = p.emittedReason ?: REASON_NETWORK_CHANGE,
            kind = p.kind,
            netId = p.netId,
            sinceChangeMs = p.sinceMs,
        )
    }

    // -----------------------------------------------------------------------
    // Internals
    // -----------------------------------------------------------------------

    private fun enter(
        now: Long,
        netId: String,
        validated: Boolean,
        ifname: String,
        addressSignature: String,
    ): Decision {
        if (!seeded) {
            seeded = true
            current = PhysicalSnapshot(
                known = true,
                validated = validated,
                sinceChangeMs = now,
                netId = netId,
                ifname = ifname,
                addressSignature = addressSignature,
            )
            pending = null
            return decision(Kind.SEEDED)
        }
        if (current.known && current.netId == netId) {
            return sameNetwork(now, validated, ifname, addressSignature)
        }
        current = PhysicalSnapshot(
            known = true,
            validated = validated,
            sinceChangeMs = now,
            netId = netId,
            ifname = ifname,
            addressSignature = addressSignature,
        )
        val p = Pending(Kind.SWITCHED, now, netId)
        pending = p
        return maybeEmit(p, Kind.SWITCHED, now)
    }

    private fun sameNetwork(
        now: Long,
        validated: Boolean,
        ifname: String,
        addressSignature: String,
    ): Decision {
        val old = current
        val signatureChanged = old.addressSignature.isNotEmpty() &&
            addressSignature.isNotEmpty() &&
            addressSignature != old.addressSignature
        val updated = old.copy(
            validated = validated,
            ifname = if (ifname.isNotEmpty()) ifname else old.ifname,
            addressSignature = if (addressSignature.isNotEmpty()) addressSignature else old.addressSignature,
        )
        if (signatureChanged) {
            current = updated.copy(sinceChangeMs = now)
            val p = Pending(Kind.ADDRESS_CHANGED, now, old.netId)
            pending = p
            return maybeEmit(p, Kind.ADDRESS_CHANGED, now)
        }
        current = updated
        val kind = if (validated && !old.validated) Kind.VALIDATED else Kind.SAME
        val p = pending ?: return decision(kind)
        return maybeEmit(p, kind, now)
    }

    private fun maybeEmit(p: Pending, kind: Kind, now: Long): Decision {
        if (p.emitted) return decision(kind, pendingRestart = true)
        val reason = reasonFor(p, now) ?: return decision(kind, pendingRestart = true)
        if (cooldownRemainingMs(now) > 0L) return decision(kind, pendingRestart = true)
        p.emitted = true
        p.emittedReason = reason
        lastRestartMs = now
        return decision(
            kind = kind,
            restart = true,
            restartReason = reason,
            pendingRestart = true,
        )
    }

    private fun reasonFor(p: Pending, now: Long): String? {
        // A local address change is a real change of the physical path even
        // when Android keeps the network validated; it does not wait.
        if (p.kind == Kind.ADDRESS_CHANGED) return REASON_NETWORK_CHANGE
        val elapsed = now - p.sinceMs
        if (current.validated && elapsed >= settleMs) return REASON_NETWORK_CHANGE
        if (elapsed >= validationTimeoutMs) return REASON_NETWORK_CHANGE_UNVALIDATED
        return null
    }

    private fun cooldownRemainingMs(now: Long): Long {
        val last = lastRestartMs ?: return 0L
        return (last + cooldownMs - now).coerceAtLeast(0L)
    }

    private fun ignored(): Decision =
        Decision(
            kind = Kind.IGNORED_VPN,
            snapshot = current,
            pendingRestart = pending != null,
        )

    private fun decision(
        kind: Kind,
        restart: Boolean = false,
        restartReason: String? = null,
        pendingRestart: Boolean = pending != null,
    ): Decision = Decision(
        kind = kind,
        snapshot = current,
        restart = restart,
        restartReason = restartReason,
        pendingRestart = pendingRestart,
    )

    companion object {
        /** The physical network changed and is validated (or a local IP changed). */
        const val REASON_NETWORK_CHANGE = "network_change"

        /** The physical network changed but never validated before the timeout. */
        const val REASON_NETWORK_CHANGE_UNVALIDATED = "network_change_unvalidated"

        /** Grace period that coalesces the callback burst of one switch. */
        const val DEFAULT_SETTLE_MS = 1000L

        /** How long an unvalidated network may stay current before a restart anyway. */
        const val DEFAULT_VALIDATION_TIMEOUT_MS = 5000L

        /** Minimum time between two restart recommendations. */
        const val DEFAULT_COOLDOWN_MS = 5000L
    }
}
