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
 * Two selection modes exist because the platform's callbacks differ:
 *
 * - API 31+ uses `registerBestMatchingNetworkCallback`: the system already
 *   reports exactly one network, so [selectBest] is false and every
 *   `onAvailable` is the selection.
 * - API 24-30 uses `registerNetworkCallback`, which reports **all** matching
 *   physical networks (Wi-Fi and cellular together). [selectBest] is true:
 *   the tracker keeps the set of available networks and picks the best one
 *   deterministically, instead of letting arrival order decide. A lower
 *   priority network coming or going without changing the selection never
 *   restarts the tunnel; only a change of the selected network (or its local
 *   address signature) does. When the selected network is lost, the best
 *   remaining one is promoted and restarted with [REASON_NETWORK_CHANGE].
 *
 * Selection order: validated first, then transport
 * ETHERNET > WIFI > CELLULAR > other, then netId (stable tie-break). Selection
 * changes during the first [settleMs] after seeding are treated as startup
 * discovery, not as a switch, so two networks arriving together do not cause a
 * spurious restart.
 *
 * Two things are easy to get wrong and are handled here:
 *
 * - The VPN interface is itself a `Network`. Its callbacks are dropped
 *   ([Kind.IGNORED_VPN]) so they can never look like a physical switch.
 * - A local IP change on the same `Network` (DHCP renew, global IPv6 loss)
 *   does not produce `onAvailable`; only the link-properties address
 *   signature reveals it ([Kind.ADDRESS_CHANGED]).
 *
 * A network that is not in the set is adopted from a capabilities or link
 * properties callback only when it is validated, or when nothing is selected
 * (its `onAvailable` may have been dropped because capabilities were null).
 * A just-lost network stays in a short tombstone ([tombstoneMs]) so late
 * callbacks from it cannot become current again.
 *
 * A switch is only recommended once the selected network is validated, or once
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
    /** True for API < 31, where the callback reports every matching network. */
    private val selectBest: Boolean = false,
    /** How long a just-lost network is kept out of the fallback adoption. */
    private val tombstoneMs: Long = DEFAULT_TOMBSTONE_MS,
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

        /** A different physical network became selected. */
        SWITCHED,

        /** The selected physical network became validated. */
        VALIDATED,

        /** Same physical network, but its local addresses or interface name changed. */
        ADDRESS_CHANGED,

        /** The selected physical network disappeared and nothing replaced it. */
        LOST_ACTIVE,

        /** Some other network (VPN, or a non-selected physical one) disappeared. */
        LOST_OTHER,
    }

    /**
     * The selected physical network, if any. [sinceChangeMs] is the clock time
     * at which this network (or, after [Kind.ADDRESS_CHANGED], its address
     * set) became selected; it is what the settle and validation windows are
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
        /** Set when the change must not wait for validation (promotion after a loss). */
        val forcedReason: String? = null,
        var emitted: Boolean = false,
        var emittedReason: String? = null,
    )

    /** One network in the available set (API < 31 mode). */
    private class NetEntry(
        val netId: String,
        var transport: String,
        var validated: Boolean,
        var ifname: String,
        var addressSignature: String,
    )

    private var seeded = false
    private var seededAtMs = 0L
    private var current = PhysicalSnapshot()
    private var currentTransport = ""
    private var pending: Pending? = null
    private var lastRestartMs: Long? = null

    /** Available physical networks, API < 31 mode only. */
    private val available = LinkedHashMap<String, NetEntry>()

    /** netId -> time of loss; suppresses late callbacks from a just-lost network. */
    private val lostAt = LinkedHashMap<String, Long>()

    @Synchronized
    internal fun tombstoneCount(): Int = lostAt.size

    /** Drops all state; called when the monitor is unregistered. */
    @Synchronized
    fun reset() {
        seeded = false
        seededAtMs = 0L
        current = PhysicalSnapshot()
        currentTransport = ""
        pending = null
        lastRestartMs = null
        available.clear()
        lostAt.clear()
    }

    /** The selected physical snapshot; safe to read from any thread. */
    @Synchronized
    fun snapshot(): PhysicalSnapshot = current

    /** Share the tracker cooldown with extra BLOCKED restarts on validation or discovery. */
    @Synchronized
    fun claimBlockedRestart(netId: String): Boolean {
        val now = clock()
        if (!current.known || current.netId != netId || pending != null || cooldownRemainingMs(now) > 0L) {
            return false
        }
        lastRestartMs = now
        return true
    }

    /** Transport of the selected network (`WIFI`, `CELLULAR`, ...), or "". */
    @Synchronized
    fun selectedTransport(): String = currentTransport

    /** `onAvailable`: a network became available (or was re-selected). */
    @Synchronized
    fun onAvailable(
        netId: String,
        validated: Boolean,
        ifname: String = "",
        addressSignature: String = "",
        transport: String = "",
        vpn: Boolean = false,
    ): Decision {
        val now = clock()
        if (vpn) return ignored()
        pruneLost(now)
        lostAt.remove(netId)
        return if (selectBest) {
            setOnAvailable(now, netId, validated, ifname, addressSignature, transport)
        } else {
            enter(now, netId, validated, ifname, addressSignature, transport)
        }
    }

    /** `onCapabilitiesChanged`: validation and transport of a network changed. */
    @Synchronized
    fun onCapabilitiesChanged(
        netId: String,
        validated: Boolean,
        transport: String = "",
        vpn: Boolean = false,
    ): Decision {
        val now = clock()
        if (vpn) return ignored()
        pruneLost(now)
        if (netId in lostAt) return decision(Kind.SAME)
        if (selectBest) return setOnCapabilities(now, netId, validated, transport)
        if (!seeded) return enter(now, netId, validated, "", "", transport)
        if (current.known && current.netId == netId) {
            return sameNetwork(now, validated, "", "", transport)
        }
        // Only onAvailable can replace an existing best-matching network.
        if (!current.known) return enter(now, netId, validated, "", "", transport)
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
        transport: String = "",
    ): Decision {
        val now = clock()
        if (vpn) return ignored()
        pruneLost(now)
        if (netId in lostAt) return decision(Kind.SAME)
        if (selectBest) {
            return setOnLinkProperties(now, netId, ifname, addressSignature, validated, transport)
        }
        if (!seeded) return enter(now, netId, validated ?: false, ifname, addressSignature, transport)
        if (current.known && current.netId == netId) {
            return sameNetwork(now, validated ?: current.validated, ifname, addressSignature, transport)
        }
        if (!current.known) {
            return enter(now, netId, validated ?: false, ifname, addressSignature, transport)
        }
        return decision(Kind.SAME)
    }

    /** `onLost`: a network disappeared. */
    @Synchronized
    fun onLost(netId: String, vpn: Boolean = false): Decision {
        val now = clock()
        if (vpn) return decision(Kind.LOST_OTHER)
        pruneLost(now)
        lostAt.remove(netId)
        lostAt[netId] = now
        if (lostAt.size > MAX_TOMBSTONES) lostAt.remove(lostAt.keys.first())
        if (selectBest) return setOnLost(now, netId)
        if (seeded && current.known && current.netId == netId) {
            current = current.copy(known = false, sinceChangeMs = now)
            currentTransport = ""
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
            p.forcedReason != null -> 0L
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
    // Single-network mode (API 31+, registerBestMatchingNetworkCallback)
    // -----------------------------------------------------------------------

    private fun enter(
        now: Long,
        netId: String,
        validated: Boolean,
        ifname: String,
        addressSignature: String,
        transport: String,
    ): Decision {
        if (!seeded) {
            seeded = true
            seededAtMs = now
            current = PhysicalSnapshot(
                known = true,
                validated = validated,
                sinceChangeMs = now,
                netId = netId,
                ifname = ifname,
                addressSignature = addressSignature,
            )
            currentTransport = transport
            pending = null
            return decision(Kind.SEEDED)
        }
        if (current.known && current.netId == netId) {
            return sameNetwork(now, validated, ifname, addressSignature, transport)
        }
        current = PhysicalSnapshot(
            known = true,
            validated = validated,
            sinceChangeMs = now,
            netId = netId,
            ifname = ifname,
            addressSignature = addressSignature,
        )
        if (transport.isNotEmpty()) currentTransport = transport
        val p = Pending(Kind.SWITCHED, now, netId)
        pending = p
        return maybeEmit(p, Kind.SWITCHED, now)
    }

    private fun sameNetwork(
        now: Long,
        validated: Boolean,
        ifname: String,
        addressSignature: String,
        transport: String,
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
        if (transport.isNotEmpty()) currentTransport = transport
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

    // -----------------------------------------------------------------------
    // Set mode (API 24-30, registerNetworkCallback reports every network)
    // -----------------------------------------------------------------------

    private fun setOnAvailable(
        now: Long,
        netId: String,
        validated: Boolean,
        ifname: String,
        addressSignature: String,
        transport: String,
    ): Decision {
        val existing = available[netId]
        if (existing == null) {
            available[netId] = NetEntry(netId, transport, validated, ifname, addressSignature)
        } else {
            if (transport.isNotEmpty()) existing.transport = transport
            existing.validated = validated
            if (ifname.isNotEmpty()) existing.ifname = ifname
            if (addressSignature.isNotEmpty()) existing.addressSignature = addressSignature
        }
        if (!seeded) {
            seedFromBest(now)
            return decision(Kind.SEEDED)
        }
        return reselect(now, Kind.SAME)
    }

    private fun setOnCapabilities(
        now: Long,
        netId: String,
        validated: Boolean,
        transport: String,
    ): Decision {
        val entry = available[netId]
        if (entry != null) {
            entry.validated = validated
            if (transport.isNotEmpty()) entry.transport = transport
            return reselect(now, Kind.SAME)
        }
        // The network's onAvailable was dropped: adopt it only when it is
        // validated, or when nothing is selected.
        if (!validated && current.known) return decision(Kind.SAME)
        available[netId] = NetEntry(netId, transport, validated, "", "")
        if (!seeded) {
            seedFromBest(now)
            return decision(Kind.SEEDED)
        }
        return reselect(now, Kind.SAME)
    }

    private fun setOnLinkProperties(
        now: Long,
        netId: String,
        ifname: String,
        addressSignature: String,
        validated: Boolean?,
        transport: String,
    ): Decision {
        val entry = available[netId]
        if (entry != null) {
            if (ifname.isNotEmpty()) entry.ifname = ifname
            if (addressSignature.isNotEmpty()) entry.addressSignature = addressSignature
            if (transport.isNotEmpty()) entry.transport = transport
            if (validated != null) entry.validated = validated
            return reselect(now, Kind.SAME)
        }
        if (validated != true && current.known) return decision(Kind.SAME)
        available[netId] = NetEntry(netId, transport, validated ?: false, ifname, addressSignature)
        if (!seeded) {
            seedFromBest(now)
            return decision(Kind.SEEDED)
        }
        return reselect(now, Kind.SAME)
    }

    private fun setOnLost(now: Long, netId: String): Decision {
        val entry = available.remove(netId)
        if (entry == null) return decision(Kind.LOST_OTHER)
        val wasSelected = current.known && current.netId == netId
        // Removing a network that was not selected cannot change the selection.
        if (!wasSelected) return decision(Kind.LOST_OTHER)
        val best = bestEntry()
        if (best == null) {
            current = current.copy(known = false, sinceChangeMs = now)
            currentTransport = ""
            pending = null
            return decision(Kind.LOST_ACTIVE)
        }
        current = snapshotOf(best, now)
        currentTransport = best.transport
        val p = Pending(Kind.SWITCHED, now, best.netId, forcedReason = REASON_NETWORK_CHANGE)
        pending = p
        return maybeEmit(p, Kind.SWITCHED, now)
    }

    /**
     * Refreshes the selection after the set changed and derives the decision.
     * [unchangedKind] is returned when the selection and its address signature
     * did not change.
     */
    private fun reselect(now: Long, unchangedKind: Kind): Decision {
        val best = bestEntry()
        if (best == null) {
            if (current.known) {
                current = current.copy(known = false, sinceChangeMs = now)
                currentTransport = ""
            }
            pending = null
            return decision(unchangedKind)
        }
        if (!current.known || current.netId != best.netId) {
            val hadSelection = current.known
            // The first burst may deliver several networks in any order; that
            // is the selection settling, not a switch. A network that appears
            // after a total loss is a real switch, not startup discovery.
            val startupDiscovery = hadSelection && now - seededAtMs <= settleMs
            current = snapshotOf(best, now)
            currentTransport = best.transport
            if (startupDiscovery) {
                pending = null
                return decision(Kind.SEEDED)
            }
            val p = Pending(Kind.SWITCHED, now, best.netId)
            pending = p
            return maybeEmit(p, Kind.SWITCHED, now)
        }
        val oldValidated = current.validated
        val oldSignature = current.addressSignature
        current = current.copy(
            validated = best.validated,
            ifname = best.ifname,
            addressSignature = best.addressSignature,
        )
        currentTransport = best.transport
        if (best.addressSignature.isNotEmpty() &&
            oldSignature.isNotEmpty() &&
            best.addressSignature != oldSignature
        ) {
            current = current.copy(sinceChangeMs = now)
            val p = Pending(Kind.ADDRESS_CHANGED, now, best.netId)
            pending = p
            return maybeEmit(p, Kind.ADDRESS_CHANGED, now)
        }
        val kind = if (best.validated && !oldValidated) Kind.VALIDATED else unchangedKind
        val p = pending ?: return decision(kind)
        return maybeEmit(p, kind, now)
    }

    private fun seedFromBest(now: Long) {
        seeded = true
        seededAtMs = now
        val best = bestEntry()
        current = if (best == null) PhysicalSnapshot() else snapshotOf(best, now)
        currentTransport = best?.transport ?: ""
        pending = null
    }

    private fun snapshotOf(entry: NetEntry, sinceMs: Long): PhysicalSnapshot = PhysicalSnapshot(
        known = true,
        validated = entry.validated,
        sinceChangeMs = sinceMs,
        netId = entry.netId,
        ifname = entry.ifname,
        addressSignature = entry.addressSignature,
    )

    private fun bestEntry(): NetEntry? {
        var best: NetEntry? = null
        for (entry in available.values) {
            if (best == null || isBetter(entry, best)) best = entry
        }
        return best
    }

    /** Validated first, then transport preference, then stable netId order. */
    private fun isBetter(candidate: NetEntry, incumbent: NetEntry): Boolean {
        if (candidate.validated != incumbent.validated) return candidate.validated
        val candidateRank = transportRank(candidate.transport)
        val incumbentRank = transportRank(incumbent.transport)
        if (candidateRank != incumbentRank) return candidateRank < incumbentRank
        return candidate.netId < incumbent.netId
    }

    private fun transportRank(transport: String): Int = when (transport.uppercase()) {
        "ETHERNET" -> 0
        "WIFI" -> 1
        "CELLULAR" -> 2
        else -> 3
    }

    private fun pruneLost(now: Long) {
        // Losses are in time order, including repeated losses of the same network.
        if (lostAt.isEmpty()) return
        val entries = lostAt.entries.iterator()
        while (entries.hasNext()) {
            if (now - entries.next().value < tombstoneMs) break
            entries.remove()
        }
    }

    // -----------------------------------------------------------------------
    // Shared decisions
    // -----------------------------------------------------------------------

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
        // A promotion after a loss or a local address change is a real change
        // of the physical path; it does not wait for validation.
        p.forcedReason?.let { return it }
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
        private const val MAX_TOMBSTONES = 64

        /** The physical network changed and is validated (or a local IP changed). */
        const val REASON_NETWORK_CHANGE = "network_change"

        /** The physical network changed but never validated before the timeout. */
        const val REASON_NETWORK_CHANGE_UNVALIDATED = "network_change_unvalidated"

        /** Grace period that coalesces the callback burst of one switch. */
        const val DEFAULT_SETTLE_MS = 1000L

        /** How long an unvalidated network may stay selected before a restart anyway. */
        const val DEFAULT_VALIDATION_TIMEOUT_MS = 5000L

        /** Minimum time between two restart recommendations. */
        const val DEFAULT_COOLDOWN_MS = 5000L

        /** How long a lost network is kept out of fallback adoption. */
        const val DEFAULT_TOMBSTONE_MS = 2000L
    }
}
