package io.ashgate.android

import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.util.Locale
import java.util.concurrent.CancellationException
import java.util.concurrent.TimeoutException

/**
 * What to do with one failed live-tunnel check. A single `Mobile.check()`
 * timeout is not proof that the server is gone: the phone may have been in
 * Doze, the physical network may still be settling, or Xray may just need a
 * restart on the same TUN. Only [HealthDecision.Action.FULL_RESTART] rebuilds
 * the VPN interface; the caller decides when a failed restart becomes BLOCKED.
 */
data class HealthDecision(
    val action: Action,
    val delayMs: Long,
    val reason: String,
) {
    enum class Action {
        /** Probe again after [delayMs]; the tunnel keeps running. */
        RETRY,

        /** Do not count a failure: wait for the network or Doze to settle. */
        DEFER,

        /** Restart Xray on the existing TUN; no BLOCKED unless that fails. */
        SOFT_RESTART,

        /** Rebuild the tunnel (start/bringUp) because the TUN itself is gone. */
        FULL_RESTART,
    }
}

/**
 * Everything the policy needs to know about one failed check. [sinceChangeMs]
 * is the age (elapsedRealtime milliseconds) of the current physical network or
 * of its local addresses, not an absolute timestamp.
 */
data class HealthContext(
    val failures: Int = 0,
    val deferrals: Int = 0,
    /** Milliseconds since the first consecutive DEFER; 0 when there has been none. */
    val deferralAgeMs: Long = 0L,
    val lateMs: Long = 0L,
    val physicalKnown: Boolean = true,
    val physicalValidated: Boolean = true,
    val sinceChangeMs: Long = 60_000L,
    val inDoze: Boolean = false,
    val tunDead: Boolean = false,
    /** `Mobile.check` said the core is not running while the TUN still exists. */
    val coreDead: Boolean = false,
)

/**
 * Resilience rules for the periodic tunnel health check.
 *
 * Pure Kotlin: no `android.*`, no clock and no state. The caller keeps the
 * counters, turns the network tracker's snapshot into [HealthContext] and acts
 * on the returned [HealthDecision], so the whole state machine is covered by
 * plain JVM tests.
 *
 * Deferrals are bounded. A network that is missing, unvalidated or still
 * settling normally keeps returning DEFER, but after [deferralCountLimit]
 * consecutive deferrals, or [deferralAgeLimitMs] without a decision, the
 * policy treats the physical path as usable again: it probes, and a failure
 * then reaches RETRY and SOFT_RESTART. Without that cap a network Android
 * never validates (or a broken tracker) could keep a dead tunnel ON forever.
 */
class HealthCheckPolicy(
    private val settleMs: Long = DEFAULT_SETTLE_MS,
    private val maxRetries: Int = DEFAULT_MAX_RETRIES,
    private val retryDelayMs: Long = DEFAULT_RETRY_DELAY_MS,
    private val deferDelayMs: Long = DEFAULT_DEFER_DELAY_MS,
    private val dozeLateMs: Long = DEFAULT_DOZE_LATE_MS,
    private val deferralCountLimit: Int = DEFAULT_DEFERRAL_COUNT_LIMIT,
    private val deferralAgeLimitMs: Long = DEFAULT_DEFERRAL_AGE_LIMIT_MS,
) {
    /**
     * True once the consecutive DEFERs are no longer allowed to hide the
     * tunnel state. The caller must then probe or restart, not defer.
     */
    fun deferralLimitReached(ctx: HealthContext): Boolean =
        ctx.deferrals >= deferralCountLimit || ctx.deferralAgeMs > deferralAgeLimitMs

    /**
     * A decision that needs no probe: while the physical path is missing,
     * still settling or not validated, deferring is the whole answer. The
     * caller must not call `Mobile.check()` in that state — a probe would
     * fail for a reason that is not the tunnel's.
     *
     * Returns null when the caller should probe (or when the TUN/core itself
     * is known to be dead and only a restart can help).
     */
    fun preflightDefer(ctx: HealthContext): HealthDecision? {
        if (ctx.tunDead || ctx.coreDead) return null
        // The cap lets the probe run even when the snapshot still looks
        // unusable, so a permanently unvalidated network cannot hide a dead
        // tunnel forever.
        if (deferralLimitReached(ctx)) return null
        if (!ctx.physicalKnown) {
            return HealthDecision(HealthDecision.Action.DEFER, deferDelayMs, REASON_NO_PHYSICAL)
        }
        if (ctx.sinceChangeMs < settleMs) {
            return HealthDecision(HealthDecision.Action.DEFER, deferDelayMs, REASON_JUST_CHANGED)
        }
        if (!ctx.physicalValidated) {
            return HealthDecision(HealthDecision.Action.DEFER, deferDelayMs, REASON_NOT_VALIDATED)
        }
        return null
    }

    /**
     * Context for a process where the physical-network monitor is missing
     * (registration failed) or has not been started. Unknown must not look
     * like a lost network: treat the path as usable and fall back to the
     * pre-tracker probe/retry behaviour instead of deferring forever.
     */
    fun trackerUnavailableContext(
        failures: Int,
        deferrals: Int,
        lateMs: Long,
        inDoze: Boolean,
        deferralAgeMs: Long = 0L,
        tunDead: Boolean = false,
        coreDead: Boolean = false,
    ): HealthContext = HealthContext(
        failures = failures,
        deferrals = deferrals,
        deferralAgeMs = deferralAgeMs,
        lateMs = lateMs,
        physicalKnown = true,
        physicalValidated = true,
        sinceChangeMs = settleMs,
        inDoze = inDoze,
        tunDead = tunDead,
        coreDead = coreDead,
    )

    fun decide(ctx: HealthContext): HealthDecision {
        // No TUN behind the running vpn interface: only a rebuild can help.
        if (ctx.tunDead) {
            return HealthDecision(HealthDecision.Action.FULL_RESTART, 0L, REASON_TUN_DEAD)
        }
        // The TUN is there but the core is not: a local failure that a probe
        // would keep reporting. Restart it before blaming the network.
        if (ctx.coreDead) {
            return HealthDecision(HealthDecision.Action.SOFT_RESTART, 0L, REASON_CORE_DEAD)
        }
        // Once the deferral budget is spent, the remaining network reasons are
        // no longer allowed to hide the tunnel: fall through to the ordinary
        // probe/restart branch as if the physical path were usable.
        val capped = deferralLimitReached(ctx)
        // Nothing physical to send traffic over: never blame the server.
        if (!capped && !ctx.physicalKnown) {
            return HealthDecision(HealthDecision.Action.DEFER, deferDelayMs, REASON_NO_PHYSICAL)
        }
        // A switch or DHCP change is still settling; the network monitor will
        // restart Xray itself, so this check must not race it.
        if (!capped && ctx.sinceChangeMs < settleMs) {
            return HealthDecision(HealthDecision.Action.DEFER, deferDelayMs, REASON_JUST_CHANGED)
        }
        // A check that ran tens of seconds late means the process was
        // suspended (Doze) or the radio was asleep. The connection usually
        // needs a fresh Xray, not a BLOCKED state.
        if (ctx.lateMs > dozeLateMs) {
            // The cap must override the Doze-without-validation DEFER too;
            // otherwise Doze could extend the deferral indefinitely.
            if (ctx.physicalValidated) {
                return HealthDecision(HealthDecision.Action.SOFT_RESTART, 0L, REASON_DOZE_RESUME)
            }
            if (!capped) {
                return HealthDecision(HealthDecision.Action.DEFER, deferDelayMs, REASON_DOZE)
            }
        }
        // Android has not validated the network yet; a failure now is not the
        // server's fault — unless the deferral cap has been reached.
        if (!capped && !ctx.physicalValidated) {
            return HealthDecision(HealthDecision.Action.DEFER, deferDelayMs, REASON_NOT_VALIDATED)
        }
        if (ctx.failures < maxRetries) {
            return HealthDecision(HealthDecision.Action.RETRY, retryDelayMs, REASON_HEALTH_CHECK)
        }
        return HealthDecision(HealthDecision.Action.SOFT_RESTART, 0L, REASON_HEALTH_CHECK)
    }

    /**
     * Coarse class of a failed check, for logs only. Walks the cause chain so
     * a wrapped network error is still recognised.
     */
    fun classifyFailure(t: Throwable?): FailureClass = classifyFailureImpl(t)

    companion object {
        /** A TUN descriptor is gone; rebuild the interface. */
        const val REASON_TUN_DEAD = "tun_dead"

        /** The TUN exists but the core reports it is not running. */
        const val REASON_CORE_DEAD = "core_dead"

        /** No physical network at all; wait. */
        const val REASON_NO_PHYSICAL = "no_physical"

        /** The physical network is not validated yet; wait. */
        const val REASON_NOT_VALIDATED = "not_validated"

        /** The physical network or its addresses changed recently; wait. */
        const val REASON_JUST_CHANGED = "just_changed"

        /** The check ran very late (Doze) and the network is validated. */
        const val REASON_DOZE_RESUME = "doze_resume"

        /** The check ran very late and the network is not validated. */
        const val REASON_DOZE = "doze"

        /** An ordinary failed probe. */
        const val REASON_HEALTH_CHECK = "health_check"

        /** The path is settling after a change. */
        const val DEFAULT_SETTLE_MS = 10_000L

        /** Probes before a soft restart. */
        const val DEFAULT_MAX_RETRIES = 3

        /** Interval between ordinary probes after a failure. */
        const val DEFAULT_RETRY_DELAY_MS = 5_000L

        /** Interval for a deferred probe. */
        const val DEFAULT_DEFER_DELAY_MS = 5_000L

        /** A check this late means the process was suspended. */
        const val DEFAULT_DOZE_LATE_MS = 60_000L

        /** Consecutive DEFERs after which the probe must run anyway. */
        const val DEFAULT_DEFERRAL_COUNT_LIMIT = 6

        /** Time after which the probe must run even if the network still looks unusable. */
        const val DEFAULT_DEFERRAL_AGE_LIMIT_MS = 60_000L

        private const val MAX_DEPTH = 16

        private fun classifyFailureImpl(t: Throwable?): FailureClass {
            var current = t
            var depth = 0
            while (current != null && depth < MAX_DEPTH) {
                typeClass(current)?.let { return it }
                messageClass(current.message)?.let { return it }
                current = current.cause
                depth++
            }
            return FailureClass.OTHER
        }

        private fun typeClass(t: Throwable): FailureClass? = when {
            t is CancellationException || t is InterruptedException -> FailureClass.CANCELLED
            t is SocketTimeoutException || t is TimeoutException -> FailureClass.TIMEOUT
            t is UnknownHostException -> FailureClass.DNS
            t is ConnectException -> FailureClass.REFUSED
            t is NoRouteToHostException -> FailureClass.NO_NETWORK
            else -> null
        }

        private fun messageClass(message: String?): FailureClass? {
            if (message.isNullOrBlank()) return null
            val m = message.lowercase(Locale.ROOT)
            return when {
                "отмен" in m || "cancel" in m -> FailureClass.CANCELLED
                "не запущен" in m || "not running" in m ||
                    "tun остановился" in m || "tun_dead" in m -> FailureClass.TUN
                "unauthor" in m || "forbidden" in m || "auth" in m ||
                    "авториз" in m || "аутентифик" in m ||
                    "401" in m || "403" in m || "invalid uuid" in m -> FailureClass.AUTH
                "unreachable" in m || "no route" in m || "no network" in m ||
                    "enetunreach" in m || "ehostunreach" in m || "нет сети" in m ||
                    "нет подключения к сети" in m ->
                    FailureClass.NO_NETWORK
                "timed out" in m || "timeout" in m || "таймаут" in m ||
                    "нет ответа" in m -> FailureClass.TIMEOUT
                "refused" in m || "отказано" in m || "отклонил" in m ->
                    FailureClass.REFUSED
                "unknown host" in m || "dns" in m || "resolve" in m ||
                    "разрешить" in m -> FailureClass.DNS
                else -> null
            }
        }
    }
}

/** Coarse result of [HealthCheckPolicy.classifyFailure]; stable wire names for logs. */
enum class FailureClass(val wireName: String) {
    TIMEOUT("timeout"),
    REFUSED("refused"),
    NO_NETWORK("no_network"),
    DNS("dns"),
    TUN("tun"),
    AUTH("auth"),
    CANCELLED("cancelled"),
    OTHER("other"),
}
