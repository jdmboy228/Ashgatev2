package io.ashgate.android

/**
 * Pure rules for the `reason` fields of tunnel records, kept out of
 * [TunnelService] so they run in plain JVM tests.
 *
 * Allowed `reason` values. Start reasons:
 * - `user_connect` — MainActivity and the VPN consent flow;
 * - `profile_switch` — ProfileActivity, ProfilesActivity, ProfileImporter;
 * - `rules_changed` — AppsActivity;
 * - `system_start` — the system started or restarted the service;
 * - `user_retry` — the «Повторить» action;
 * - `blocked_retry` — the internal backoff from BLOCKED;
 * - `network_change`, `network_change_unvalidated` (from NetworkChangeTracker),
 *   `network_validated`, `package_added`, `package_removed` — internal restarts
 *   after the network or the app set changed;
 * - `tun_dead`, `core_dead`, `doze_resume`, `health_check` — health-check
 *   decisions that rebuild or restart Xray; they reach `mobile.Start` unchanged;
 * - `doze`, `no_physical`, `just_changed`, `not_validated` — DEFER-only reasons
 *   of the same health check: they are logged as a deferred check and never
 *   reach `mobile.Start`.
 *
 * Disconnect reasons:
 * - `user_disconnect` — a manual stop;
 * - `profile_switch`, `rules_changed` — the user change that required stopping;
 * - `vpn_revoked`, `no_vpn_permission`, `package_removed`;
 * - a failure code: `start_failed`, `tun_establish_failed`, `restart_failed`,
 *   `auth_failed`, `need_profile`, `need_apps`, `store_unavailable`, `service_destroyed`.
 *
 * The explicit intent reason always wins over the action-based heuristic.
 */
object TunnelLogRules {
    const val EXTRA_REASON = "io.ashgate.android.REASON"

    const val USER_CONNECT = "user_connect"
    const val USER_DISCONNECT = "user_disconnect"
    const val PROFILE_SWITCH = "profile_switch"
    const val RULES_CHANGED = "rules_changed"
    const val SYSTEM_START = "system_start"
    const val USER_RETRY = "user_retry"
    const val BLOCKED_RETRY = "blocked_retry"

    const val VPN_REVOKED = "vpn_revoked"
    const val NO_VPN_PERMISSION = "no_vpn_permission"
    const val PACKAGE_REMOVED = "package_removed"
    const val PACKAGE_ADDED = "package_added"

    // Network restarts and health-check decisions that reach mobile.Start.
    const val NETWORK_CHANGE = "network_change"
    const val NETWORK_VALIDATED = "network_validated"
    const val TUN_DEAD = "tun_dead"
    const val CORE_DEAD = "core_dead"
    const val DOZE_RESUME = "doze_resume"
    const val DOZE = "doze"
    const val HEALTH_CHECK = "health_check"
    const val NO_PHYSICAL = "no_physical"
    const val JUST_CHANGED = "just_changed"
    const val NOT_VALIDATED = "not_validated"

    const val AUTH_FAILED = "auth_failed"
    const val START_FAILED = "start_failed"
    const val TUN_ESTABLISH_FAILED = "tun_establish_failed"
    const val RESTART_FAILED = "restart_failed"
    const val NEED_PROFILE = "need_profile"
    const val NEED_APPS = "need_apps"
    const val STORE_UNAVAILABLE = "store_unavailable"
    const val SERVICE_DESTROYED = "service_destroyed"
    const val STATE_CHANGE = "state_change"

    /** Explicit intent reason wins; the command heuristic fills the gap. */
    fun resolveStartReason(explicit: String?, heuristic: String): String {
        val trimmed = explicit?.trim()
        return if (!trimmed.isNullOrEmpty()) trimmed else heuristic
    }

    /** [reason] when it has content, otherwise [fallback]; never blank. */
    fun reasonOrDefault(reason: String?, fallback: String): String {
        val trimmed = reason?.trim()
        return if (!trimmed.isNullOrEmpty()) trimmed else fallback
    }

    /** Only a tunnel in ON was up; STARTING, BLOCKED and OFF never connected. */
    fun wasUp(stateName: String): Boolean = stateName == "ON"
}
