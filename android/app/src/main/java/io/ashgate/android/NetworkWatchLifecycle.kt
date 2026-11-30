package io.ashgate.android

/**
 * Bookkeeping for exactly one registered `ConnectivityManager.NetworkCallback`
 * and its dedicated `HandlerThread`.
 *
 * The Android handles stay in [TunnelService]; this holder enforces the rules
 * that are easy to get wrong and are independent of the platform:
 *
 * - only one registration may be live at a time ([begin] rejects a second
 *   attempt, [isRegistered] is the `watch()` guard);
 * - a callback counts as registered only after the platform accepted it
 *   ([registered]), so a registration that threw leaves nothing for a later
 *   `unregisterNetworkCallback`;
 * - [end] returns the callback and API to clean up at most once, so `stop()`,
 *   `onDestroy()` and the defensive call at the start of `watch()` cannot
 *   unregister the same callback twice or forget to signal the thread;
 * - callbacks already queued on the network thread are dropped after [end]
 *   through [isCurrent].
 *
 * Pure Kotlin: no `android.*` types, so the lifecycle rules run in JVM tests.
 */
internal class NetworkWatchLifecycle {
    /** What one [end] hands back: the callback to unregister, if any. */
    data class Ended(
        val callback: Any?,
        val api: String?,
        val threadStarted: Boolean,
    )

    private var token: Any? = null
    private var callback: Any? = null
    private var api: String? = null
    private var thread = false

    /**
     * Starts a registration attempt and returns its token. Null means an
     * attempt or a registration is already live; the caller must [end] the
     * previous one first.
     */
    @Synchronized
    fun begin(): Any? {
        if (token != null || callback != null) return null
        return Any().also { token = it }
    }

    /** Records that the HandlerThread has been started. */
    @Synchronized
    fun threadStarted() {
        if (token != null) thread = true
    }

    /**
     * Records the callback after `registerNetworkCallback` succeeded. Without
     * a [begin] token, or when a callback is already recorded, this is a
     * no-op: a stale callback can never replace the live one.
     */
    @Synchronized
    fun registered(callback: Any, api: String) {
        if (token == null || this.callback != null) return
        this.callback = callback
        this.api = api
    }

    /** True while a callback is registered; the single-registration guard. */
    @Synchronized
    fun isRegistered(): Boolean = callback != null

    /** True while [candidate] is the token of the current attempt. */
    @Synchronized
    fun isCurrent(candidate: Any?): Boolean = candidate != null && candidate === token

    /**
     * Ends the attempt and returns its callback, API and thread flag. The
     * second and later calls return null, which is what makes `unwatch()`
     * idempotent and the unregister call exactly-once.
     */
    @Synchronized
    fun end(): Ended? {
        if (token == null && callback == null && !thread) return null
        val ended = Ended(callback, api, thread)
        token = null
        callback = null
        api = null
        thread = false
        return ended
    }
}
