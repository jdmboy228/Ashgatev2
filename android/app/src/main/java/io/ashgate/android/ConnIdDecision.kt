package io.ashgate.android

/**
 * Which `conn_id` a Go-core event belongs to.
 *
 * The core now writes its own `conn_id` on every event (an empty value when no
 * session runs). An explicit key always wins, even when its value is empty: an
 * event from a session that has already ended must stay unbound instead of
 * being stamped with the next session's id. [current] is only the fallback for
 * an old core that sends no key at all.
 */
internal object ConnIdDecision {
    fun resolve(explicitKeyPresent: Boolean, explicitValue: String?, current: String?): String? =
        if (explicitKeyPresent) {
            explicitValue?.takeIf { it.isNotEmpty() }
        } else {
            current
        }
}
