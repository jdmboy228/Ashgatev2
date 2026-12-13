package app.ashgate.stress.checks

/**
 * Pure-Kotlin schedule and VPN-absence tracker for [LeakWindowRunner].
 * Accumulates time spent without an active VPN and emits the 4 guided user
 * action prompts at +1 s, 25%, 50%, and 75% of the window duration.
 */
internal class WindowScheduleTracker(
    private val startedAtMs: Long,
    private val durationMsTarget: Long,
    initialVpnActive: Boolean
) {
    private val promptAtMs = longArrayOf(
        startedAtMs + 1_000L,
        startedAtMs + (durationMsTarget * 25L) / 100L,
        startedAtMs + (durationMsTarget * 50L) / 100L,
        startedAtMs + (durationMsTarget * 75L) / 100L
    )
    private val promptEmitted = BooleanArray(PROMPTS.size)

    private var lastTickAtMs: Long = startedAtMs
    private var lastVpnActive: Boolean = initialVpnActive
    private var vpnAbsentDurationMs: Long = 0L

    fun isFinished(nowMs: Long): Boolean = (nowMs - startedAtMs) >= durationMsTarget

    fun remainingSec(nowMs: Long): Long =
        ((durationMsTarget - (nowMs - startedAtMs)) / 1000L).coerceAtLeast(0L)

    fun vpnAbsentDurationMs(): Long = vpnAbsentDurationMs

    fun advance(nowMs: Long, currentVpnActive: Boolean): List<String> {
        val delta = (nowMs - lastTickAtMs).coerceAtLeast(0L)
        if (!lastVpnActive || !currentVpnActive) {
            vpnAbsentDurationMs += delta
        }
        lastVpnActive = currentVpnActive
        lastTickAtMs = nowMs

        val due = mutableListOf<String>()
        for (i in PROMPTS.indices) {
            if (!promptEmitted[i] && nowMs >= promptAtMs[i]) {
                promptEmitted[i] = true
                due += PROMPTS[i]
            }
        }
        return due
    }

    companion object {
        val PROMPTS = listOf(
            ">> Действие: Переключите Wi-Fi ↔ мобильную сеть",
            ">> Действие: Включите/выключите режим полёта",
            ">> Действие: Сверните приложение / выключите экран",
            ">> Действие: Перезапустите Ashgate"
        )
    }
}
