package io.ashgate.android

import android.content.Context

/** Persisted minimum log level, shared by [AppLog] and the settings screen. */
object LogSettings {
    private const val PREFS_NAME = "ashgate_log_prefs"
    private const val KEY_LEVEL = "level"

    /**
     * The default level while the app is in beta: [LogLevel.DEBUG] in every
     * build type, so a downloaded log carries the full detail a bug report
     * needs. The user can still raise the level in the logs screen.
     */
    fun defaultLevel(ctx: Context): LogLevel = LogLevel.DEBUG

    /** The stored level, or [defaultLevel] when the user never chose one. */
    fun getLevel(ctx: Context): LogLevel {
        val stored = prefs(ctx).getString(KEY_LEVEL, null)
        return LogLevel.fromName(stored) ?: defaultLevel(ctx)
    }

    /** Stores [level] and returns the previous one. */
    fun setLevel(ctx: Context, level: LogLevel): LogLevel {
        val previous = getLevel(ctx)
        prefs(ctx).edit().putString(KEY_LEVEL, level.name).apply()
        return previous
    }

    /** True when the user explicitly chose a level. */
    fun isCustomLevel(ctx: Context): Boolean = prefs(ctx).contains(KEY_LEVEL)

    private fun prefs(ctx: Context) =
        ctx.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
}
