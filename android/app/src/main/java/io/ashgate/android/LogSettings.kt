package io.ashgate.android

import android.content.Context
import android.content.pm.ApplicationInfo

/** Persisted minimum log level, shared by [AppLog] and the settings screen. */
object LogSettings {
    private const val PREFS_NAME = "ashgate_log_prefs"
    private const val KEY_LEVEL = "level"

    /**
     * DEBUG builds log everything by default; release builds stay at INFO so
     * a downloaded log does not contain routine chatter.
     */
    fun defaultLevel(ctx: Context): LogLevel {
        val applicationInfo = ctx.applicationContext.applicationInfo
        val debuggable = (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        return if (debuggable) LogLevel.VERBOSE else LogLevel.INFO
    }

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
