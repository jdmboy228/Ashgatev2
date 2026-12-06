package io.ashgate.android

import android.content.Context
import android.content.pm.ApplicationInfo

/** Persisted minimum log level, shared by [AppLog] and the settings screen. */
object LogSettings {
    private const val PREFS_NAME = "ashgate_log_prefs"
    private const val KEY_LEVEL = "level"

    /**
     * The default level of a build: [LogLevel.DEBUG] while the app is
     * debuggable (a downloaded log then carries the full detail a bug report
     * needs), [LogLevel.INFO] in a release build, so debug records are off
     * unless the user asks for them in the logs screen.
     */
    fun defaultLevel(ctx: Context): LogLevel =
        defaultLevelForDebuggable((ctx.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0)

    /** The default level for a build with or without the debuggable flag; pure, for tests. */
    internal fun defaultLevelForDebuggable(debuggable: Boolean): LogLevel =
        if (debuggable) LogLevel.DEBUG else LogLevel.INFO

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
