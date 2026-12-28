package io.ashgate.android

import android.Manifest
import android.app.Activity
import android.app.ActivityManager
import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.os.Build
import android.os.Bundle
import android.os.Debug
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import io.ashgate.mobile.Mobile
import java.util.concurrent.atomic.AtomicBoolean

/**
 * The process-wide hooks of the structured log: a crash handler that writes the
 * last record synchronously, a snapshot of the device and of the previous
 * process exit at start, Activity lifecycle records, the foreground counter
 * (a background app never runs the ANR watchdog), Doze and power-save changes,
 * and a light main-thread watchdog.
 *
 * Every hook is diagnostics only: each one catches its own failures so that
 * logging can never take the app down or keep it from starting.
 */
class AshgateApp : Application() {
    /** Blocks the ANR watchdog thread while the app is in the background. */
    private val watchdogGate = AnrWatchdogGate()

    private var startedActivities = 0

    /** A stop that was a configuration change: the next start is not «app foreground». */
    private var configChangePending = false

    private var lastIdleMode: Boolean? = null
    private var lastPowerSaveMode: Boolean? = null

    /**
     * The last configuration seen apart from orientation. A rotation changes
     * only the orientation, so the change is a DEBUG line instead of INFO.
     */
    private var lastConfigNonOrientation: Triple<String, String, Float>? = null

    override fun onCreate() {
        super.onCreate()
        AppLog.init(this)
        installCrashHandler()
        Thread({
            logStartup()
            logSystemState()
            logPreviousProcessExit()
        }, "ashgate-startup").start()
        registerActivityLifecycleCallbacks(LifecycleWatcher())
        registerPowerModeReceiver()
        startAnrWatchdog()
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        try {
            val orientation = when (newConfig.orientation) {
                Configuration.ORIENTATION_LANDSCAPE -> "landscape"
                Configuration.ORIENTATION_PORTRAIT -> "portrait"
                else -> "other"
            }
            val uiMode = when (newConfig.uiMode and Configuration.UI_MODE_TYPE_MASK) {
                Configuration.UI_MODE_TYPE_NORMAL -> "normal"
                Configuration.UI_MODE_TYPE_DESK -> "desk"
                Configuration.UI_MODE_TYPE_CAR -> "car"
                Configuration.UI_MODE_TYPE_TELEVISION -> "television"
                Configuration.UI_MODE_TYPE_APPLIANCE -> "appliance"
                Configuration.UI_MODE_TYPE_WATCH -> "watch"
                else -> "unknown"
            }
            val locale = newConfig.locales.get(0)?.toLanguageTag() ?: ""
            val nonOrientation = Triple(uiMode, locale, newConfig.fontScale)
            val onlyOrientationChanged = lastConfigNonOrientation == nonOrientation
            lastConfigNonOrientation = nonOrientation
            val fields = mapOf(
                "orientation" to orientation,
                "ui_mode" to uiMode,
                "locale" to locale,
                "font_scale" to newConfig.fontScale,
            )
            if (onlyOrientationChanged) {
                AppLog.d(
                    LogComponent.APP,
                    LogEvents.APP_CONFIG_CHANGE,
                    "configuration changed",
                    fields,
                )
            } else {
                AppLog.i(
                    LogComponent.APP,
                    LogEvents.APP_CONFIG_CHANGE,
                    "configuration changed",
                    fields,
                )
            }
        } catch (_: Throwable) {
            // Nothing to report and nothing to break.
        }
    }

    @Suppress("DEPRECATION")
    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        val mapped = MemoryTrim.levelFor(level)
        if (mapped == LogLevel.ERROR) {
            AppLog.e(
                LogComponent.DIAG,
                LogEvents.SYS_MEMORY_LOW,
                "memory critical",
                memoryContext("trim_level" to level),
            )
        } else {
            // Ordinary trims come in bursts; one line per window is enough.
            // A hidden UI or a background trim is INFO, not WARN.
            AppLog.log(
                level = mapped,
                component = LogComponent.DIAG,
                event = LogEvents.SYS_MEMORY_TRIM,
                msg = "memory trim",
                fields = memoryContext("trim_level" to level),
                rateLimitKey = "memory_trim",
            )
        }
    }

    override fun onLowMemory() {
        super.onLowMemory()
        AppLog.e(
            LogComponent.DIAG,
            LogEvents.SYS_MEMORY_LOW,
            "low memory",
            memoryContext("trim_level" to "onLowMemory"),
        )
    }

    // ---- Crash ----

    private fun installCrashHandler() {
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, error ->
            try {
                // logSync flushes the queue first, so the crash is the last record on disk.
                AppLog.logSync(
                    level = LogLevel.ERROR,
                    component = LogComponent.DIAG,
                    event = LogEvents.RUNTIME_PANIC,
                    msg = "uncaught exception",
                    fields = mapOf(
                        "crash_thread" to thread.name,
                        "is_oom" to (error is OutOfMemoryError),
                    ),
                    throwable = error,
                )
            } catch (_: Throwable) {
                // Never hide the original crash.
            }
            if (previous != null) previous.uncaughtException(thread, error) else throw error
        }
    }

    // ---- Startup snapshots ----

    @Suppress("DEPRECATION")
    private fun logStartup() {
        try {
            val info = try {
                packageManager.getPackageInfo(packageName, 0)
            } catch (_: PackageManager.NameNotFoundException) {
                null
            }
            val versionCode = info?.let {
                if (Build.VERSION.SDK_INT >= 28) it.longVersionCode else it.versionCode.toLong()
            } ?: -1L
            AppLog.i(
                LogComponent.APP,
                LogEvents.APP_START,
                "app started",
                mapOf(
                    "version" to (info?.versionName ?: "unknown"),
                    "version_code" to versionCode,
                    "sdk_int" to Build.VERSION.SDK_INT,
                    "android_release" to Build.VERSION.RELEASE,
                    "model" to Build.MODEL,
                    "manufacturer" to Build.MANUFACTURER,
                    "abi" to (Build.SUPPORTED_ABIS.firstOrNull() ?: "unknown"),
                    "log_level" to AppLog.minLevel.shortName,
                ),
            )
        } catch (_: Throwable) {
            // A missing package manager answer must not stop the start.
        }
    }

    private fun logSystemState() {
        try {
            val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
            val idle = try {
                pm?.isDeviceIdleMode ?: false
            } catch (_: Throwable) {
                false
            }
            val powerSave = try {
                pm?.isPowerSaveMode ?: false
            } catch (_: Throwable) {
                false
            }
            Handler(Looper.getMainLooper()).post {
                // A broadcast may already have supplied a newer value.
                if (lastIdleMode == null) lastIdleMode = idle
                if (lastPowerSaveMode == null) lastPowerSaveMode = powerSave
            }
            val ignoringBattery = try {
                pm?.isIgnoringBatteryOptimizations(packageName) ?: false
            } catch (_: Throwable) {
                false
            }
            AppLog.i(
                LogComponent.DIAG,
                LogEvents.LOG_MESSAGE,
                "system state",
                mapOf(
                    "is_device_idle_mode" to idle,
                    "is_power_save_mode" to powerSave,
                    "is_ignoring_battery_optimizations" to ignoringBattery,
                    "is_interactive" to (pm?.isInteractive ?: false),
                    "post_notifications" to notificationPermission(),
                    "camera" to hasPermission(Manifest.permission.CAMERA),
                ),
            )
        } catch (_: Throwable) {
            // Diagnostics only.
        }
    }

    /** True when POST_NOTIFICATIONS is granted; "not_required" before Android 13. */
    private fun notificationPermission(): Any =
        if (Build.VERSION.SDK_INT >= 33) hasPermission(Manifest.permission.POST_NOTIFICATIONS) else "not_required"

    private fun hasPermission(permission: String): Boolean = try {
        checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED
    } catch (_: Throwable) {
        false
    }

    /** Android 11 keeps the reason the previous process died; it explains a start after a crash. */
    private fun logPreviousProcessExit() {
        if (Build.VERSION.SDK_INT >= 30) {
            try {
                val am = getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager ?: return
                val reason = am.getHistoricalProcessExitReasons(packageName, 0, 1).firstOrNull() ?: return
                val code = reason.reason
                val ctx = mapOf<String, Any?>(
                    "reason" to exitReasonName(code),
                    "status" to reason.status,
                    "importance" to reason.importance,
                    "timestamp" to reason.timestamp,
                    "description" to (reason.description?.let { LogSanitizer.sanitizeText(it) } ?: ""),
                )
                if (isBadExit(code)) {
                    AppLog.w(LogComponent.APP, LogEvents.APP_EXIT_PREVIOUS, "previous process exit", ctx)
                } else {
                    AppLog.i(LogComponent.APP, LogEvents.APP_EXIT_PREVIOUS, "previous process exit", ctx)
                }
            } catch (_: Throwable) {
                // Historical exits are a diagnostic extra, never a reason to fail the start.
            }
        }
    }

    private fun isBadExit(reason: Int): Boolean =
        reason == ApplicationExitInfoCodes.CRASH ||
            reason == ApplicationExitInfoCodes.CRASH_NATIVE ||
            reason == ApplicationExitInfoCodes.ANR ||
            reason == ApplicationExitInfoCodes.LOW_MEMORY

    private fun exitReasonName(reason: Int): String = when (reason) {
        ApplicationExitInfoCodes.CRASH -> "crash"
        ApplicationExitInfoCodes.CRASH_NATIVE -> "crash_native"
        ApplicationExitInfoCodes.ANR -> "anr"
        ApplicationExitInfoCodes.LOW_MEMORY -> "low_memory"
        ApplicationExitInfoCodes.EXIT_SELF -> "exit_self"
        ApplicationExitInfoCodes.SIGNALED -> "signaled"
        ApplicationExitInfoCodes.USER_REQUESTED -> "user_requested"
        ApplicationExitInfoCodes.INITIALIZATION_FAILURE -> "initialization_failure"
        ApplicationExitInfoCodes.PERMISSION_CHANGE -> "permission_change"
        ApplicationExitInfoCodes.OTHER -> "other"
        ApplicationExitInfoCodes.UNKNOWN -> "unknown"
        else -> "reason_" + reason
    }

    // ---- Activities: lifecycle records and the foreground counter ----

    private inner class LifecycleWatcher : Application.ActivityLifecycleCallbacks {
        override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) {
            AppLog.i(
                LogComponent.UI,
                LogEvents.UI_WINDOW_OPEN,
                "activity created",
                mapOf(
                    "screen" to activity.javaClass.simpleName,
                    "has_saved_state" to (savedInstanceState != null),
                ),
            )
        }

        override fun onActivityStarted(activity: Activity) {
            val wasForeground = startedActivities > 0
            startedActivities++
            AppLog.d(
                LogComponent.UI,
                LogEvents.UI_SCREEN_LIFECYCLE,
                "activity started",
                mapOf(
                    "screen" to activity.javaClass.simpleName,
                    "lifecycle" to "started",
                ),
            )
            if (!wasForeground) {
                if (configChangePending) {
                    // A rotation: the app never left the foreground.
                    configChangePending = false
                } else {
                    watchdogGate.setForeground(true)
                    AppLog.i(LogComponent.APP, LogEvents.APP_FOREGROUND, "app foreground")
                    updateForeground(true)
                }
            }
        }

        override fun onActivityResumed(activity: Activity) {
            AppLog.d(
                LogComponent.UI,
                LogEvents.UI_SCREEN_LIFECYCLE,
                "activity resumed",
                mapOf(
                    "screen" to activity.javaClass.simpleName,
                    "lifecycle" to "resumed",
                ),
            )
        }

        override fun onActivityPaused(activity: Activity) {
            AppLog.d(
                LogComponent.UI,
                LogEvents.UI_SCREEN_LIFECYCLE,
                "activity paused",
                mapOf(
                    "screen" to activity.javaClass.simpleName,
                    "lifecycle" to "paused",
                ),
            )
        }

        override fun onActivityStopped(activity: Activity) {
            val changingConfigurations = activity.isChangingConfigurations
            if (startedActivities > 0) startedActivities--
            AppLog.d(
                LogComponent.UI,
                LogEvents.UI_SCREEN_LIFECYCLE,
                "activity stopped",
                mapOf(
                    "screen" to activity.javaClass.simpleName,
                    "lifecycle" to "stopped",
                    "is_changing_configurations" to changingConfigurations,
                ),
            )
            if (startedActivities == 0) {
                if (changingConfigurations) {
                    configChangePending = true
                } else {
                    watchdogGate.setForeground(false)
                    configChangePending = false
                    AppLog.i(LogComponent.APP, LogEvents.APP_BACKGROUND, "app background")
                    updateForeground(false)
                }
            }
        }

        override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) {
            AppLog.d(
                LogComponent.UI,
                LogEvents.UI_SCREEN_LIFECYCLE,
                "activity saved state",
                mapOf(
                    "screen" to activity.javaClass.simpleName,
                    "lifecycle" to "save_state",
                ),
            )
        }

        override fun onActivityDestroyed(activity: Activity) {
            AppLog.i(
                LogComponent.UI,
                LogEvents.UI_WINDOW_CLOSE,
                "activity destroyed",
                mapOf(
                    "screen" to activity.javaClass.simpleName,
                    "is_finishing" to activity.isFinishing,
                    "is_changing_configurations" to activity.isChangingConfigurations,
                ),
            )
        }
    }

    // ---- Doze and power save ----

    private fun registerPowerModeReceiver() {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                try {
                    val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return
                    when (intent.action) {
                        PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED -> {
                            val now = pm.isDeviceIdleMode
                            // The broadcast can repeat the old value; a record
                            // with old == new says nothing.
                            if (lastIdleMode != now) {
                                AppLog.i(
                                    LogComponent.DIAG,
                                    LogEvents.SYS_POWER_IDLE,
                                    "device idle mode changed",
                                    mapOf("old" to lastIdleMode, "new" to now),
                                )
                                lastIdleMode = now
                            }
                            syncCoreInteractive()
                        }

                        PowerManager.ACTION_POWER_SAVE_MODE_CHANGED -> {
                            val now = pm.isPowerSaveMode
                            if (lastPowerSaveMode != now) {
                                AppLog.i(
                                    LogComponent.DIAG,
                                    LogEvents.SYS_POWER_SAVE,
                                    "power save mode changed",
                                    mapOf("old" to lastPowerSaveMode, "new" to now),
                                )
                                lastPowerSaveMode = now
                            }
                        }
                    }
                } catch (_: Throwable) {
                    // A missed mode change is not worth a crash.
                }
            }
        }
        val filter = IntentFilter().apply {
            addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
            addAction(PowerManager.ACTION_POWER_SAVE_MODE_CHANGED)
        }
        try {
            if (Build.VERSION.SDK_INT >= 33) {
                registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                registerReceiver(receiver, filter)
            }
        } catch (_: Throwable) {
            // Some firmwares refuse the registration; the rest of the log still works.
        }
    }

    // ---- ANR watchdog ----

    /**
     * A daemon thread that pings the main looper while the app is in the
     * foreground. If a ping is not answered within [WATCHDOG_BLOCK_MS], the
     * main-thread stack is recorded once, with a cooldown so a long block does
     * not flood the log. In the background (or under a debugger) it only sleeps.
     */
    private fun startAnrWatchdog() {
        val thread = Thread(Runnable {
            val mainHandler = Handler(Looper.getMainLooper())
            val mainThread = Looper.getMainLooper().thread
            var lastReportAt = 0L
            while (true) {
                try {
                    if (!watchdogGate.isForeground) {
                        watchdogGate.awaitForeground()
                        continue
                    }
                    if (Debug.isDebuggerConnected()) {
                        Thread.sleep(WATCHDOG_IDLE_SLEEP_MS)
                        continue
                    }
                    val answered = AtomicBoolean(false)
                    val postedAt = SystemClock.elapsedRealtime()
                    mainHandler.post { answered.set(true) }
                    Thread.sleep(WATCHDOG_BLOCK_MS)
                    if (answered.get() || !watchdogGate.isForeground || Debug.isDebuggerConnected()) continue
                    val now = SystemClock.elapsedRealtime()
                    if (now - lastReportAt < WATCHDOG_COOLDOWN_MS) continue
                    lastReportAt = now
                    val stack = mainThread.stackTrace
                        .take(MAX_STACK_FRAMES)
                        .joinToString("\n") { it.toString() }
                    val blockedMs = now - postedAt
                    AppLog.e(
                        LogComponent.WATCHDOG,
                        LogEvents.WATCHDOG_GOROUTINE_STALLED,
                        "main thread stalled (ANR suspected)",
                        fields = mapOf(
                            "operation" to "main_looper",
                            "elapsed_ms" to blockedMs,
                            "main_stack" to stack,
                        ),
                        durationMs = blockedMs,
                        rateLimitKey = "anr",
                    )
                } catch (_: InterruptedException) {
                    return@Runnable
                } catch (_: Throwable) {
                    // The watchdog must never bring the app down.
                }
            }
        }, WATCHDOG_NAME)
        thread.isDaemon = true
        thread.start()
    }

    private fun memoryContext(extra: Pair<String, Any?>? = null): Map<String, Any?> {
        val runtime = Runtime.getRuntime()
        val map = LinkedHashMap<String, Any?>()
        map["used_heap_mb"] = (runtime.totalMemory() - runtime.freeMemory()) / MIB
        map["max_heap_mb"] = runtime.maxMemory() / MIB
        if (extra != null) map[extra.first] = extra.second
        return map
    }

    companion object {
        @Volatile
        var isUiForeground = false
            private set

        @Synchronized
        private fun updateForeground(foreground: Boolean) {
            isUiForeground = foreground
            syncCoreInteractive()
        }

        // Serialize service refreshes with Activity transitions.
        @Synchronized
        internal fun syncCoreInteractive() {
            try {
                Mobile.setInteractive(isUiForeground)
            } catch (_: Throwable) {
                // Optional performance sampling hint.
            }
        }

        private const val WATCHDOG_NAME = "ashgate-anr-watchdog"
        private const val WATCHDOG_IDLE_SLEEP_MS = 2000L
        private const val WATCHDOG_BLOCK_MS = 3000L
        private const val WATCHDOG_COOLDOWN_MS = 15_000L
        private const val MAX_STACK_FRAMES = 40
        private const val MIB = 1024L * 1024L
    }
}

/**
 * Values of `ApplicationExitInfo.getReason()` for Android 11+, kept as plain
 * numbers so the Application class never refers to an API 30 type on older
 * devices.
 */
private object ApplicationExitInfoCodes {
    const val UNKNOWN = 0
    const val EXIT_SELF = 1
    const val SIGNALED = 2
    const val LOW_MEMORY = 3
    const val CRASH = 4
    const val CRASH_NATIVE = 5
    const val ANR = 6
    const val INITIALIZATION_FAILURE = 7
    const val PERMISSION_CHANGE = 8
    const val USER_REQUESTED = 10
    const val OTHER = 13
}
