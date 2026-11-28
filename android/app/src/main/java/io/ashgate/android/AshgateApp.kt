package io.ashgate.android

import android.Manifest
import android.app.Activity
import android.app.ActivityManager
import android.app.Application
import android.content.BroadcastReceiver
import android.content.ComponentCallbacks2
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Debug
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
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
    /** True while at least one Activity is started and the change is not a rotation. */
    @Volatile
    private var isForeground = false

    private var startedActivities = 0

    /** A stop that was a configuration change: the next start is not «app foreground». */
    private var configChangePending = false

    private var lastIdleMode: Boolean? = null
    private var lastPowerSaveMode: Boolean? = null

    override fun onCreate() {
        super.onCreate()
        AppLog.init(this)
        installCrashHandler()
        logStartup()
        logSystemState()
        logPreviousProcessExit()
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
            AppLog.i(
                LogCategory.LIFECYCLE,
                "configuration changed",
                mapOf(
                    "orientation" to orientation,
                    "uiMode" to uiMode,
                    "locale" to locale,
                    "fontScale" to newConfig.fontScale,
                ),
            )
        } catch (_: Throwable) {
            // Nothing to report and nothing to break.
        }
    }

    @Suppress("DEPRECATION")
    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        val critical = level == ComponentCallbacks2.TRIM_MEMORY_RUNNING_CRITICAL ||
            level == ComponentCallbacks2.TRIM_MEMORY_COMPLETE
        if (critical) {
            AppLog.e(LogCategory.ERROR, "memory critical", memoryContext("trimLevel" to level))
        } else {
            // Ordinary trims come in bursts; one line per window is enough.
            AppLog.w(
                LogCategory.SYSTEM,
                "memory trim",
                memoryContext("trimLevel" to level),
                rateLimitKey = "memory_trim",
            )
        }
    }

    override fun onLowMemory() {
        super.onLowMemory()
        AppLog.e(LogCategory.ERROR, "low memory", memoryContext("trimLevel" to "onLowMemory"))
    }

    // ---- Crash ----

    private fun installCrashHandler() {
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, error ->
            try {
                // logSync flushes the queue first, so the crash is the last record on disk.
                AppLog.logSync(
                    level = LogLevel.ERROR,
                    category = LogCategory.ERROR,
                    message = "uncaught exception",
                    ctx = mapOf("thread" to thread.name, "isOom" to (error is OutOfMemoryError)),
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
                LogCategory.LIFECYCLE,
                "app onCreate",
                mapOf(
                    "versionName" to (info?.versionName ?: "unknown"),
                    "versionCode" to versionCode,
                    "sdkInt" to Build.VERSION.SDK_INT,
                    "androidRelease" to Build.VERSION.RELEASE,
                    "model" to Build.MODEL,
                    "manufacturer" to Build.MANUFACTURER,
                    "abi" to (Build.SUPPORTED_ABIS.firstOrNull() ?: "unknown"),
                    "logLevel" to AppLog.minLevel.name,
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
            lastIdleMode = idle
            lastPowerSaveMode = powerSave
            val ignoringBattery = try {
                pm?.isIgnoringBatteryOptimizations(packageName) ?: false
            } catch (_: Throwable) {
                false
            }
            AppLog.i(
                LogCategory.SYSTEM,
                "system state",
                mapOf(
                    "isDeviceIdleMode" to idle,
                    "isPowerSaveMode" to powerSave,
                    "isIgnoringBatteryOptimizations" to ignoringBattery,
                    "isInteractive" to (pm?.isInteractive ?: false),
                    "postNotifications" to notificationPermission(),
                    "camera" to hasPermission(Manifest.permission.CAMERA),
                    "vpnPrepared" to vpnPrepared(),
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

    private fun vpnPrepared(): Boolean = try {
        VpnService.prepare(this) == null
    } catch (_: Exception) {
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
                    AppLog.w(LogCategory.SYSTEM, "previous process exit", ctx)
                } else {
                    AppLog.i(LogCategory.SYSTEM, "previous process exit", ctx)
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
                LogCategory.LIFECYCLE,
                "activity created",
                mapOf(
                    "activity" to activity.javaClass.simpleName,
                    "hasSavedState" to (savedInstanceState != null),
                ),
            )
        }

        override fun onActivityStarted(activity: Activity) {
            val wasForeground = startedActivities > 0
            startedActivities++
            AppLog.d(
                LogCategory.LIFECYCLE,
                "activity started",
                mapOf("activity" to activity.javaClass.simpleName),
            )
            if (!wasForeground) {
                if (configChangePending) {
                    // A rotation: the app never left the foreground.
                    configChangePending = false
                } else {
                    isForeground = true
                    AppLog.i(LogCategory.LIFECYCLE, "app foreground")
                }
            }
        }

        override fun onActivityResumed(activity: Activity) {
            AppLog.d(
                LogCategory.LIFECYCLE,
                "activity resumed",
                mapOf("activity" to activity.javaClass.simpleName),
            )
        }

        override fun onActivityPaused(activity: Activity) {
            AppLog.d(
                LogCategory.LIFECYCLE,
                "activity paused",
                mapOf("activity" to activity.javaClass.simpleName),
            )
        }

        override fun onActivityStopped(activity: Activity) {
            val changingConfigurations = activity.isChangingConfigurations
            if (startedActivities > 0) startedActivities--
            AppLog.d(
                LogCategory.LIFECYCLE,
                "activity stopped",
                mapOf(
                    "activity" to activity.javaClass.simpleName,
                    "changingConfigurations" to changingConfigurations,
                ),
            )
            if (startedActivities == 0) {
                if (changingConfigurations) {
                    configChangePending = true
                } else {
                    isForeground = false
                    configChangePending = false
                    AppLog.i(LogCategory.LIFECYCLE, "app background")
                }
            }
        }

        override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) {
            AppLog.d(
                LogCategory.LIFECYCLE,
                "activity saved state",
                mapOf("activity" to activity.javaClass.simpleName),
            )
        }

        override fun onActivityDestroyed(activity: Activity) {
            AppLog.i(
                LogCategory.LIFECYCLE,
                "activity destroyed",
                mapOf(
                    "activity" to activity.javaClass.simpleName,
                    "isFinishing" to activity.isFinishing,
                    "isChangingConfigurations" to activity.isChangingConfigurations,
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
                            AppLog.i(
                                LogCategory.SYSTEM,
                                "device idle mode changed",
                                mapOf("old" to lastIdleMode, "new" to now),
                            )
                            lastIdleMode = now
                        }

                        PowerManager.ACTION_POWER_SAVE_MODE_CHANGED -> {
                            val now = pm.isPowerSaveMode
                            AppLog.i(
                                LogCategory.SYSTEM,
                                "power save mode changed",
                                mapOf("old" to lastPowerSaveMode, "new" to now),
                            )
                            lastPowerSaveMode = now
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
                    if (!isForeground || Debug.isDebuggerConnected()) {
                        Thread.sleep(WATCHDOG_IDLE_SLEEP_MS)
                        continue
                    }
                    val answered = AtomicBoolean(false)
                    val postedAt = SystemClock.elapsedRealtime()
                    mainHandler.post { answered.set(true) }
                    Thread.sleep(WATCHDOG_BLOCK_MS)
                    if (answered.get() || !isForeground || Debug.isDebuggerConnected()) continue
                    val now = SystemClock.elapsedRealtime()
                    if (now - lastReportAt < WATCHDOG_COOLDOWN_MS) continue
                    lastReportAt = now
                    val stack = mainThread.stackTrace
                        .take(MAX_STACK_FRAMES)
                        .joinToString("\n") { it.toString() }
                    AppLog.w(
                        LogCategory.ERROR,
                        "anr suspected",
                        mapOf("blockedMs" to (now - postedAt), "mainStack" to stack),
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
        map["usedHeapMb"] = (runtime.totalMemory() - runtime.freeMemory()) / MIB
        map["maxHeapMb"] = runtime.maxMemory() / MIB
        if (extra != null) map[extra.first] = extra.second
        return map
    }

    private companion object {
        const val WATCHDOG_NAME = "ashgate-anr-watchdog"
        const val WATCHDOG_IDLE_SLEEP_MS = 2000L
        const val WATCHDOG_BLOCK_MS = 3000L
        const val WATCHDOG_COOLDOWN_MS = 15_000L
        const val MAX_STACK_FRAMES = 40
        const val MIB = 1024L * 1024L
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
