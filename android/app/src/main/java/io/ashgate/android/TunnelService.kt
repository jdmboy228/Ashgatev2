package io.ashgate.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import io.ashgate.mobile.LogSink
import io.ashgate.mobile.Mobile
import org.json.JSONObject
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * The tunnel. Only the apps the user picked are routed into the TUN
 * (addAllowedApplication); Ashgate itself is never one of them, so Xray's
 * own connections leave through the real network without protect().
 *
 * The TUN takes every IPv4 and IPv6 route and the DNS server of those apps,
 * so nothing of theirs has a path around it. Xray reads the descriptor
 * itself (its TUN inbound); there is no local proxy port.
 */
class TunnelService : VpnService() {
    /**
     * BLOCKED: the tunnel failed after it was up, or a reconnect failed. The
     * VPN interface stays, without Xray behind it, so the picked apps have
     * no network at all instead of going around the tunnel. Only
     * «Отключить» (or a working reconnect) ends it.
     */
    enum class State { OFF, STARTING, ON, BLOCKED }

    companion object {
        private const val DISCONNECT = "io.ashgate.android.DISCONNECT"
        private const val RETRY = "io.ashgate.android.RETRY"
        private const val NOTE_TUNNEL = 1
        private const val NOTE_DOWN = 2

        /** Changes that come together (a network flapping, quick taps) make one restart. */
        private const val RESTART_DELAY_MS = 1000L

        /** Адаптивные интервалы проверки живого туннеля для экономии батареи и радиомодуля. */
        private const val HEALTH_INTERVAL_MS = 60_000L
        private const val HEALTH_MAX_INTERVAL_MS = 120_000L
        private const val HEALTH_IDLE_INTERVAL_MS = 180_000L

        /** Экспоненциальные задержки автоповтора в состоянии BLOCKED. */
        private val BLOCKED_RETRY_MS = longArrayOf(15_000L, 30_000L, 60_000L, 120_000L)

        /**
         * Один поток на все экземпляры сервиса (Go-ядро одно на процесс):
         * подключения и отключения не пересекаются, даже при смене инстанса.
         */
        private val worker = Executors.newSingleThreadScheduledExecutor()

        /** Отдельный поток для немедленного Mobile.stop() без блокировки UI-потока. */
        private val aborter = Executors.newSingleThreadExecutor()

        /** The Go bridge is process-wide; it is connected once and never again. */
        private val bridgeLock = Any()

        @Volatile
        private var bridgeConnected = false

        /**
         * Connects the core's structured log sink and keeps its level in step
         * with [AppLog]. A process without the bound library (a preview build)
         * must still run the tunnel, so every call is guarded.
         */
        private fun connectLogBridge() {
            if (bridgeConnected) return
            synchronized(bridgeLock) {
                if (bridgeConnected) return
                bridgeConnected = true
                try {
                    Mobile.setLogger(
                        object : LogSink {
                            override fun onLog(level: String?, category: String?, message: String?, ctxJSON: String?) {
                                AppLog.logFromCore(level ?: "INFO", category ?: "NET", message ?: "", ctxJSON)
                            }
                        },
                    )
                    Mobile.setLogLevel(AppLog.minLevel.shortName)
                } catch (e: Throwable) {
                    AppLog.w(LogCategory.SYSTEM, "go log bridge unavailable", mapOf("error" to e.javaClass.name))
                }
                AppLog.onLevelChanged = { level ->
                    try {
                        Mobile.setLogLevel(level.shortName)
                    } catch (_: Throwable) {
                        // The core is not bound in this process.
                    }
                }
            }
        }

        private fun abortCore() {
            aborter.execute {
                try {
                    Mobile.stop()
                } catch (e: Throwable) {
                    AppLog.e(LogCategory.VPN, "abort core failed", throwable = e)
                }
            }
        }

        private fun onWorker(block: () -> Unit) {
            worker.execute {
                try {
                    block()
                } catch (e: Throwable) {
                    AppLog.e(LogCategory.ERROR, "tunnel task failed", throwable = e)
                }
            }
        }

        @Volatile
        var state = State.OFF
            private set

        /** Why the last connect failed, for the main screen. */
        @Volatile
        var error: String? = null
            private set

        /** Called on any thread when state or error changes. */
        @Volatile
        var listener: (() -> Unit)? = null

        @Volatile
        private var geoDir: File? = null

        /** Атомарный счётчик команд, чтобы устаревшие запуски и проверки отбрасывались. */
        private val commandSeq = AtomicInteger(0)

        /** The current active service instance; an older instance being destroyed must not touch global state. */
        @Volatile
        private var active: TunnelService? = null

        fun connect(ctx: Context) {
            ctx.startService(Intent(ctx, TunnelService::class.java))
        }

        fun disconnect(ctx: Context) {
            ctx.startService(Intent(ctx, TunnelService::class.java).setAction(DISCONNECT))
        }

        private fun set(s: State, e: String? = null) {
            val previousState = state
            val previousError = error
            state = s
            error = e
            if (previousState != s || previousError != e) {
                AppLog.i(
                    LogCategory.VPN,
                    "vpn state changed",
                    mapOf("old" to previousState.name, "new" to s.name, "reason" to e),
                )
            }
            // Only clear when no newer instance has taken over, so a dying old
            // instance does not strip the id off the new connection's records.
            if (s == State.OFF && active == null) AppLog.clearConnectionId()
            listener?.invoke()
        }
    }

    /** The VPN interface; touched only on [worker], like the fields below. */
    private var tun: ParcelFileDescriptor? = null

    /** The real network Ashgate (outside the tunnel) uses; a change restarts Xray. */
    private var network: Network? = null
    private var watching: ConnectivityManager.NetworkCallback? = null
    private var installs: BroadcastReceiver? = null

    /** The restart waiting to run, whether it must rebuild the interface, and why. */
    private var restart: ScheduledFuture<*>? = null
    private var restartFull = false
    private var restartReason: String? = null
    private var healthCheck: ScheduledFuture<*>? = null
    private var healthOkStreak = 0
    private var blockedRetry: ScheduledFuture<*>? = null
    private var blockedAttempt = 0

    /** Short id of the profile the tunnel was last brought up with. */
    private var activeProfileId: String? = null

    /** Выставляется ТОЛЬКО в onDestroy(): запланированные задачи этого инстанса больше не выполняются. */
    private var destroyed = false

    /** The newest start request processed on [worker], so that stopping never drops one that just came. */
    private var lastStartId = 0

    /** True once the system started or restarted the tunnel without the user on screen, so a failure notifies. */
    private var expectedUp = false

    override fun onCreate() {
        super.onCreate()
        AppLog.init(this)
        connectLogBridge()
        AppLog.i(LogCategory.LIFECYCLE, "TunnelService onCreate")
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val disconnect = intent?.action == DISCONNECT
        val systemStart = intent == null || intent.action == SERVICE_INTERFACE
        val connectReason = when {
            disconnect -> "user_disconnect"
            systemStart -> "system_start"
            intent?.action == RETRY -> "user_retry"
            else -> "user_connect"
        }
        AppLog.i(
            LogCategory.LIFECYCLE,
            "TunnelService onStartCommand",
            mapOf(
                "action" to (intent?.action ?: "null"),
                "flags" to flags,
                "startId" to startId,
                "systemStart" to systemStart,
                "currentState" to state.name,
                "isStickyRestart" to (intent == null),
                "reason" to connectReason,
            ),
        )
        if (intent == null) {
            AppLog.w(LogCategory.SYSTEM, "service restarted by system (START_STICKY)", mapOf("startId" to startId))
        }
        active = this
        // Системный bind/start VpnService во время уже идущего старта или работы не должен сбрасывать туннель.
        if (systemStart && (state == State.STARTING || state == State.ON)) {
            onWorker {
                lastStartId = startId
                expectedUp = true
            }
            return START_STICKY
        }
        val seq = commandSeq.incrementAndGet()
        if (disconnect || state == State.STARTING) {
            // Прерываем возможный блокирующий Mobile.start на отдельном потоке, не вешая UI.
            abortCore()
        }
        onWorker {
            lastStartId = startId
            if (destroyed || active !== this) return@onWorker
            if (systemStart) expectedUp = true
            when {
                disconnect -> stop(null, seq)
                else -> {
                    blockedAttempt = 0
                    cancelBlockedRetry()
                    cancelRestart()
                    start(seq, connectReason)
                }
            }
        }
        return START_STICKY
    }

    override fun onRevoke() {
        // Система уже забрала VPN-интерфейс: немедленно прерываем идущий Mobile.start/check.
        val seq = commandSeq.incrementAndGet()
        AppLog.w(LogCategory.VPN, "vpn permission revoked by system", mapOf("state" to state.name))
        abortCore()
        later { stop(getString(R.string.vpn_revoked), seq) }
    }

    /** Runs on [worker]; a callback that arrives after onDestroy is dropped. */
    private fun later(block: () -> Unit) {
        onWorker { if (!destroyed && active === this) block() }
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        AppLog.i(
            LogCategory.SYSTEM,
            "TunnelService onTaskRemoved",
            mapOf("state" to state.name, "isCurrent" to (active === this)),
        )
        super.onTaskRemoved(rootIntent)
    }

    override fun onLowMemory() {
        AppLog.e(LogCategory.SYSTEM, "system low on memory", mapOf("state" to state.name))
        super.onLowMemory()
    }

    override fun onTrimMemory(level: Int) {
        AppLog.w(LogCategory.SYSTEM, "system trim memory", mapOf("level" to level, "state" to state.name))
        super.onTrimMemory(level)
    }

    override fun onDestroy() {
        val isCurrent = active === this
        if (isCurrent) {
            commandSeq.incrementAndGet()
            abortCore()
        }
        onWorker {
            val shouldStopCore = !destroyed && (active === this || tun != null)
            val hadTun = tun != null
            destroyed = true
            if (active === this) active = null
            cancelRestart()
            cancelHealthCheck()
            cancelBlockedRetry()
            unwatch()
            close(stopCore = shouldStopCore)
            AppLog.i(
                LogCategory.LIFECYCLE,
                "TunnelService onDestroy",
                mapOf("isCurrent" to isCurrent, "state" to state.name, "hadTun" to hadTun),
            )
            if (shouldStopCore) set(State.OFF, error)
            // The service is going away: let the queue reach the disk before the process may die.
            if (isCurrent) AppLog.flushSync(500L)
        }
        super.onDestroy()
    }

    /** Объединяет серию сетевых событий в пределах [RESTART_DELAY_MS] в один перезапуск. */
    private fun restartSoon(full: Boolean, reason: String) {
        restartFull = restartFull || full
        restartReason = reason
        if (restart != null) return
        val seq = commandSeq.get()
        AppLog.d(
            LogCategory.VPN,
            "restart scheduled",
            mapOf("full" to restartFull, "delayMs" to RESTART_DELAY_MS, "reason" to reason),
        )
        restart = worker.schedule(
            Runnable {
                restart = null
                val rebuild = restartFull || tun == null
                val why = restartReason ?: reason
                restartFull = false
                restartReason = null
                if (destroyed || active !== this || seq != commandSeq.get() || state == State.OFF || state == State.STARTING) {
                    return@Runnable
                }
                AppLog.d(LogCategory.VPN, "restart executing", mapOf("rebuild" to rebuild, "reason" to why))
                if (rebuild) {
                    start(seq, why, delayMs = RESTART_DELAY_MS)
                } else {
                    guarded { restartXray(seq, why, delayMs = RESTART_DELAY_MS) }
                }
            },
            RESTART_DELAY_MS,
            TimeUnit.MILLISECONDS,
        )
    }

    private fun cancelRestart() {
        restart?.cancel(false)
        restart = null
        restartFull = false
        restartReason = null
    }

    /** Разделяем сбой Keystore и прочие ошибки (например, отсутствие геоданных или битый JSON). */
    private inline fun guarded(block: () -> Unit) {
        try {
            block()
        } catch (e: Store.Unavailable) {
            AppLog.w(LogCategory.VPN, "profile store unavailable", throwable = e)
            fail(getString(R.string.store_unavailable))
        } catch (e: Exception) {
            AppLog.e(LogCategory.ERROR, "tunnel guard failed", throwable = e)
            fail(e.message ?: e.javaClass.simpleName)
        }
    }

    /**
     * Поднимает туннель или переводит работающий на текущий профиль и список приложений.
     * Новый интерфейс создаётся до закрытия старого, чтобы трафик приложений не утёк.
     */
    private fun start(seq: Int, reason: String, attempt: Int = 0, delayMs: Long? = null) {
        guarded { bringUp(seq, reason, attempt, delayMs) }
    }

    private fun bringUp(seq: Int, reason: String, attempt: Int, delayMs: Long?) {
        if (destroyed || active !== this || seq != commandSeq.get()) return
        cancelBlockedRetry()
        // New id first, so even the STARTING record belongs to this connection.
        val cid = AppLog.newConnectionId()
        set(State.STARTING)
        // Переводим сервис в foreground сразу, не дожидаясь Mobile.start (Verify может занять до ~19 с).
        foreground(NoteMode.STARTING)
        AppLog.i(
            LogCategory.VPN,
            "tunnel starting",
            mapOf(
                "reason" to reason,
                "attempt" to attempt,
                "delayMs" to delayMs,
                "hasTun" to (tun != null),
            ),
            connectionId = cid,
        )
        val profile = Store.selected(this) ?: return fail(getString(R.string.need_profile))
        logProfile(profile, reason, attempt, cid)
        val mtu = Mobile.Mtu.toInt()
        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(mtu)
            .addAddress("10.111.222.1", 30)
            .addAddress("fd6f:a5b9:7e11::1", 126)
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)
            // Любой адрес: Xray перехватывает порт 53 сам через туннель.
            .addDnsServer("1.1.1.1")
        // false = наследовать meteredness реальной сети.
        if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false)
        val selection = Store.apps(this)
        var allowed = 0
        val applied = ArrayList<String>(selection.size)
        val missing = ArrayList<String>(0)
        for (pkg in selection) {
            if (pkg == packageName) continue
            try {
                builder.addAllowedApplication(pkg)
            } catch (e: PackageManager.NameNotFoundException) {
                // Приложение уже удалено.
                missing.add(pkg)
                continue
            }
            allowed++
            applied.add("$pkg(${applicationUid(pkg)})")
        }
        if (allowed == 0) {
            AppLog.w(
                LogCategory.ROUTING,
                "no allowed apps to route",
                mapOf("missingCount" to missing.size, "missing" to missing.joinToString(",")),
            )
            return fail(getString(R.string.need_apps))
        }
        AppLog.i(
            LogCategory.ROUTING,
            "vpn app rules applied",
            mapOf(
                "allowedCount" to allowed,
                "missingCount" to missing.size,
                "apps" to applied.joinToString(","),
                "missing" to missing.joinToString(","),
            ),
        )
        if (destroyed || active !== this || seq != commandSeq.get()) return
        var fd: ParcelFileDescriptor? = null
        try {
            fd = builder.establish()
        } catch (e: Exception) {
            AppLog.e(LogCategory.VPN, "tun establish failed", mapOf("reason" to reason), throwable = e)
            return fail(e.message ?: e.javaClass.simpleName)
        }
        // null: разрешение на VPN отозвано, и старый интерфейс уже снят.
        if (fd == null) {
            AppLog.w(LogCategory.VPN, "vpn permission missing (establish returned null)", mapOf("reason" to reason))
            return stop(getString(R.string.no_vpn_permission), seq)
        }
        if (destroyed || active !== this || seq != commandSeq.get()) {
            closeQuietly(fd)
            return
        }
        val old = tun
        tun = fd
        closeQuietly(old)
        AppLog.i(
            LogCategory.VPN,
            "tun interface established",
            mapOf("mtu" to mtu, "fd" to fd.fd, "replacedOld" to (old != null)),
            connectionId = cid,
        )
        runXray(profile, fd, seq, reason, attempt, cid)
    }

    /** Перезапускает Xray на уже поднятом TUN-интерфейсе без утечки трафика. */
    private fun restartXray(seq: Int, reason: String, attempt: Int = 0, delayMs: Long? = null) {
        if (destroyed || active !== this || seq != commandSeq.get()) return
        val fd = tun ?: return
        cancelBlockedRetry()
        // New id first, so even the STARTING record belongs to this connection.
        val cid = AppLog.newConnectionId()
        set(State.STARTING)
        foreground(NoteMode.STARTING)
        AppLog.i(
            LogCategory.VPN,
            "xray restarting",
            mapOf("reason" to reason, "attempt" to attempt, "delayMs" to delayMs),
            connectionId = cid,
        )
        val profile = Store.selected(this) ?: return fail(getString(R.string.need_profile))
        logProfile(profile, reason, attempt, cid)
        runXray(profile, fd, seq, reason, attempt, cid)
    }

    private fun runXray(
        profile: JSONObject,
        fd: ParcelFileDescriptor,
        seq: Int,
        reason: String,
        attempt: Int,
        connectionId: String,
    ) {
        if (destroyed || active !== this || seq != commandSeq.get()) return
        cancelHealthCheck()
        val started = SystemClock.elapsedRealtime()
        try {
            // Останавливает предыдущий Xray (если есть), запускает новый на этом fd
            // и проверяет стабильность соединения через прокси-сервер.
            Mobile.start(profile.toString(), fd.fd.toLong(), geodata().path)
        } catch (e: Throwable) {
            if (destroyed || active !== this || seq != commandSeq.get()) return
            AppLog.e(
                LogCategory.VPN,
                "xray start failed",
                ctx = mapOf(
                    "durationMs" to (SystemClock.elapsedRealtime() - started),
                    "reason" to reason,
                    "attempt" to attempt,
                    "profileKind" to profile.optString("kind"),
                ),
                throwable = e,
                connectionId = connectionId,
            )
            return fail(e.message ?: e.javaClass.simpleName)
        }
        val durationMs = SystemClock.elapsedRealtime() - started
        if (destroyed || active !== this || seq != commandSeq.get()) {
            Mobile.stop()
            return
        }
        blockedAttempt = 0
        healthOkStreak = 0
        cancelBlockedRetry()
        watch()
        foreground(NoteMode.ON, profile.optString("name"))
        set(State.ON)
        AppLog.i(
            LogCategory.VPN,
            "tunnel up",
            mapOf(
                "durationMs" to durationMs,
                "profileId" to profileId(profile),
                "profileKind" to profile.optString("kind"),
                "host" to LogSanitizer.maskHost(profile.optString("host")),
                "port" to profile.optInt("port"),
                "attempt" to attempt,
                "reason" to reason,
            ),
            connectionId = connectionId,
        )
        scheduleHealthCheck(seq)
    }

    /** Profile fields that are safe to write: no link, no user, no uuid; the host is masked. */
    private fun profileContext(profile: JSONObject): Map<String, Any?> = mapOf(
        "profileId" to profileId(profile),
        "profileName" to profile.optString("name"),
        "profileKind" to profile.optString("kind"),
        "host" to LogSanitizer.maskHost(profile.optString("host")),
        "port" to profile.optInt("port"),
    )

    /**
     * The store's id is a random UUID; its short prefix is enough to follow one
     * profile across records without writing the whole identifier.
     */
    private fun profileId(profile: JSONObject): String = profile.optString("id").take(8)

    /** Logs the profile in use, and the switch when it differs from the previous one. */
    private fun logProfile(profile: JSONObject, reason: String, attempt: Int, connectionId: String) {
        val id = profileId(profile)
        val previous = activeProfileId
        activeProfileId = id
        val ctx = HashMap<String, Any?>(profileContext(profile))
        ctx["reason"] = reason
        ctx["attempt"] = attempt
        if (previous != null && previous != id) ctx["oldProfileId"] = previous
        AppLog.i(LogCategory.VPN, "profile active", ctx, connectionId = connectionId)
    }

    @Suppress("DEPRECATION")
    private fun applicationUid(pkg: String): Int = try {
        packageManager.getApplicationInfo(pkg, 0).uid
    } catch (_: Exception) {
        -1
    }

    private fun isInteractive(): Boolean = try {
        getSystemService(PowerManager::class.java)?.isInteractive ?: true
    } catch (_: Exception) {
        true
    }

    private fun nextHealthDelayMs(interactive: Boolean): Long {
        if (!interactive) return HEALTH_IDLE_INTERVAL_MS
        return if (healthOkStreak >= 2) HEALTH_MAX_INTERVAL_MS else HEALTH_INTERVAL_MS
    }

    private fun scheduleHealthCheck(seq: Int) {
        cancelHealthCheck()
        val interactive = isInteractive()
        val delayMs = nextHealthDelayMs(interactive)
        AppLog.d(
            LogCategory.VPN,
            "health check scheduled",
            mapOf("delayMs" to delayMs, "interactive" to interactive, "streak" to healthOkStreak),
        )
        healthCheck = worker.schedule(
            Runnable {
                healthCheck = null
                if (destroyed || active !== this || seq != commandSeq.get() || state != State.ON) return@Runnable
                val started = SystemClock.elapsedRealtime()
                try {
                    Mobile.check()
                } catch (e: Throwable) {
                    if (destroyed || active !== this || seq != commandSeq.get() || state != State.ON) return@Runnable
                    AppLog.w(
                        LogCategory.VPN,
                        "health check failed",
                        mapOf("durationMs" to (SystemClock.elapsedRealtime() - started)),
                        throwable = e,
                    )
                    fail(e.message ?: e.javaClass.simpleName)
                    return@Runnable
                }
                val durationMs = SystemClock.elapsedRealtime() - started
                if (!destroyed && active === this && seq == commandSeq.get() && state == State.ON) {
                    healthOkStreak++
                    AppLog.d(
                        LogCategory.VPN,
                        "health check ok",
                        mapOf("durationMs" to durationMs, "streak" to healthOkStreak),
                    )
                    scheduleHealthCheck(seq)
                }
            },
            delayMs,
            TimeUnit.MILLISECONDS,
        )
    }

    private fun cancelHealthCheck() {
        healthCheck?.cancel(false)
        healthCheck = null
    }

    /** Планирует автоповтор подключения из состояния BLOCKED с экспоненциальным backoff. */
    private fun scheduleBlockedRetry(seq: Int) {
        cancelBlockedRetry()
        val idx = blockedAttempt.coerceAtMost(BLOCKED_RETRY_MS.lastIndex)
        val delayMs = BLOCKED_RETRY_MS[idx]
        blockedAttempt++
        val attempt = blockedAttempt
        AppLog.i(
            LogCategory.VPN,
            "blocked reconnect scheduled",
            mapOf("attempt" to attempt, "delayMs" to delayMs, "maxDelayMs" to BLOCKED_RETRY_MS.last()),
        )
        blockedRetry = worker.schedule(
            Runnable {
                blockedRetry = null
                if (destroyed || active !== this || seq != commandSeq.get() || state != State.BLOCKED || tun == null) {
                    return@Runnable
                }
                AppLog.i(LogCategory.VPN, "blocked reconnect attempt", mapOf("attempt" to attempt))
                guarded { restartXray(seq, "blocked_retry", attempt, delayMs) }
            },
            delayMs,
            TimeUnit.MILLISECONDS,
        )
    }

    private fun cancelBlockedRetry() {
        blockedRetry?.cancel(false)
        blockedRetry = null
    }

    /**
     * Неудачный запуск или разрыв. Если TUN-интерфейс уже поднят, он остаётся без Xray
     * (fail-closed: выбранные приложения без сети, утечки нет), но планируется автоповтор.
     */
    private fun fail(reason: String) {
        cancelHealthCheck()
        val seq = commandSeq.get()
        val hasTun = tun != null
        AppLog.w(
            LogCategory.VPN,
            "tunnel failed",
            mapOf("reason" to reason, "hasTun" to hasTun, "willBlock" to hasTun),
        )
        if (!hasTun) return stop(reason, seq)
        Mobile.stop()
        // Сначала обновляем состояние, чтобы UI показал причину независимо от дальнейших шагов.
        set(State.BLOCKED, reason)
        watch()
        foreground(NoteMode.BLOCKED)
        scheduleBlockedRetry(seq)
    }

    private fun stop(reason: String?, seq: Int) {
        val wasUp = tun != null || expectedUp
        expectedUp = false
        blockedAttempt = 0
        cancelRestart()
        cancelHealthCheck()
        cancelBlockedRetry()
        unwatch()
        close(stopCore = true)
        // Не трогаем глобальное состояние и не вызываем stopSelf, если в очереди уже есть более новая команда.
        if (seq != commandSeq.get()) return
        if (active === this) active = null
        // Before set(OFF): set() clears the connection id once the tunnel is off.
        AppLog.i(LogCategory.VPN, "tunnel stopped", mapOf("reason" to reason, "wasUp" to wasUp))
        set(State.OFF, reason)
        stopForeground(STOP_FOREGROUND_REMOVE)
        if (reason != null && wasUp) notifyDown()
        stopSelf(lastStartId)
    }

    private fun close(stopCore: Boolean) {
        if (stopCore) Mobile.stop()
        closeQuietly(tun)
        tun = null
    }

    private fun closeQuietly(fd: ParcelFileDescriptor?) {
        try {
            fd?.close()
        } catch (e: Exception) {
        }
    }

    /** Transport and capabilities of a network, for logs; never touches the tunnel. */
    private data class NetSnapshot(
        val transport: String,
        val validated: Boolean,
        val hasInternet: Boolean,
        val notMetered: Boolean,
    )

    private fun describeNetwork(caps: NetworkCapabilities?): NetSnapshot {
        if (caps == null) return NetSnapshot("NONE", false, false, false)
        val transport = when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "WIFI"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "CELLULAR"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ETHERNET"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN"
            else -> "OTHER"
        }
        return NetSnapshot(
            transport = transport,
            validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
            hasInternet = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
            notMetered = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED),
        )
    }

    private fun transportOf(n: Network, manager: ConnectivityManager): String {
        val caps = try {
            manager.getNetworkCapabilities(n)
        } catch (e: Exception) {
            null
        }
        return describeNetwork(caps).transport
    }

    /**
     * Restarts Xray when the real network changes (Wi-Fi to mobile data and
     * back): connections of the old network would hang until they time out.
     * The restart keeps the interface (see [restartXray]), so nothing leaks.
     * It also rebuilds the tunnel when a picked app is installed: the
     * interface admits apps by uid, and a new install has a new one.
     */
    private fun watch() {
        watchInstalls()
        if (watching != null) return
        val manager = getSystemService(ConnectivityManager::class.java)
        val callback = object : ConnectivityManager.NetworkCallback() {
            private var seeded = false
            private var lastTransport: String? = null
            private var lastValidated: Boolean? = null
            private var lastMetered: Boolean? = null
            private var lastDns: String? = null

            override fun onAvailable(n: Network) {
                val caps = try {
                    manager.getNetworkCapabilities(n)
                } catch (e: Exception) {
                    null
                }
                // Ignore our own VPN interface: only physical network switches count.
                if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
                val snapshot = describeNetwork(caps)
                later {
                    if (watching !== this) return@later
                    val previous = network
                    val changed = previous != n
                    val switched = previous != null && changed
                    val oldTransport = if (previous != null) transportOf(previous, manager) else "NONE"
                    AppLog.i(
                        LogCategory.NET,
                        "network available",
                        mapOf(
                            "netId" to n.toString(),
                            "transport" to snapshot.transport,
                            "validated" to snapshot.validated,
                            "seeded" to seeded,
                            "changed" to changed,
                        ),
                    )
                    network = n
                    if (switched) {
                        AppLog.i(
                            LogCategory.NET,
                            "network switched",
                            mapOf(
                                "oldNet" to previous?.toString(),
                                "newNet" to n.toString(),
                                "oldTransport" to oldTransport,
                                "newTransport" to snapshot.transport,
                            ),
                        )
                    }
                    if (!seeded) {
                        // The first delivery on registration reports the current network, which is no change.
                        seeded = true
                        return@later
                    }
                    if (changed && state != State.OFF) {
                        blockedAttempt = 0
                        restartSoon(full = false, reason = "network_change")
                    }
                }
            }

            override fun onLost(n: Network) {
                later {
                    if (watching !== this) return@later
                    AppLog.w(
                        LogCategory.NET,
                        "network lost",
                        mapOf("netId" to n.toString(), "wasActive" to (network == n)),
                    )
                }
            }

            override fun onCapabilitiesChanged(n: Network, caps: NetworkCapabilities) {
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
                val snapshot = describeNetwork(caps)
                val metered = !snapshot.notMetered
                // RSSI and bandwidth change all the time; only transport, validation and metering matter.
                if (snapshot.transport != lastTransport || snapshot.validated != lastValidated || metered != lastMetered) {
                    lastTransport = snapshot.transport
                    lastValidated = snapshot.validated
                    lastMetered = metered
                    AppLog.i(
                        LogCategory.NET,
                        "network capabilities changed",
                        mapOf(
                            "netId" to n.toString(),
                            "transport" to snapshot.transport,
                            "validated" to snapshot.validated,
                            "metered" to metered,
                            "hasInternet" to snapshot.hasInternet,
                        ),
                        rateLimitKey = "net_caps",
                    )
                }
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) return
                later {
                    if (watching !== this) return@later
                    if (state == State.BLOCKED) {
                        blockedAttempt = 0
                        restartSoon(full = false, reason = "network_validated")
                    }
                }
            }

            override fun onLinkPropertiesChanged(n: Network, linkProperties: LinkProperties) {
                // Only physical networks: the VPN's own link properties are ours.
                val caps = try {
                    manager.getNetworkCapabilities(n)
                } catch (e: Exception) {
                    null
                }
                if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
                val raw = ArrayList<String>(linkProperties.dnsServers.size)
                for (address in linkProperties.dnsServers) {
                    address.hostAddress?.let { raw.add(it) }
                }
                val signature = raw.joinToString(",")
                if (signature == lastDns) return
                lastDns = signature
                var ipv4 = 0
                var ipv6 = 0
                for (host in raw) {
                    if (host.contains(':')) ipv6++ else ipv4++
                }
                AppLog.i(
                    LogCategory.NET,
                    "network dns changed",
                    mapOf(
                        "netId" to n.toString(),
                        "dnsCount" to raw.size,
                        "ipv4" to ipv4,
                        "ipv6" to ipv6,
                        "dns" to raw.joinToString(",") { LogSanitizer.maskHost(it) },
                    ),
                    rateLimitKey = "link_props",
                )
            }
        }
        try {
            manager.registerDefaultNetworkCallback(callback)
            watching = callback
        } catch (e: Exception) {
            // Too many callbacks registered system-wide; the tunnel works without it.
            AppLog.w(LogCategory.NET, "network callback registration failed", throwable = e)
        }
    }

    private fun watchInstalls() {
        if (installs != null) return
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                AppsActivity.invalidateCache()
                // При обновлении приложения его uid не меняется.
                if (intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return
                val pkg = intent.data?.schemeSpecificPart ?: return
                val removed = intent.action == Intent.ACTION_PACKAGE_REMOVED
                later {
                    val savedApps = Store.apps(this@TunnelService)
                    if (pkg !in savedApps) return@later
                    AppLog.i(
                        LogCategory.ROUTING,
                        "tracked app package event",
                        mapOf(
                            "package" to pkg,
                            "action" to if (removed) "removed" else "added",
                            "tunActive" to (tun != null),
                        ),
                    )
                    if (removed) {
                        val updated = savedApps - pkg
                        Store.saveApps(this@TunnelService, updated)
                        if (tun != null) {
                            cancelRestart()
                            if (updated.isEmpty()) {
                                stop(null, commandSeq.incrementAndGet())
                            } else {
                                start(commandSeq.get(), "package_removed")
                            }
                        }
                    } else if (tun != null) {
                        cancelRestart()
                        start(commandSeq.get(), "package_added")
                    }
                }
            }
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addDataScheme("package")
        }
        try {
            if (Build.VERSION.SDK_INT >= 33) {
                registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                registerReceiver(receiver, filter)
            }
            installs = receiver
        } catch (e: Exception) {
            // Too many receivers in the process; the tunnel works without it.
            AppLog.w(LogCategory.ROUTING, "package receiver registration failed", throwable = e)
        }
    }

    private fun unwatch() {
        installs?.let { unregisterReceiver(it) }
        installs = null
        val callback = watching ?: return
        watching = null
        network = null
        try {
            getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(callback)
        } catch (e: Exception) {
            AppLog.w(LogCategory.NET, "network callback unregistration failed", throwable = e)
        }
    }

    /** Copies geosite.dat out of the APK once per installed build. */
    private fun geodata(): File {
        geoDir?.let { return it }
        val dir = File(filesDir, "geo")
        val stamp = File(dir, "stamp")
        val build = packageManager.getPackageInfo(packageName, 0).lastUpdateTime.toString()
        if (stamp.exists() && stamp.readText() == build) {
            geoDir = dir
            return dir
        }
        dir.mkdirs()
        for (name in listOf("geosite.dat")) {
            val started = SystemClock.elapsedRealtime()
            try {
                assets.open(name).use { input ->
                    File(dir, name).outputStream().use { input.copyTo(it) }
                }
            } catch (e: Exception) {
                AppLog.e(LogCategory.SYSTEM, "geodata copy failed", mapOf("file" to name), throwable = e)
                throw IllegalStateException(getString(R.string.geodata_missing), e)
            }
            AppLog.i(
                LogCategory.SYSTEM,
                "geodata copied",
                mapOf(
                    "file" to name,
                    "bytes" to File(dir, name).length(),
                    "durationMs" to (SystemClock.elapsedRealtime() - started),
                ),
            )
        }
        stamp.writeText(build)
        geoDir = dir
        return dir
    }

    @Suppress("DEPRECATION")
    private fun notificationBuilder(channel: String, name: Int, importance: Int): Notification.Builder {
        if (Build.VERSION.SDK_INT < 26) return Notification.Builder(this)
        getSystemService(NotificationManager::class.java)
            .createNotificationChannel(NotificationChannel(channel, getString(name), importance))
        return Notification.Builder(this, channel)
    }

    /** Back to the main screen that is already open, instead of a second one on top. */
    private fun openApp(): PendingIntent = PendingIntent.getActivity(
        this,
        0,
        Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
    )

    /** The tunnel ended without the user asking; the app may not be on screen. */
    private fun notifyDown() {
        val notification = notificationBuilder("alerts", R.string.channel_alerts, NotificationManager.IMPORTANCE_DEFAULT)
            .setSmallIcon(R.drawable.ic_stat)
            .setContentTitle(getString(R.string.title_off))
            .setContentText(getString(R.string.tunnel_down_note))
            .setContentIntent(openApp())
            .setAutoCancel(true)
            .build()
        getSystemService(NotificationManager::class.java).notify(NOTE_DOWN, notification)
    }

    private enum class NoteMode { STARTING, ON, BLOCKED }

    private fun foreground(mode: NoteMode, profileName: String? = null) {
        getSystemService(NotificationManager::class.java).cancel(NOTE_DOWN)
        val builder = notificationBuilder("tunnel", R.string.channel, NotificationManager.IMPORTANCE_LOW)
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        val off = PendingIntent.getService(
            this, 1, Intent(this, TunnelService::class.java).setAction(DISCONNECT), flags,
        )
        builder
            .setSmallIcon(R.drawable.ic_stat)
            .setContentIntent(openApp())
            .setOngoing(true)
        when (mode) {
            NoteMode.BLOCKED -> {
                val retry = PendingIntent.getService(
                    this, 2, Intent(this, TunnelService::class.java).setAction(RETRY), flags,
                )
                builder.setContentTitle(getString(R.string.state_blocked))
                    .setContentText(getString(R.string.blocked_note))
                    .addAction(Notification.Action.Builder(null, getString(R.string.retry), retry).build())
            }
            NoteMode.STARTING -> {
                builder.setContentTitle(getString(R.string.state_starting))
                    .setContentText(profileName?.takeIf { it.isNotEmpty() } ?: getString(R.string.title_starting))
            }
            NoteMode.ON -> {
                val name = profileName?.takeIf { it.isNotEmpty() }
                    ?: try { Store.selected(this)?.optString("name") } catch (_: Exception) { null }
                builder.setContentTitle(getString(R.string.state_on))
                    .setContentText(name)
            }
        }
        val notification = builder
            .addAction(Notification.Action.Builder(null, getString(R.string.disconnect), off).build())
            .build()
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(NOTE_TUNNEL, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
            } else {
                startForeground(NOTE_TUNNEL, notification)
            }
        } catch (e: Exception) {
            // Активный VpnService продолжает работу; в записи остаётся тип исключения.
            AppLog.w(LogCategory.SYSTEM, "startForeground failed", throwable = e)
        }
    }
}
