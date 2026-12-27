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
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import io.ashgate.mobile.LogSink
import io.ashgate.mobile.Mobile
import org.json.JSONObject
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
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
        private const val ACTION_RELOAD_IF_UP = "io.ashgate.android.RELOAD_IF_UP"
        private const val EXTRA_SEQ = "io.ashgate.android.COMMAND_SEQ"
        private const val RETRY = "io.ashgate.android.RETRY"

        /** Correlation id the UI passes in, so one tap and its tunnel records share an op_id. */
        private const val EXTRA_OP_ID = "io.ashgate.android.OP_ID"
        private const val NOTE_TUNNEL = 1
        private const val NOTE_DOWN = 2
        private const val NOTE_BATTERY = 3
        private const val BATTERY_CHANNEL = "battery"
        private const val BATTERY_PREFS = "ashgate_flags"
        private const val BATTERY_HINT_SHOWN = "battery_hint_shown"

        /** Changes that come together (a network flapping, quick taps) make one restart. */
        private const val RESTART_DELAY_MS = 1000L

        /** A health check waits while a network restart is already on its way. */
        private const val HEALTH_RESTART_PENDING_MS = 2_000L
        private const val HEALTH_REASON_RESTART_PENDING = "restart_pending"

        /** Адаптивные интервалы проверки живого туннеля для экономии батареи и радиомодуля. */
        private const val HEALTH_INTERVAL_MS = 60_000L
        private const val HEALTH_MAX_INTERVAL_MS = 120_000L
        private const val HEALTH_IDLE_INTERVAL_MS = 300_000L

        /**
         * Один поток на все экземпляры сервиса (Go-ядро одно на процесс):
         * подключения и отключения не пересекаются, даже при смене инстанса.
         */
        private val worker = Executors.newSingleThreadScheduledExecutor()

        /** Отдельный поток для немедленного Mobile.stopUpTo() без блокировки UI-потока. */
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
                            override fun onLog(
                                level: String?,
                                component: String?,
                                event: String?,
                                message: String?,
                                ctxJSON: String?,
                            ) {
                                AppLog.logFromCore(
                                    level ?: "INFO",
                                    component ?: LogComponent.NETWORK.wireName,
                                    event ?: LogEvents.LOG_MESSAGE,
                                    message ?: "",
                                    ctxJSON,
                                )
                            }
                        },
                    )
                    Mobile.setLogLevel(AppLog.minLevel.shortName)
                } catch (e: Throwable) {
                    AppLog.w(
                        LogComponent.DIAG,
                        LogEvents.VLESS_BRIDGE_FAILED,
                        "go log bridge unavailable",
                        throwable = e,
                    )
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

        private fun abortCore(maxClientGen: Long) {
            aborter.execute {
                try {
                    Mobile.stopUpTo(maxClientGen)
                } catch (e: Throwable) {
                    // A failed Stop is not a connection failure: the Go side owns
                    // tunnel.connect.failed for Start.
                    AppLog.e(LogComponent.TUNNEL, LogEvents.LOG_MESSAGE, "abort core failed", throwable = e)
                }
            }
        }

        /**
         * Tells the core which Kotlin session its events belong to, so a DNS
         * failure from a replaced session does not inherit the next session's
         * id. A preview build without the bound library keeps working.
         */
        private fun setCoreConnId(id: String) {
            try {
                Mobile.setConnID(id)
            } catch (_: Throwable) {
                // The core is not bound in this process.
            }
        }

        private fun setCorePhysicalIpv6(hasIpv6: Boolean) {
            try {
                Mobile.setPhysicalIPv6(hasIpv6)
            } catch (_: Throwable) {
                // The core is not bound in this process.
            }
        }

        private fun setCorePhysicalNetwork(transport: String, validated: Boolean) {
            try {
                Mobile.setPhysicalNetwork(transport, validated)
            } catch (_: Throwable) {
                // The core is not bound in this process.
            }
        }

        private fun isCoreTunDead(): Boolean = try {
            Mobile.isTunDead()
        } catch (_: Throwable) {
            false // Preview builds may lack the native bridge.
        }

        private fun proxyTxBytes(): Long = try {
            Mobile.proxyTxBytes()
        } catch (_: Throwable) {
            -1L
        }

        private fun proxyRxBytes(): Long = try {
            Mobile.proxyRxBytes()
        } catch (_: Throwable) {
            -1L
        }

        private fun setCoreInteractive(interactive: Boolean) {
            try {
                Mobile.setInteractive(interactive)
            } catch (_: Throwable) {
                // The core is not bound in this process.
            }
        }

        private fun onWorker(block: () -> Unit) {
            worker.execute {
                try {
                    block()
                } catch (e: Throwable) {
                    AppLog.e(LogComponent.DIAG, LogEvents.LOG_MESSAGE, "tunnel task failed", throwable = e)
                }
            }
        }

        @Volatile
        var state = State.OFF
            private set

        @Volatile
        var revoked = false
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
        private val commandLock = Any()
        private val desiredUp = AtomicBoolean(false)
        internal val isDesiredUp: Boolean get() = desiredUp.get()
        private var pendingSeq: Int? = null
        private var pendingReload = false

        /** The current active service instance; an older instance being destroyed must not touch global state. */
        @Volatile
        private var active: TunnelService? = null

        internal fun statusForUi(state: State): VpnStatus {
            val service = active
            var alwaysOn: Boolean? = null
            var lockdown: Boolean? = null
            if (service != null && Build.VERSION.SDK_INT >= 29) {
                // A failed system query is unknown, even when Always-on is enabled.
                alwaysOn = runCatching { service.isAlwaysOn }.getOrNull()
                lockdown = runCatching { service.isLockdownEnabled }.getOrNull()
            }
            return vpnStatus(state, service?.tun != null, service?.checkFailed == true, alwaysOn, lockdown)
        }

        /**
         * Asks the service to bring the tunnel up. [opId] correlates the
         * records of this request with the tap that started it.
         */
        fun connect(ctx: Context, opId: String? = null, reason: String = TunnelLogRules.USER_CONNECT) {
            dispatch(ctx, null, opId, reason)
        }

        fun disconnect(ctx: Context, opId: String? = null, reason: String = TunnelLogRules.USER_DISCONNECT) {
            dispatch(ctx, DISCONNECT, opId, reason)
        }

        fun reloadIfConnected(ctx: Context, opId: String? = null, reason: String = TunnelLogRules.PROFILE_SWITCH) {
            dispatch(ctx, ACTION_RELOAD_IF_UP, opId, reason)
        }

        // Reserve the generation before Android delivers the intent. A late delivery
        // must never reverse a newer tap or revive a revoked session.
        private fun dispatch(ctx: Context, action: String?, opId: String?, reason: String) {
            synchronized(commandLock) {
                // An undelivered start already reads the latest confirmed configuration.
                if (action == ACTION_RELOAD_IF_UP && (!desiredUp.get() || pendingSeq != null)) return
                val intent = Intent(ctx, TunnelService::class.java).setAction(action)
                if (opId != null) intent.putExtra(EXTRA_OP_ID, opId)
                intent.putExtra(TunnelLogRules.EXTRA_REASON, reason)
                val seq = commandSeq.get() + 1
                intent.putExtra(EXTRA_SEQ, seq)
                if (ctx.startService(intent) == null) return
                desiredUp.set(action != DISCONNECT)
                commandSeq.set(seq)
                pendingSeq = seq
                pendingReload = action == ACTION_RELOAD_IF_UP
            }
        }

        /**
         * [reason] is a code from [TunnelLogRules] for every transition, not
         * only for errors; [e] is the user-facing error text for BLOCKED/OFF.
         */
        private fun set(s: State, e: String? = null, reason: String? = null, level: LogLevel = LogLevel.INFO) {
            val previousState = state
            if (s != State.OFF || reason != TunnelLogRules.SERVICE_DESTROYED) {
                revoked = reason == TunnelLogRules.VPN_REVOKED
            }
            val previousError = error
            state = s
            error = e
            if (previousState != s || previousError != e) {
                AppLog.log(
                    level = level,
                    component = LogComponent.TUNNEL,
                    event = LogEvents.TUNNEL_STATE_CHANGE,
                    msg = "vpn state changed",
                    fields = mapOf(
                        "old" to previousState.name,
                        "new" to s.name,
                        "reason" to TunnelLogRules.reasonOrDefault(reason ?: e, TunnelLogRules.STATE_CHANGE),
                    ),
                )
            }
            // Only clear when no newer instance has taken over, so a dying old
            // instance does not strip the id off the new connection's records.
            if (s == State.OFF && active == null) AppLog.clearConnectionId()
            listener?.invoke()
        }
    }

    @Volatile
    private var checkFailed = false
        set(value) {
            if (field == value) return
            field = value
            if (active === this && state == State.ON) listener?.invoke()
        }

    /** Only the worker owns the descriptor. The UI observes its presence. */
    @Volatile
    private var tun: ParcelFileDescriptor? = null
    private var appliedApps: Set<String>? = null

    /**
     * Single-registration / unregister-once bookkeeping for the network
     * callback. Its methods are synchronized, so queued callback posts can
     * check [NetworkWatchLifecycle.isCurrent] from the network thread.
     */
    private val watchLifecycle = NetworkWatchLifecycle()

    /** Thread-safe state machine; read by [flushPendingNetworkRestart] on [worker]. */
    @Volatile
    private var netTracker: NetworkChangeTracker? = null

    private var netThread: HandlerThread? = null
    private var netHandler: Handler? = null

    private var clearNetworkCache: (() -> Unit)? = null
    private var idleReceiver: BroadcastReceiver? = null
    private var deferredForDoze = false
    private var deferredRestartReason: String? = null
    private var lastProxyTxBytes = 0L
    private var lastProxyRxBytes = 0L
    private var unansweredTraffic = false
    private var cancellations = 0
    private var installs: BroadcastReceiver? = null

    /** The restart waiting to run, whether it must rebuild the interface, and why. */
    private var restart: ScheduledFuture<*>? = null
    private var restartFull = false
    private var restartReason: String? = null
    private var healthCheck: ScheduledFuture<*>? = null
    private var healthOkStreak = 0

    /** Consecutive failed probes; reset by a successful check or a fresh start. */
    private var healthFailures = 0

    /** Consecutive deferred probes; bounded by the policy's deferral cap. */
    private var healthDeferrals = 0

    /** elapsedRealtime() of the first DEFER in the current run; null when none. */
    private var healthFirstDeferralAt: Long? = null

    /** elapsedRealtime() moment the scheduled check was due, for late_ms. */
    private var healthDueAtMs: Long? = null

    /** Delay this check was scheduled with, for scheduled_delay_ms. */
    private var healthScheduledDelayMs = 0L

    private val healthPolicy = HealthCheckPolicy()
    private val blockedPolicy = BlockedRetryPolicy { base ->
        val bound = base * 15 / 100
        kotlin.random.Random.nextLong(-bound, bound + 1L)
    }
    private var blockedRetry: ScheduledFuture<*>? = null

    /** Short id of the profile the tunnel was last brought up with. */
    private var activeProfileId: String? = null

    /** Masked host:port of the profile in use, for reconnect records. */
    private var activeServer: String = ""

    /** Выставляется ТОЛЬКО в onDestroy(): запланированные задачи этого инстанса больше не выполняются. */
    @Volatile
    private var destroyed = false

    /** Includes superseded deliveries so stopSelf can retire the latest start id. */
    @Volatile
    private var lastStartId = 0

    /** Callbacks must not borrow a generation still waiting for intent delivery. */
    private var workerSeq = 0

    /** True once the system started or restarted the tunnel without the user on screen, so a failure notifies. */
    private var expectedUp = false
    private var foregroundActive = false

    override fun onCreate() {
        super.onCreate()
        AppLog.init(this)
        connectLogBridge()
        AppLog.i(LogComponent.SERVICE, LogEvents.SERVICE_START, "TunnelService onCreate")
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val opId = intent?.getStringExtra(EXTRA_OP_ID)
        val disconnect = intent?.action == DISCONNECT
        val systemStart = intent == null || intent.action == SERVICE_INTERFACE
        val heuristicReason = when {
            disconnect -> TunnelLogRules.USER_DISCONNECT
            systemStart -> TunnelLogRules.SYSTEM_START
            intent?.action == RETRY -> TunnelLogRules.USER_RETRY
            else -> TunnelLogRules.USER_CONNECT
        }
        // An explicit extra from the UI (profile_switch, rules_changed, ...)
        // wins over the action heuristic.
        val connectReason = TunnelLogRules.resolveStartReason(
            intent?.getStringExtra(TunnelLogRules.EXTRA_REASON),
            heuristicReason,
        )
        AppLog.i(
            LogComponent.SERVICE,
            LogEvents.SERVICE_COMMAND,
            "TunnelService onStartCommand",
            mapOf(
                "action" to (intent?.action ?: "null"),
                "flags" to flags,
                "start_id" to startId,
                "system_start" to systemStart,
                "current_state" to state.name,
                "is_sticky_restart" to (intent == null),
                "reason" to connectReason,
            ),
            opId = opId,
        )
        if (intent == null) {
            AppLog.w(
                LogComponent.SERVICE,
                LogEvents.SERVICE_START,
                "service restarted by system (START_STICKY)",
                mapOf("start_id" to startId, "is_sticky_restart" to true),
            )
        }
        val seq = synchronized(commandLock) {
            lastStartId = startId
            val requested = intent?.getIntExtra(EXTRA_SEQ, 0) ?: 0
            if (requested != 0 && requested != pendingSeq) {
                if (!desiredUp.get() && active == null) stopSelf(startId)
                return START_NOT_STICKY
            }
            if (intent?.action == ACTION_RELOAD_IF_UP && !desiredUp.get()) return START_NOT_STICKY
            if (systemStart && (pendingSeq != null || (active === this && !desiredUp.get()))) return START_STICKY
            val alreadyActive = active === this
            active = this
            if (systemStart && alreadyActive && desiredUp.get() && (state == State.STARTING || state == State.ON)) {
                onWorker { expectedUp = true }
                return START_STICKY
            }
            pendingSeq = null
            pendingReload = false
            desiredUp.set(!disconnect)
            if (requested != 0) requested else commandSeq.incrementAndGet()
        }
        if (disconnect || state == State.STARTING) abortCore(seq.toLong() - 1L)
        onWorker {
            if (destroyed || active !== this) return@onWorker
            if (!disconnect && (!desiredUp.get() || seq != commandSeq.get())) return@onWorker
            workerSeq = seq
            if (systemStart) expectedUp = true
            when {
                disconnect -> stop(null, seq, opId, connectReason)
                else -> {
                    if (systemStart && blockedPolicy.pausedFatal) return@onWorker
                    blockedPolicy.reset()
                    cancelBlockedRetry()
                    cancelRestart()
                    start(seq, connectReason, opId = opId)
                }
            }
        }
        return START_STICKY
    }

    override fun onRevoke() {
        // Система уже забрала VPN-интерфейс: немедленно прерываем идущий Mobile.start/check.
        val seq = synchronized(commandLock) {
            if (active !== this) return
            desiredUp.set(false)
            pendingSeq = null
            pendingReload = false
            commandSeq.incrementAndGet()
        }
        AppLog.w(
            LogComponent.TUNNEL,
            LogEvents.TUNNEL_PERMISSION_REVOKE,
            "vpn permission revoked by system",
            mapOf("state" to state.name),
        )
        abortCore(seq.toLong() - 1L)
        later { stop(getString(R.string.vpn_revoked), seq, logReason = TunnelLogRules.VPN_REVOKED) }
    }

    /** Runs on [worker]; a callback that arrives after onDestroy is dropped. */
    private fun later(block: () -> Unit) {
        onWorker { if (!destroyed && active === this) block() }
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        AppLog.i(
            LogComponent.SERVICE,
            LogEvents.SERVICE_COMMAND,
            "TunnelService onTaskRemoved",
            mapOf(
                "command" to "task_removed",
                "state" to state.name,
                "is_current" to (active === this),
            ),
        )
        super.onTaskRemoved(rootIntent)
    }

    override fun onLowMemory() {
        AppLog.e(
            LogComponent.DIAG,
            LogEvents.SYS_MEMORY_LOW,
            "system low on memory",
            mapOf("state" to state.name),
        )
        super.onLowMemory()
    }

    override fun onTrimMemory(level: Int) {
        // UI_HIDDEN and routine background trims are INFO; only critical
        // pressure is an ERROR (sys.memory.low).
        AppLog.log(
            level = MemoryTrim.levelFor(level),
            component = LogComponent.DIAG,
            event = MemoryTrim.eventFor(level),
            msg = "system trim memory",
            fields = mapOf("trim_level" to level, "state" to state.name),
            rateLimitKey = "memory_trim",
        )
        super.onTrimMemory(level)
    }

    override fun onDestroy() {
        val isCurrent = synchronized(commandLock) {
            destroyed = true
            val current = active === this
            if (current) {
                active = null
                // A reload cannot outlive this instance. An explicit new connect can.
                if (pendingSeq == null || pendingReload) {
                    pendingSeq = null
                    pendingReload = false
                    desiredUp.set(false)
                    abortCore(commandSeq.getAndIncrement().toLong())
                } else {
                    abortCore(commandSeq.get().toLong() - 1L)
                }
            }
            current
        }
        onWorker {
            foregroundActive = false
            cancelRestart()
            cancelHealthCheck()
            cancelBlockedRetry()
            blockedPolicy.reset()
            unwatch()
            closeTun()
            AppLog.i(
                LogComponent.SERVICE,
                LogEvents.SERVICE_STOP,
                "TunnelService onDestroy",
                mapOf(
                    "is_current" to isCurrent,
                    "state" to state.name,
                    "reason" to TunnelLogRules.SERVICE_DESTROYED,
                ),
            )
            if (isCurrent && active == null) set(State.OFF, error, TunnelLogRules.SERVICE_DESTROYED)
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
        val seq = workerSeq
        AppLog.d(
            LogComponent.TUNNEL,
            LogEvents.LOG_MESSAGE,
            "restart scheduled",
            mapOf("full" to restartFull, "delay_ms" to RESTART_DELAY_MS, "reason" to reason),
        )
        restart = worker.schedule(
            Runnable {
                restart = null
                val rebuild = restartFull || tun == null || routingDirty()
                val why = restartReason ?: reason
                restartFull = false
                restartReason = null
                if (destroyed || active !== this || seq != commandSeq.get() || state == State.OFF || state == State.STARTING) {
                    return@Runnable
                }
                if (state == State.BLOCKED && blockedPolicy.pausedFatal) return@Runnable
                if (!rebuild && inDeviceIdle()) {
                    deferredRestartReason = why
                    deferForDoze(seq)
                    return@Runnable
                }
                val tracker = netTracker
                if (!rebuild && tracker != null && !tracker.snapshot().known) {
                    AppLog.d(
                        LogComponent.TUNNEL,
                        LogEvents.LOG_MESSAGE,
                        "restart skipped",
                        mapOf("reason" to TunnelLogRules.NO_PHYSICAL, "pending_reason" to why),
                        result = "cancelled",
                    )
                    if (state == State.BLOCKED) {
                        blockedPolicy.onLostActiveWhileBlocked()
                    }
                    return@Runnable
                }
                AppLog.d(
                    LogComponent.TUNNEL,
                    LogEvents.LOG_MESSAGE,
                    "restart executing",
                    mapOf("rebuild" to rebuild, "reason" to why),
                )
                if (rebuild) {
                    start(seq, why, delayMs = RESTART_DELAY_MS)
                } else {
                    guarded(seq, null) { restartXray(seq, why, delayMs = RESTART_DELAY_MS) }
                }
            },
            RESTART_DELAY_MS,
            TimeUnit.MILLISECONDS,
        )
    }

    private fun cancelRestart() {
        deferredRestartReason = null
        restart?.cancel(false)
        restart = null
        restartFull = false
        restartReason = null
    }

    /** Разделяем сбой Keystore и прочие ошибки (например, отсутствие геоданных или битый JSON). */
    private inline fun guarded(seq: Int, opId: String?, block: () -> Unit) {
        try {
            block()
        } catch (e: Store.Unavailable) {
            AppLog.w(
                LogComponent.CONFIG,
                LogEvents.CONFIG_STORE_UNAVAILABLE,
                "profile store unavailable",
                throwable = e,
                opId = opId,
            )
            fail(seq, getString(R.string.store_unavailable), TunnelLogRules.STORE_UNAVAILABLE, opId)
        } catch (e: Exception) {
            AppLog.e(
                LogComponent.DIAG,
                LogEvents.LOG_MESSAGE,
                "tunnel guard failed",
                throwable = e,
                opId = opId,
            )
            fail(seq, e.message ?: e.javaClass.simpleName, TunnelLogRules.START_FAILED, opId)
        }
    }

    /**
     * Поднимает туннель или переводит работающий на текущий профиль и список приложений.
     * Новый интерфейс создаётся до закрытия старого, чтобы трафик приложений не утёк.
     */
    private fun start(seq: Int, reason: String, attempt: Int = 0, delayMs: Long? = null, opId: String? = null) {
        // A rebuild starts a new health history; the old probe counters belong to the old tunnel.
        healthFailures = 0
        healthDeferrals = 0
        healthFirstDeferralAt = null
        guarded(seq, opId) { bringUp(seq, reason, attempt, delayMs, opId) }
    }

    private fun routingDirty(): Boolean = appliedApps != Store.apps(this)

    private fun bringUp(seq: Int, reason: String, attempt: Int, delayMs: Long?, opId: String?) {
        if (destroyed || active !== this || seq != commandSeq.get() || !desiredUp.get()) return
        cancelBlockedRetry()
        // New id first, so even the STARTING record belongs to this connection.
        val cid = AppLog.newConnectionId()
        setCoreConnId(cid)
        set(State.STARTING, reason = reason)
        // Переводим сервис в foreground сразу, не дожидаясь Mobile.start (Verify может занять до ~19 с).
        if (!foreground(NoteMode.STARTING) && !foregroundActive) {
            return fail(seq, getString(R.string.vpn_down), TunnelLogRules.START_FAILED, opId)
        }
        val physNet = physicalNetworkContext()
        AppLog.i(
            LogComponent.TUNNEL,
            LogEvents.TUNNEL_SESSION_START,
            "tunnel starting",
            mapOf(
                "reason" to reason,
                "attempt" to attempt,
                "delay_ms" to delayMs,
                "has_tun" to (tun != null),
                "physical_ipv6" to physNet.hasIpv6,
                "transport" to physNet.transport,
                "validated" to physNet.validated,
            ),
            opId = opId,
            connId = cid,
        )
        val profile = Store.selected(this)
            ?: return fail(seq, getString(R.string.need_profile), TunnelLogRules.NEED_PROFILE, opId)
        logProfile(profile, reason, attempt, cid, opId)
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
        val allowedPackages = mutableSetOf<String>()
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
            allowedPackages.add(pkg)
            applied.add("$pkg(${applicationUid(pkg)})")
        }
        if (allowedPackages.isEmpty()) {
            AppLog.w(
                LogComponent.ROUTING,
                LogEvents.ROUTING_CONFIG_APPLY,
                "no allowed apps to route",
                mapOf(
                    "allowed_count" to 0,
                    "missing_count" to missing.size,
                    "missing" to missing.joinToString(","),
                ),
                opId = opId,
                connId = cid,
            )
            return fail(seq, getString(R.string.need_apps), TunnelLogRules.NEED_APPS, opId)
        }
        AppLog.i(
            LogComponent.ROUTING,
            LogEvents.ROUTING_CONFIG_APPLY,
            "vpn app rules applied",
            mapOf(
                "allowed_count" to allowedPackages.size,
                "missing_count" to missing.size,
                "apps" to applied.joinToString(","),
                "missing" to missing.joinToString(","),
            ),
            opId = opId,
            connId = cid,
        )
        if (destroyed || active !== this || seq != commandSeq.get() || !desiredUp.get()) return
        var fd: ParcelFileDescriptor? = null
        try {
            fd = builder.establish()
        } catch (e: Exception) {
            AppLog.e(
                LogComponent.TUNNEL,
                LogEvents.TUNNEL_TUN_ESTABLISH,
                "tun establish failed",
                mapOf("reason" to reason),
                throwable = e,
                opId = opId,
                connId = cid,
                result = "error",
            )
            return fail(seq, e.message ?: e.javaClass.simpleName, TunnelLogRules.TUN_ESTABLISH_FAILED, opId)
        }
        // null: разрешение на VPN отозвано, и старый интерфейс уже снят.
        if (fd == null) {
            AppLog.w(
                LogComponent.TUNNEL,
                LogEvents.TUNNEL_PERMISSION_RESULT,
                "vpn permission missing (establish returned null)",
                mapOf("reason" to reason, "granted" to false),
                opId = opId,
                connId = cid,
            )
            return stop(
                getString(R.string.no_vpn_permission),
                seq,
                opId,
                TunnelLogRules.NO_VPN_PERMISSION,
            )
        }
        // establish() already deactivated the old interface. Adopt its replacement
        // even when a newer connect won the race, keeping that handover fail-closed.
        val old = tun
        tun = fd
        appliedApps = selection
        try {
            listener?.invoke()
        } finally {
            closeQuietly(old)
        }
        synchronized(commandLock) {
            if (destroyed || active !== this || seq != commandSeq.get() || !desiredUp.get()) {
                if (destroyed || !desiredUp.get()) closeTun()
                return
            }
        }
        AppLog.i(
            LogComponent.TUNNEL,
            LogEvents.TUNNEL_TUN_ESTABLISH,
            "tun interface established",
            mapOf("mtu" to mtu, "replaced_old" to (old != null)),
            opId = opId,
            connId = cid,
            result = "ok",
        )
        runXray(profile, fd, seq, reason, attempt, cid, opId)
    }

    /** Перезапускает Xray на уже поднятом TUN-интерфейсе без утечки трафика. */
    private fun restartXray(
        seq: Int,
        reason: String,
        attempt: Int = 0,
        delayMs: Long? = null,
        opId: String? = null,
    ) {
        if (destroyed || active !== this || seq != commandSeq.get() || !desiredUp.get()) return
        // Recheck here too: a commit may have landed after retry planning.
        if (routingDirty()) return bringUp(seq, reason, attempt, delayMs, opId)
        // Never leave the service "ON" without Xray behind the interface:
        // callers either rebuild or turn a thrown error into BLOCKED.
        val fd = tun ?: throw IllegalStateException("tun interface is gone")
        cancelBlockedRetry()
        // New id first, so even the STARTING record belongs to this connection.
        val cid = AppLog.newConnectionId()
        setCoreConnId(cid)
        set(State.STARTING, reason = reason)
        if (!foreground(NoteMode.STARTING) && !foregroundActive) {
            return fail(seq, getString(R.string.vpn_down), TunnelLogRules.START_FAILED, opId)
        }
        val physNet = physicalNetworkContext()
        AppLog.i(
            LogComponent.TUNNEL,
            LogEvents.TUNNEL_SESSION_START,
            "xray restarting",
            mapOf(
                "reason" to reason,
                "attempt" to attempt,
                "delay_ms" to delayMs,
                "physical_ipv6" to physNet.hasIpv6,
                "transport" to physNet.transport,
                "validated" to physNet.validated,
            ),
            opId = opId,
            connId = cid,
        )
        val profile = Store.selected(this)
            ?: return fail(seq, getString(R.string.need_profile), TunnelLogRules.NEED_PROFILE, opId)
        logProfile(profile, reason, attempt, cid, opId)
        runXray(profile, fd, seq, reason, attempt, cid, opId)
    }

    private fun runXray(
        profile: JSONObject,
        fd: ParcelFileDescriptor,
        seq: Int,
        reason: String,
        attempt: Int,
        connectionId: String,
        opId: String?,
    ) {
        if (destroyed || active !== this || seq != commandSeq.get() || !desiredUp.get()) return
        cancelHealthCheck()
        val physNet = physicalNetworkContext()
        val interactive = isInteractive()
        val started = SystemClock.elapsedRealtime()
        try {
            // Передаём флаг наличия глобального IPv6 и контекст физической сети до запуска Xray,
            // чтобы прямые RU IPv6-соединения немедленно закрывались при отсутствии IPv6,
            // а tunnel.connect.start / tunnel.connect.failed содержали transport и validated.
            setCorePhysicalIpv6(physNet.hasIpv6)
            setCorePhysicalNetwork(physNet.transport, physNet.validated)
            setCoreInteractive(interactive)
            // Останавливает предыдущий Xray (если есть), запускает новый на этом fd
            // и проверяет стабильность соединения через прокси-сервер. Go уже
            // записал tunnel.connect.failed; здесь его не дублируем.
            val assetDir = geodata().path
            if (destroyed || active !== this || seq != commandSeq.get() || !desiredUp.get()) return
            Mobile.startGen(profile.toString(), fd.fd.toLong(), assetDir, reason, attempt.toLong(), seq.toLong())
        } catch (e: Throwable) {
            if (destroyed || active !== this || seq != commandSeq.get() || !desiredUp.get()) return
            val code = if (healthPolicy.classifyFailure(e) == FailureClass.AUTH) {
                TunnelLogRules.AUTH_FAILED
            } else {
                TunnelLogRules.START_FAILED
            }
            return fail(seq, e.message ?: e.javaClass.simpleName, code, opId)
        }
        val durationMs = SystemClock.elapsedRealtime() - started
        if (destroyed || active !== this || seq != commandSeq.get()) {
            Mobile.stopUpTo(seq.toLong())
            return
        }
        blockedPolicy.reset()
        lastProxyTxBytes = 0L
        lastProxyRxBytes = 0L
        unansweredTraffic = false
        cancellations = 0
        deferredForDoze = false
        deferredRestartReason = null
        healthOkStreak = 0
        healthFailures = 0
        healthDeferrals = 0
        healthFirstDeferralAt = null
        cancelBlockedRetry()
        watch()
        foreground(NoteMode.ON, profile.optString("name"))
        checkFailed = false
        set(State.ON, reason = reason)
        // A hint must never turn a successful ON into BLOCKED.
        try {
            maybeShowBatteryHint()
        } catch (e: Exception) {
            AppLog.w(
                LogComponent.DIAG,
                LogEvents.SYS_PRIVILEGE_DENIED,
                "battery hint failed",
                throwable = e,
            )
        }
        // A network change seen while STARTING could not restart the tunnel;
        // replay it now that Xray is up.
        flushPendingNetworkRestart()
        AppLog.i(
            LogComponent.TUNNEL,
            LogEvents.TUNNEL_CONNECT_END,
            "tunnel up",
            mapOf(
                "profile_id" to profileId(profile),
                "profile_kind" to profile.optString("kind"),
                "server" to serverAddress(profile),
                "attempt" to attempt,
                "reason" to reason,
                "physical_ipv6" to physNet.hasIpv6,
            ),
            opId = opId,
            connId = connectionId,
            durationMs = durationMs,
            result = "ok",
        )
        scheduleHealthCheck(seq)
    }

    /** The profile's host and port, masked: a log line never carries the exact server. */
    private fun serverAddress(profile: JSONObject): String {
        val host = profile.optString("host")
        if (host.isEmpty()) return ""
        val port = profile.optInt("port")
        return LogSanitizer.maskServerAddr(if (port > 0) "$host:$port" else host)
    }

    /** Profile fields that are safe to write: no link, no user, no uuid; the host is masked. */
    private fun profileContext(profile: JSONObject): Map<String, Any?> = mapOf(
        "profile_id" to profileId(profile),
        "profile_name" to maskProfileName(
            profile.optString("name"),
            profile.optString("host"),
        ),
        "profile_kind" to profile.optString("kind"),
        "server" to serverAddress(profile),
    )

    /**
     * The store's id is a random UUID; its short prefix is enough to follow one
     * profile across records without writing the whole identifier.
     */
    private fun profileId(profile: JSONObject): String = profile.optString("id").take(8)

    /** Logs the profile in use, and the switch when it differs from the previous one. */
    private fun logProfile(profile: JSONObject, reason: String, attempt: Int, connectionId: String, opId: String?) {
        val id = profileId(profile)
        val previous = activeProfileId
        activeProfileId = id
        activeServer = serverAddress(profile)
        val ctx = HashMap<String, Any?>(profileContext(profile))
        ctx["reason"] = reason
        ctx["attempt"] = attempt
        if (previous != null && previous != id) ctx["old_profile_id"] = previous
        AppLog.i(
            LogComponent.TUNNEL,
            LogEvents.LOG_MESSAGE,
            "profile active",
            ctx,
            opId = opId,
            connId = connectionId,
        )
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

    /** Fields shared by failover.check.start/end and the failure record. */
    private fun healthFields(
        attempt: Int,
        lateMs: Long,
        sinceChangeMs: Long,
        physicalKnown: Boolean,
        physicalValidated: Boolean,
        inDoze: Boolean,
        ignoringBattery: Boolean,
        trackerAvailable: Boolean,
        deferralAgeMs: Long,
        deferralLimitReached: Boolean,
    ): Map<String, Any?> = mapOf(
        "attempt" to attempt,
        "late_ms" to lateMs,
        "due_ms" to (healthDueAtMs ?: 0L),
        "scheduled_delay_ms" to healthScheduledDelayMs,
        "physical_known" to physicalKnown,
        "physical_validated" to physicalValidated,
        "since_change_ms" to sinceChangeMs,
        "in_doze" to inDoze,
        "ignoring_battery" to ignoringBattery,
        "tracker_available" to trackerAvailable,
        "deferral_age_ms" to deferralAgeMs,
        "deferral_limit_reached" to deferralLimitReached,
    )

    /** A probe was skipped because the snapshot or a pending restart made it pointless. */
    private fun logDeferredHealthCheck(decision: HealthDecision, fields: Map<String, Any?>) {
        AppLog.d(
            LogComponent.FAILOVER,
            LogEvents.LOG_MESSAGE,
            "health check deferred",
            fields + mapOf(
                "action" to "defer",
                "reason" to decision.reason,
                "delay_ms" to decision.delayMs,
                "failures" to healthFailures,
                "deferrals" to healthDeferrals,
            ),
            result = "cancelled",
            rateLimitKey = "health_defer",
        )
    }

    private fun inDeviceIdle(): Boolean = try {
        getSystemService(PowerManager::class.java)?.isDeviceIdleMode == true
    } catch (_: Exception) {
        false
    }

    private fun deferForDoze(seq: Int) {
        deferredForDoze = true
        // Normally the exit broadcast is the only wakeup. Keep a passive fallback
        // if Android refused the receiver registration.
        if (idleReceiver == null) {
            if (state == State.ON) scheduleHealthCheck(seq, HEALTH_IDLE_INTERVAL_MS)
            if (state == State.BLOCKED) scheduleBlockedRetry(seq, HEALTH_IDLE_INTERVAL_MS)
        }
    }

    private fun watchIdle() {
        if (idleReceiver != null) return
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                if (intent.action != PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED) return
                val source = this
                later {
                    if (idleReceiver !== source || !deferredForDoze || inDeviceIdle()) return@later
                    val seq = workerSeq
                    if (seq != commandSeq.get() || !desiredUp.get()) return@later
                    deferredForDoze = false
                    val reason = deferredRestartReason
                    deferredRestartReason = null
                    when (state) {
                        State.ON -> if (reason != null) restartSoon(false, reason) else scheduleHealthCheck(seq, 0L)
                        State.BLOCKED -> scheduleBlockedRetry(seq, 0L)
                        else -> Unit
                    }
                }
            }
        }
        try {
            val filter = IntentFilter(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
            if (Build.VERSION.SDK_INT >= 33) {
                registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                registerReceiver(receiver, filter)
            }
            idleReceiver = receiver
        } catch (_: Exception) {
            // deferForDoze supplies the fallback.
        }
    }

    private fun scheduleHealthCheck(seq: Int, delayMs: Long? = null) {
        cancelHealthCheck()
        val interactive = isInteractive()
        setCoreInteractive(interactive)
        val delay = delayMs ?: nextHealthDelayMs(interactive)
        healthDueAtMs = SystemClock.elapsedRealtime() + delay
        healthScheduledDelayMs = delay
        AppLog.d(
            LogComponent.FAILOVER,
            LogEvents.LOG_MESSAGE,
            "health check scheduled",
            mapOf(
                "delay_ms" to delay,
                "due_ms" to healthDueAtMs,
                "interactive" to interactive,
                "streak" to healthOkStreak,
                "failures" to healthFailures,
                "deferrals" to healthDeferrals,
            ),
        )
        healthCheck = worker.schedule(
            Runnable {
                healthCheck = null
                if (destroyed || active !== this || seq != commandSeq.get() || state != State.ON) return@Runnable
                val now = SystemClock.elapsedRealtime()
                val due = healthDueAtMs
                val lateMs = if (due == null) 0L else (now - due).coerceAtLeast(0L)
                val inDoze = inDeviceIdle()
                val tunDead = tun == null
                val coreDead = isCoreTunDead()
                val tracker = netTracker
                val snapshot = tracker?.snapshot()
                val deferralAgeMs = healthFirstDeferralAt?.let {
                    (now - it).coerceAtLeast(0L)
                } ?: 0L
                // A missing tracker is "unknown", not "no network": falling
                // back to the pre-tracker behaviour avoids deferring forever
                // when registration failed.
                val baseContext = if (tracker == null) {
                    healthPolicy.trackerUnavailableContext(
                        failures = healthFailures,
                        deferrals = healthDeferrals,
                        lateMs = lateMs,
                        inDoze = inDoze,
                        deferralAgeMs = deferralAgeMs,
                        tunDead = tunDead,
                        coreDead = coreDead,
                    )
                } else {
                    val known = snapshot?.known ?: false
                    HealthContext(
                        failures = healthFailures,
                        deferrals = healthDeferrals,
                        deferralAgeMs = deferralAgeMs,
                        lateMs = lateMs,
                        physicalKnown = known,
                        physicalValidated = known && (snapshot?.validated ?: false),
                        sinceChangeMs = if (known && snapshot != null) {
                            (now - snapshot.sinceChangeMs).coerceAtLeast(0L)
                        } else {
                            0L
                        },
                        inDoze = inDoze,
                        tunDead = tunDead,
                        coreDead = coreDead,
                    )
                }
                val tx = proxyTxBytes()
                val rx = proxyRxBytes()
                val tracking = tx >= 0L && rx >= 0L
                val context = baseContext.copy(
                    trafficTrackingAvailable = tracking,
                    proxyTxDelta = (tx - lastProxyTxBytes).coerceAtLeast(0L),
                    proxyRxDelta = (rx - lastProxyRxBytes).coerceAtLeast(0L),
                    previousCheckFailed = checkFailed || cancellations > 0,
                )
                if (tracking) {
                    lastProxyTxBytes = tx
                    lastProxyRxBytes = rx
                    // Preserve unanswered traffic across Doze and network deferrals.
                    unansweredTraffic = context.proxyRxDelta == 0L && (unansweredTraffic || context.proxyTxDelta > 0L)
                }
                val attempt = healthFailures + 1
                if (context.tunDead || context.coreDead) {
                    checkFailed = true
                    cancelRestart()
                    val decision = healthPolicy.decide(context)
                    if (decision.action == HealthDecision.Action.FULL_RESTART || routingDirty()) {
                        start(seq, decision.reason, attempt)
                    } else {
                        guarded(seq, null) { restartXray(seq, decision.reason, attempt) }
                    }
                    return@Runnable
                }
                if (inDoze) {
                    deferForDoze(seq)
                    return@Runnable
                }
                // Receiver registration can fail. Resume a deferred switch on the fallback tick.
                deferredRestartReason?.let { reason ->
                    deferredRestartReason = null
                    deferredForDoze = false
                    restartSoon(false, reason)
                }
                if (!unansweredTraffic && healthPolicy.passiveSkipReason(context) != null) {
                    healthDeferrals = 0
                    healthFirstDeferralAt = null
                    scheduleHealthCheck(seq, if (isInteractive()) HEALTH_INTERVAL_MS else HEALTH_IDLE_INTERVAL_MS)
                    return@Runnable
                }
                val ignoringBattery = try {
                    getSystemService(PowerManager::class.java)?.isIgnoringBatteryOptimizations(packageName) ?: false
                } catch (_: Exception) {
                    false
                }
                val fields = healthFields(
                    attempt = attempt,
                    lateMs = lateMs,
                    sinceChangeMs = context.sinceChangeMs,
                    physicalKnown = context.physicalKnown,
                    physicalValidated = context.physicalValidated,
                    inDoze = inDoze,
                    ignoringBattery = ignoringBattery,
                    trackerAvailable = tracker != null,
                    deferralAgeMs = deferralAgeMs,
                    deferralLimitReached = healthPolicy.deferralLimitReached(context),
                )
                // The network monitor is already replacing Xray; probing the
                // tunnel it is about to tear down would only add noise.
                if (restart != null) {
                    logDeferredHealthCheck(
                        HealthDecision(
                            HealthDecision.Action.DEFER,
                            HEALTH_RESTART_PENDING_MS,
                            HEALTH_REASON_RESTART_PENDING,
                        ),
                        fields,
                    )
                    scheduleHealthCheck(seq, HEALTH_RESTART_PENDING_MS)
                    return@Runnable
                }
                // Decide from the snapshot first: while there is no usable
                // path, Mobile.check() would fail for a reason that is not
                // the tunnel's, and every probe would add a WARN.
                val preflight = healthPolicy.preflightDefer(context)
                if (preflight != null) {
                    healthDeferrals++
                    if (healthFirstDeferralAt == null) healthFirstDeferralAt = now
                    logDeferredHealthCheck(preflight, fields)
                    // Idle keeps the passive cadence; a returning network is
                    // handled by the network monitor, not by this probe.
                    val delay = if (isInteractive()) preflight.delayMs else HEALTH_IDLE_INTERVAL_MS
                    scheduleHealthCheck(seq, delay)
                    return@Runnable
                }
                val cid = AppLog.currentConnectionId
                val checkOp = AppLog.startOp(
                    LogComponent.FAILOVER,
                    "failover.check",
                    "health check",
                    level = LogLevel.DEBUG,
                    fields = fields,
                    connId = cid,
                    rateLimitKey = "health_probe",
                )
                try {
                    // Go writes the single failover.check.end (DEBUG ok / WARN
                    // fail). It writes nothing for a cancelled check, so only
                    // that case ends the Kotlin operation here.
                    Mobile.check(checkOp.id)
                } catch (e: Throwable) {
                    val failure = healthPolicy.classifyFailure(e)
                    if (failure == FailureClass.CANCELLED) {
                        checkOp.end(
                            fields = fields + mapOf("reason" to "cancelled"),
                            result = "cancelled",
                            level = LogLevel.DEBUG,
                        )
                        if (!destroyed && active === this && seq == commandSeq.get() && state == State.ON) {
                            cancellations = (cancellations + 1).coerceAtMost(4)
                            scheduleHealthCheck(seq, healthPolicy.cancelledDelayMs(cancellations))
                        }
                        return@Runnable
                    }
                    // The record is already written by Go; a state change
                    // only means this instance no longer acts on it.
                    if (destroyed || active !== this || seq != commandSeq.get() || state != State.ON) {
                        return@Runnable
                    }
                    checkFailed = true
                    cancellations = 0
                    if (failure == FailureClass.AUTH) {
                        fail(seq, e.message ?: e.javaClass.simpleName, TunnelLogRules.AUTH_FAILED, checkOp.id)
                        return@Runnable
                    }
                    // "The core is not running" is a local failure; it must
                    // restart the core instead of being deferred as a network
                    // problem.
                    val failureContext = context.copy(coreDead = failure == FailureClass.TUN, inDoze = inDeviceIdle())
                    val decision = healthPolicy.decide(failureContext)
                    val suspect = fields + mapOf(
                        "action" to decision.action.name.lowercase(),
                        "reason" to decision.reason,
                        "failure_class" to failure.wireName,
                        "core_dead" to failureContext.coreDead,
                        "delay_ms" to decision.delayMs,
                        "failures" to healthFailures,
                        "deferrals" to healthDeferrals,
                    )
                    // A single failed probe is not an error: WARN, and no
                    // Java stack, so a field device's log stays readable.
                    AppLog.log(
                        level = LogLevel.WARN,
                        component = LogComponent.FAILOVER,
                        event = LogEvents.FAILOVER_SUSPECT,
                        msg = "health check failed",
                        fields = suspect,
                        throwable = e,
                        opId = checkOp.id,
                        connId = cid,
                        includeStack = false,
                        rateLimitKey = "health_fail_suspect",
                    )
                    when (decision.action) {
                        HealthDecision.Action.RETRY -> {
                            healthFailures++
                            // A retry is a non-DEFER decision: the consecutive
                            // deferral run (count and age) is over.
                            healthDeferrals = 0
                            healthFirstDeferralAt = null
                            scheduleHealthCheck(seq, decision.delayMs)
                        }
                        HealthDecision.Action.DEFER -> {
                            if (decision.reason == HealthCheckPolicy.REASON_IN_DOZE) {
                                deferForDoze(seq)
                                return@Runnable
                            }
                            healthDeferrals++
                            if (healthFirstDeferralAt == null) healthFirstDeferralAt = now
                            val deferDelay = if (isInteractive()) decision.delayMs else HEALTH_IDLE_INTERVAL_MS
                            scheduleHealthCheck(seq, deferDelay)
                        }
                        HealthDecision.Action.SOFT_RESTART -> {
                            // Reset before the restart: a successful start
                            // proves the tunnel, and a failed one goes to fail().
                            healthFailures = 0
                            healthDeferrals = 0
                            healthFirstDeferralAt = null
                            try {
                                restartXray(seq, decision.reason, attempt)
                            } catch (re: Exception) {
                                if (!destroyed && active === this && seq == commandSeq.get()) {
                                    // Keep the cause (e.g. Store.Unavailable or a
                                    // Keystore failure) that would otherwise be
                                    // reduced to state.change reason=restart_failed.
                                    // This is not a connection failure, so it is
                                    // not tunnel.connect.failed.
                                    AppLog.log(
                                        level = LogLevel.WARN,
                                        component = LogComponent.TUNNEL,
                                        event = LogEvents.LOG_MESSAGE,
                                        msg = "xray restart failed",
                                        fields = mapOf(
                                            "reason" to decision.reason,
                                            "action" to "soft_restart",
                                            "attempt" to attempt,
                                            "failure_code" to TunnelLogRules.RESTART_FAILED,
                                        ),
                                        throwable = re,
                                        opId = checkOp.id,
                                        connId = cid,
                                        includeStack = false,
                                        result = "error",
                                    )
                                    fail(seq, re.message ?: re.javaClass.simpleName, TunnelLogRules.RESTART_FAILED)
                                }
                            }
                        }
                        HealthDecision.Action.FULL_RESTART -> {
                            healthFailures = 0
                            healthDeferrals = 0
                            healthFirstDeferralAt = null
                            start(seq, decision.reason, attempt)
                        }
                    }
                    return@Runnable
                }
                if (!destroyed && active === this && seq == commandSeq.get() && state == State.ON) {
                    checkFailed = false
                    cancellations = 0
                    unansweredTraffic = false
                    healthOkStreak++
                    healthFailures = 0
                    healthDeferrals = 0
                    healthFirstDeferralAt = null
                    scheduleHealthCheck(seq)
                }
                // A successful Mobile.check already wrote its DEBUG end; there
                // is nothing left to end here.
            },
            delay,
            TimeUnit.MILLISECONDS,
        )
    }

    private fun cancelHealthCheck() {
        healthCheck?.cancel(false)
        healthCheck = null
    }

    /** Планирует автоповтор подключения из состояния BLOCKED с экспоненциальным backoff. */
    private fun scheduleBlockedRetry(seq: Int, overrideDelayMs: Long? = null) {
        cancelBlockedRetry()
        if (blockedPolicy.pausedFatal) return
        val plan = blockedPolicy.nextSchedule()
        val attempt = plan.attempt
        val delayMs = overrideDelayMs ?: plan.delayMs
        // phase=scheduled is DEBUG: only an executed attempt counts as a
        // reconnect in the summary.
        AppLog.d(
            LogComponent.FAILOVER,
            LogEvents.FAILOVER_RECONNECT_ATTEMPT,
            "blocked reconnect scheduled",
            reconnectFields(
                attempt = attempt,
                delayMs = delayMs,
                phase = "scheduled",
                full = false,
                maxDelayMs = plan.maxDelayMs,
            ),
        )
        blockedRetry = worker.schedule(
            Runnable {
                blockedRetry = null
                if (destroyed || active !== this || seq != commandSeq.get() || state != State.BLOCKED) {
                    return@Runnable
                }
                if (blockedPolicy.pausedFatal) return@Runnable
                if (inDeviceIdle()) {
                    deferForDoze(seq)
                    return@Runnable
                }
                val tracker = netTracker
                val physicalKnown = tracker?.snapshot()?.known ?: false
                when (val decision = blockedPolicy.onRetryFired(
                    attempt = attempt,
                    delayMs = delayMs,
                    trackerAvailable = tracker != null,
                    physicalKnown = physicalKnown,
                    tunPresent = tun != null,
                    routingDirty = routingDirty(),
                )) {
                    is BlockedRetryPolicy.FireDecision.Defer -> {
                        AppLog.d(
                            LogComponent.FAILOVER,
                            LogEvents.LOG_MESSAGE,
                            "blocked reconnect deferred",
                            deferredReconnectFields(
                                attempt = decision.attempt,
                                delayMs = decision.delayMs,
                                reason = decision.reason,
                            ),
                            result = "cancelled",
                        )
                    }
                    is BlockedRetryPolicy.FireDecision.Execute -> {
                        AppLog.i(
                            LogComponent.FAILOVER,
                            LogEvents.FAILOVER_RECONNECT_ATTEMPT,
                            "blocked reconnect attempt",
                            reconnectFields(
                                attempt = decision.attempt,
                                delayMs = decision.delayMs,
                                phase = "executed",
                                full = decision.full,
                                maxDelayMs = null,
                            ),
                        )
                        if (decision.full) {
                            start(seq, TunnelLogRules.BLOCKED_RETRY, decision.attempt, decision.delayMs)
                        } else {
                            guarded(seq, null) {
                                restartXray(seq, TunnelLogRules.BLOCKED_RETRY, decision.attempt, decision.delayMs)
                            }
                        }
                    }
                }
            },
            delayMs,
            TimeUnit.MILLISECONDS,
        )
    }

    /** Pauses pending blocked reconnects on physical-network loss without burning backoff. */
    private fun deferBlockedRetryNoPhysical() {
        val hadPending = blockedRetry != null
        cancelBlockedRetry()
        val newlyDeferred = blockedPolicy.onLostActiveWhileBlocked()
        if (hadPending || newlyDeferred) {
            AppLog.d(
                LogComponent.FAILOVER,
                LogEvents.LOG_MESSAGE,
                "blocked reconnect deferred",
                deferredReconnectFields(
                    attempt = blockedPolicy.attemptCount + 1,
                    delayMs = null,
                    reason = TunnelLogRules.NO_PHYSICAL,
                ),
                result = "cancelled",
            )
        }
    }

    private fun cancelBlockedRetry() {
        blockedRetry?.cancel(false)
        blockedRetry = null
    }

    /**
     * Fields of `failover.reconnect.attempt`. `phase` separates the scheduled
     * plan (DEBUG) from the attempt that actually ran (INFO); the summary
     * counts only executed ones. `server` is the masked host:port of the
     * profile so the record is not grouped under «(unknown)».
     */
    private fun reconnectFields(
        attempt: Int,
        delayMs: Long,
        phase: String,
        full: Boolean,
        maxDelayMs: Long?,
    ): Map<String, Any?> {
        val fields = LinkedHashMap<String, Any?>()
        fields["attempt"] = attempt
        fields["delay_ms"] = delayMs
        fields["phase"] = phase
        if (maxDelayMs != null) fields["max_delay_ms"] = maxDelayMs
        if (phase == "executed") fields["full"] = full
        if (activeServer.isNotEmpty()) fields["server"] = activeServer
        return fields
    }

    private fun deferredReconnectFields(
        attempt: Int,
        delayMs: Long?,
        reason: String,
    ): Map<String, Any?> {
        val fields = LinkedHashMap<String, Any?>()
        fields["attempt"] = attempt
        fields["reason"] = reason
        if (delayMs != null) fields["delay_ms"] = delayMs
        if (activeServer.isNotEmpty()) fields["server"] = activeServer
        return fields
    }

    /**
     * Неудачный запуск или разрыв. Если TUN-интерфейс уже поднят, он остаётся без Xray
     * (fail-closed: выбранные приложения без сети, утечки нет), автоповтор только для временных ошибок.
     */
    private fun fail(seq: Int, reason: String, logReason: String, opId: String? = null) {
        if (destroyed || active !== this || seq != commandSeq.get() || !desiredUp.get()) return
        cancelHealthCheck()
        val hasTun = tun != null
        val code = TunnelLogRules.reasonOrDefault(logReason, TunnelLogRules.START_FAILED)
        // The Go core owns the ERROR (tunnel.connect.failed); Kotlin only
        // records the state it enters, with the failure code, never the
        // exception text and never a Java stack.
        if (!hasTun) return stop(reason, seq, opId, code, LogLevel.WARN)
        Mobile.stopUpTo(seq.toLong())
        // Сначала обновляем состояние, чтобы UI показал причину независимо от дальнейших шагов.
        if (destroyed || active !== this || seq != commandSeq.get() || !desiredUp.get()) return
        cancelRestart()
        deferredForDoze = false
        blockedPolicy.rememberNetwork(netTracker?.snapshot()?.netId)
        if (code == TunnelLogRules.AUTH_FAILED || code == TunnelLogRules.NEED_PROFILE || code == TunnelLogRules.NEED_APPS) {
            blockedPolicy.pauseFatal()
        }
        set(State.BLOCKED, reason, code, LogLevel.WARN)
        watch()
        foreground(NoteMode.BLOCKED)
        scheduleBlockedRetry(seq)
    }

    private fun stop(
        reason: String?,
        seq: Int,
        opId: String? = null,
        logReason: String = TunnelLogRules.USER_DISCONNECT,
        level: LogLevel = LogLevel.INFO,
    ) {
        if (seq != commandSeq.get() || active !== this) {
            Mobile.stopUpTo(seq.toLong())
            return
        }
        // Only an ON tunnel was up; the interface may exist while STARTING or
        // BLOCKED, but that is not a connected session.
        val wasUp = TunnelLogRules.wasUp(state.name)
        // A start or blocked session that fails still deserves the down note.
        val notify = tun != null || expectedUp
        expectedUp = false
        blockedPolicy.reset()
        healthFailures = 0
        healthDeferrals = 0
        healthFirstDeferralAt = null
        healthOkStreak = 0
        cancelRestart()
        cancelHealthCheck()
        cancelBlockedRetry()
        unwatch()
        Mobile.stopUpTo(seq.toLong())
        val stoppingId = synchronized(commandLock) {
            // A newer start still needs this blocking TUN until establish succeeds.
            if (seq != commandSeq.get() || active !== this) return
            desiredUp.set(false)
            closeTun()
            active = null
            lastStartId
        }
        val code = TunnelLogRules.reasonOrDefault(logReason, TunnelLogRules.USER_DISCONNECT)
        // Before set(OFF): set() clears the connection id once the tunnel is off.
        AppLog.i(
            LogComponent.TUNNEL,
            LogEvents.TUNNEL_DISCONNECT,
            "tunnel stopped",
            mapOf("reason" to code, "was_up" to wasUp),
            opId = opId,
        )
        set(State.OFF, reason, code, level)
        foregroundActive = false
        stopForeground(STOP_FOREGROUND_REMOVE)
        // foreground() cancels only the "down" note; the battery hint belongs to
        // the session that just ended.
        getSystemService(NotificationManager::class.java).cancel(NOTE_BATTERY)
        if (reason != null && notify) notifyDown()
        stopSelf(stoppingId)
    }

    private fun closeTun() {
        closeQuietly(tun)
        tun = null
        appliedApps = null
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

    private fun addressSignature(lp: LinkProperties): String = PhysicalIpv6.routingSignature(
        ifname = lp.interfaceName.orEmpty(),
        addresses = lp.linkAddresses.map { it.address },
        defaultRoutes = lp.routes.filter { it.isDefaultRoute }.map { route ->
            listOf(route.destination.toString(), route.gateway?.hostAddress.orEmpty(), route.getInterface().orEmpty())
                .joinToString("/")
        },
    )

    /** Host addresses of the link's DNS servers, sorted; used for change detection only. */
    private fun dnsServers(linkProperties: LinkProperties): List<String> {
        val parts = ArrayList<String>(linkProperties.dnsServers.size)
        for (address in linkProperties.dnsServers) {
            address.hostAddress?.let { parts.add(it) }
        }
        parts.sort()
        return parts
    }

    private data class PhysicalNetworkContext(
        val transport: String,
        val validated: Boolean,
        val hasIpv6: Boolean,
    )

    /**
     * Inspects the active physical (non-VPN) network to obtain its transport,
     * validation state, and whether its [LinkProperties] currently carries a
     * global unicast IPv6 address.
     */
    @Suppress("DEPRECATION")
    private fun physicalNetworkContext(
        preferredNetId: String? = netTracker?.snapshot()?.takeIf { it.known }?.netId,
    ): PhysicalNetworkContext {
        val manager = try {
            getSystemService(ConnectivityManager::class.java)
        } catch (_: Exception) {
            null
        } ?: return PhysicalNetworkContext("NONE", false, false)

        fun contextFor(network: Network, caps: NetworkCapabilities): PhysicalNetworkContext {
            val snap = describeNetwork(caps)
            val hasIpv6 = try {
                hasGlobalIpv6(manager.getLinkProperties(network))
            } catch (_: Exception) {
                false
            }
            return PhysicalNetworkContext(
                transport = snap.transport,
                validated = snap.validated,
                hasIpv6 = hasIpv6,
            )
        }

        if (preferredNetId != null) {
            try {
                for (network in manager.allNetworks) {
                    if (network.toString() == preferredNetId) {
                        val caps = manager.getNetworkCapabilities(network)
                        if (caps != null && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                            return contextFor(network, caps)
                        }
                    }
                }
            } catch (_: Exception) {
                // Fall through to best-network selection.
            }
        }

        var bestNetwork: Network? = null
        var bestSnap: NetSnapshot? = null
        var bestRank = Int.MAX_VALUE
        var bestNetId = ""
        try {
            for (network in manager.allNetworks) {
                val caps = manager.getNetworkCapabilities(network) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                val snap = describeNetwork(caps)
                val rank = when (snap.transport) {
                    "ETHERNET" -> 0
                    "WIFI" -> 1
                    "CELLULAR" -> 2
                    else -> 3
                }
                val id = network.toString()
                val better = bestNetwork == null ||
                    (snap.validated != (bestSnap?.validated ?: false) && snap.validated) ||
                    (snap.validated == (bestSnap?.validated ?: false) && (rank < bestRank || (rank == bestRank && id < bestNetId)))
                if (better) {
                    bestNetwork = network
                    bestSnap = snap
                    bestRank = rank
                    bestNetId = id
                }
            }
        } catch (_: Exception) {
            bestNetwork = null
            bestSnap = null
        }
        if (bestNetwork != null && bestSnap != null) {
            val hasIpv6 = try {
                hasGlobalIpv6(manager.getLinkProperties(bestNetwork))
            } catch (_: Exception) {
                false
            }
            return PhysicalNetworkContext(
                transport = bestSnap.transport,
                validated = bestSnap.validated,
                hasIpv6 = hasIpv6,
            )
        }

        return try {
            val activeNet = manager.activeNetwork ?: return PhysicalNetworkContext("NONE", false, false)
            val caps = manager.getNetworkCapabilities(activeNet) ?: return PhysicalNetworkContext("NONE", false, false)
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return PhysicalNetworkContext("NONE", false, false)
            contextFor(activeNet, caps)
        } catch (_: Exception) {
            PhysicalNetworkContext("NONE", false, false)
        }
    }

    private fun hasGlobalIpv6(linkProperties: LinkProperties?): Boolean {
        if (linkProperties == null) return false
        return PhysicalIpv6.hasGlobalIpv6(linkProperties.linkAddresses.map { it.address })
    }

    private fun logDnsChange(n: Network, dns: List<String>) {
        var ipv4 = 0
        var ipv6 = 0
        for (host in dns) {
            if (host.contains(':')) ipv6++ else ipv4++
        }
        AppLog.i(
            LogComponent.NETWORK,
            LogEvents.NET_DNS_CHANGE,
            "network dns changed",
            mapOf(
                "net_id" to n.toString(),
                "dns_count" to dns.size,
                "ipv4" to ipv4,
                "ipv6" to ipv6,
                "dns" to dns.joinToString(",") { LogSanitizer.maskServerAddr(it) },
            ),
            rateLimitKey = "link_props",
        )
    }

    /**
     * Watches the PHYSICAL network only. Android exposes the app's own VPN
     * interface as another `Network`, so the callback is registered for a
     * request with `NOT_VPN` (API 28+) and every VPN callback is dropped before
     * it can touch state. On API 24-27 the request lacks `NOT_VPN`; the
     * callbacks filter `TRANSPORT_VPN` themselves.
     *
     * Callback processing runs on a dedicated `ashgate-net` thread, never on
     * [worker], which runs blocking `Mobile.check()` and would delay or lose
     * network callbacks. On API 26+ the callback is delivered there directly;
     * on API 24-25 the platform's two-argument overload delivers it on the
     * system handler and each callback immediately re-posts to `ashgate-net`.
     * State lives in [NetworkChangeTracker]; the callback only maps Android
     * values into it and logs the decision.
     *
     * A switch or a local-IP change restarts Xray through [restartSoon] so the
     * tunnel leaves the old network; the interface is kept, so nothing leaks.
     * This also rebuilds the tunnel when a picked app is installed (see
     * [watchInstalls]).
     */
    private fun watch() {
        // One live registration is enough: a second watch() must never put a
        // second callback on top of the first one.
        if (watchLifecycle.isRegistered()) {
            watchIdle()
            watchInstalls()
            return
        }
        // Clean anything a failed earlier attempt left behind (a started
        // HandlerThread, a stale token) before creating a new one.
        unwatch()
        watchIdle()
        watchInstalls()
        val sdkInt = Build.VERSION.SDK_INT
        val api = if (sdkInt >= 31) "best_matching" else "network_callback"
        val manager = try {
            getSystemService(ConnectivityManager::class.java)
        } catch (_: Exception) {
            null
        }
        if (manager == null) {
            AppLog.w(
                LogComponent.NETWORK,
                LogEvents.NET_WATCH,
                "physical network watch registration failed",
                mapOf(
                    "op" to "register",
                    "api" to api,
                    "sdk_int" to sdkInt,
                    "reason" to "no_connectivity_manager",
                ),
                result = "error",
            )
            return
        }
        val token = watchLifecycle.begin() ?: return
        val thread = HandlerThread("ashgate-net")
        val handler = try {
            thread.start()
            watchLifecycle.threadStarted()
            Handler(thread.looper)
        } catch (e: Exception) {
            watchLifecycle.end()
            try {
                thread.quitSafely()
            } catch (_: Exception) {
                // The thread never started.
            }
            AppLog.w(
                LogComponent.NETWORK,
                LogEvents.NET_WATCH,
                "physical network watch registration failed",
                mapOf(
                    "op" to "register",
                    "api" to api,
                    "sdk_int" to sdkInt,
                    "reason" to "thread_start",
                ),
                throwable = e,
                result = "error",
            )
            return
        }
        val tracker = NetworkChangeTracker(
            clock = { SystemClock.elapsedRealtime() },
            // API 24-30 registerNetworkCallback reports every matching
            // physical network; the tracker must pick one itself.
            selectBest = sdkInt < 31,
        )
        netThread = thread
        netHandler = handler
        netTracker = tracker
        // Registration-local caches keep late callbacks isolated from a new watch.
        val capabilities = ConcurrentHashMap<Network, NetworkCapabilities>()
        val links = ConcurrentHashMap<Network, LinkProperties>()
        val awaitingCaps = java.util.Collections.newSetFromMap(ConcurrentHashMap<Network, Boolean>())
        clearNetworkCache = {
            capabilities.clear()
            links.clear()
            awaitingCaps.clear()
        }
        // Before API 26, onAvailable need not be followed by initial caps/link
        // callbacks. Seed once on the worker, before callback delivery begins.
        if (sdkInt < 26) {
            try {
                @Suppress("DEPRECATION")
                val networks = manager.allNetworks
                for (network in networks) {
                    val caps = manager.getNetworkCapabilities(network) ?: continue
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
                        !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    ) continue
                    capabilities[network] = caps
                    manager.getLinkProperties(network)?.let { links[network] = it }
                }
            } catch (_: Exception) {
                // Continue with the callback data alone.
            }
        }

        /** Drops a VPN callback with a rate-limited DEBUG record, before any state change. */
        fun vpnIgnored(op: String, n: Network) {
            AppLog.d(
                LogComponent.NETWORK,
                LogEvents.NET_VPN_IGNORED,
                "vpn network ignored",
                mapOf("op" to op, "net_id" to n.toString(), "reason" to "vpn", "sdk_int" to sdkInt),
                rateLimitKey = "net_vpn_ignored",
            )
        }

        /** Runs [block] on the network thread unless this registration has been dropped. */
        fun post(block: () -> Unit) {
            handler.post { if (watchLifecycle.isCurrent(token)) block() }
        }

        /** Schedules the one restart a network decision asks for, on [worker]. */
        fun requestRestart() {
            later {
                if (destroyed || active !== this || !watchLifecycle.isCurrent(token)) return@later
                when (state) {
                    State.STARTING -> return@later // Keep it pending; flush after set(ON).
                    State.OFF -> {
                        tracker.takePendingRestart()
                        return@later
                    }
                    else -> {
                        val pending = tracker.takePendingRestart() ?: return@later
                        if (state == State.BLOCKED) {
                            if (blockedPolicy.pausedFatal) return@later
                            pending.netId?.let { blockedPolicy.onNetworkSelected(it) }
                            cancelBlockedRetry()
                        }
                        restartSoon(full = false, reason = pending.reason)
                    }
                }
            }
        }

        var tick: Runnable? = null

        /** One delayed [NetworkChangeTracker.tick], e.g. for the validation timeout. */
        fun scheduleTick() {
            val runnable = tick ?: return
            handler.removeCallbacks(runnable)
            val delay = tracker.nextCheckInMs() ?: return
            handler.postDelayed(runnable, delay.coerceAtLeast(1L))
        }

        /**
         * Logs and acts on one tracker decision; called on the network thread.
         * [fromTick] suppresses the switch/address log a delayed decision
         * would otherwise repeat after the callback that first reported it.
         */
        fun onDecision(
            decision: NetworkChangeTracker.Decision,
            transport: String,
            n: Network?,
            fromTick: Boolean = false,
            linkUpdate: Boolean = false,
        ) {
            // A loss record is about the lost network; everything else is
            // about the selected one.
            val netId = when (decision.kind) {
                NetworkChangeTracker.Kind.LOST_ACTIVE,
                NetworkChangeTracker.Kind.LOST_OTHER -> n?.toString() ?: decision.snapshot.netId ?: ""

                else -> decision.snapshot.netId ?: n?.toString() ?: ""
            }
            // A promotion after a loss carries no callback transport; ask the
            // tracker for the newly selected network's transport.
            val chosenTransport = transport.ifEmpty { tracker.selectedTransport() }
            val selected = decision.snapshot
            val updateIpv6 = !fromTick && when (decision.kind) {
                NetworkChangeTracker.Kind.LOST_ACTIVE,
                NetworkChangeTracker.Kind.SEEDED,
                NetworkChangeTracker.Kind.SWITCHED,
                NetworkChangeTracker.Kind.ADDRESS_CHANGED -> true
                else -> linkUpdate && n?.toString() == selected.netId
            }
            val selectedLink = if (updateIpv6 && selected.known) {
                links.entries.firstOrNull { it.key.toString() == selected.netId }?.value
            } else null
            val hasIpv6 = hasGlobalIpv6(selectedLink)
            if (updateIpv6 && active === this && watchLifecycle.isCurrent(token)) {
                setCorePhysicalIpv6(hasIpv6)
            }
            if (!fromTick) {
                when (decision.kind) {
                    NetworkChangeTracker.Kind.SEEDED -> AppLog.i(
                        LogComponent.NETWORK,
                        LogEvents.NET_WATCH,
                        "physical network selected",
                        mapOf(
                            "op" to "select",
                            "api" to api,
                            "sdk_int" to sdkInt,
                            "net_id" to netId,
                            "ifname" to decision.snapshot.ifname,
                            "transport" to chosenTransport,
                        ),
                        result = "ok",
                    )

                    NetworkChangeTracker.Kind.SWITCHED -> AppLog.i(
                        LogComponent.NETWORK,
                        LogEvents.NET_ADAPTER_CHANGE,
                        "physical network switched",
                        mapOf(
                            "op" to "switch",
                            "change" to "switch",
                            "adapter" to chosenTransport,
                            "api" to api,
                            "sdk_int" to sdkInt,
                            "net_id" to netId,
                            "transport" to chosenTransport,
                            "validated" to decision.snapshot.validated,
                            "ifname" to decision.snapshot.ifname,
                            "physical_ipv6" to hasIpv6,
                        ),
                    )

                    NetworkChangeTracker.Kind.ADDRESS_CHANGED -> AppLog.i(
                        LogComponent.NETWORK,
                        LogEvents.NET_ADAPTER_CHANGE,
                        "physical address changed",
                        mapOf(
                            "op" to "address_change",
                            "change" to "address",
                            "adapter" to chosenTransport,
                            "api" to api,
                            "sdk_int" to sdkInt,
                            "net_id" to netId,
                            "transport" to chosenTransport,
                            "ifname" to decision.snapshot.ifname,
                            "physical_ipv6" to hasIpv6,
                        ),
                    )

                    NetworkChangeTracker.Kind.LOST_ACTIVE -> AppLog.i(
                        LogComponent.NETWORK,
                        LogEvents.NET_LOST,
                        "physical network lost",
                        mapOf(
                            "was_active" to true,
                            "api" to api,
                            "sdk_int" to sdkInt,
                            "net_id" to netId,
                        ),
                    )

                    NetworkChangeTracker.Kind.LOST_OTHER -> AppLog.d(
                        LogComponent.NETWORK,
                        LogEvents.NET_LOST,
                        "network lost",
                        mapOf(
                            "was_active" to false,
                            "api" to api,
                            "sdk_int" to sdkInt,
                            "net_id" to netId,
                        ),
                    )

                    NetworkChangeTracker.Kind.VALIDATED,
                    NetworkChangeTracker.Kind.SAME,
                    NetworkChangeTracker.Kind.IGNORED_VPN -> Unit
                }
            }
            if (decision.restart) {
                requestRestart()
            } else if (!fromTick) {
                when (decision.kind) {
                    NetworkChangeTracker.Kind.LOST_ACTIVE -> later {
                        if (!watchLifecycle.isCurrent(token)) return@later
                        cancelRestart()
                        if (state == State.BLOCKED) deferBlockedRetryNoPhysical()
                    }
                    NetworkChangeTracker.Kind.VALIDATED,
                    NetworkChangeTracker.Kind.SEEDED -> if (!decision.pendingRestart) {
                        later {
                            if (state != State.BLOCKED || !watchLifecycle.isCurrent(token)) return@later
                            val action = blockedPolicy.onBlockedNetworkEvent(
                                decision, SystemClock.elapsedRealtime(), tracker::claimBlockedRestart,
                            )
                            if (action.shouldRestart && action.restartReason != null) {
                                cancelBlockedRetry()
                                restartSoon(full = false, reason = action.restartReason)
                            } else if (action.shouldScheduleRetry && blockedRetry == null) {
                                scheduleBlockedRetry(workerSeq)
                            }
                        }
                    }
                    else -> Unit
                }
            }
            scheduleTick()
        }

        tick = Runnable {
            if (!watchLifecycle.isCurrent(token)) return@Runnable
            val decision = tracker.tick() ?: return@Runnable
            onDecision(decision, "", null, fromTick = true)
        }

        val callback = object : ConnectivityManager.NetworkCallback() {
            private var lastTransport: String? = null
            private var lastValidated: Boolean? = null
            private var lastMetered: Boolean? = null
            private var lastDns: String? = null

            private fun available(n: Network, caps: NetworkCapabilities) {
                val snapshot = describeNetwork(caps)
                val lp = links[n]
                onDecision(
                    tracker.onAvailable(
                        n.toString(), snapshot.validated, lp?.interfaceName.orEmpty(),
                        lp?.let { addressSignature(it) }.orEmpty(), snapshot.transport,
                    ),
                    snapshot.transport,
                    n,
                    linkUpdate = lp != null,
                )
            }

            override fun onAvailable(n: Network) {
                post {
                    val caps = capabilities[n]
                    if (caps != null) {
                        available(n, caps)
                    } else {
                        awaitingCaps.add(n)
                    }
                }
            }

            override fun onCapabilitiesChanged(n: Network, caps: NetworkCapabilities) {
                post { updateCapabilities(n, caps) }
            }

            private fun updateCapabilities(n: Network, caps: NetworkCapabilities) {
                val initial = awaitingCaps.remove(n)
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    capabilities.remove(n)
                    links.remove(n)
                    vpnIgnored("onCapabilitiesChanged", n)
                    return
                }
                val first = capabilities.put(n, caps) == null
                val snapshot = describeNetwork(caps)
                val metered = !snapshot.notMetered
                // RSSI and bandwidth change all the time; only transport, validation and metering matter.
                if (snapshot.transport != lastTransport || snapshot.validated != lastValidated || metered != lastMetered) {
                    lastTransport = snapshot.transport
                    lastValidated = snapshot.validated
                    lastMetered = metered
                    AppLog.i(
                        LogComponent.NETWORK,
                        LogEvents.NET_CAPABILITIES_CHANGE,
                        "network capabilities changed",
                        mapOf(
                            "net_id" to n.toString(),
                            "transport" to snapshot.transport,
                            "validated" to snapshot.validated,
                            "metered" to metered,
                            "has_internet" to snapshot.hasInternet,
                        ),
                        rateLimitKey = "net_caps",
                    )
                }
                if (initial) {
                    available(n, caps)
                } else {
                    val decision = tracker.onCapabilitiesChanged(n.toString(), snapshot.validated, snapshot.transport)
                    onDecision(decision, snapshot.transport, n)
                    if (first) links[n]?.let { updateLink(n, it, caps) }
                }
            }

            override fun onLost(n: Network) {
                post {
                    capabilities.remove(n)
                    links.remove(n)
                    awaitingCaps.remove(n)
                    onDecision(tracker.onLost(n.toString()), "", n)
                }
            }

            override fun onLinkPropertiesChanged(n: Network, linkProperties: LinkProperties) {
                post {
                    links[n] = linkProperties
                    val caps = capabilities[n] ?: return@post
                    updateLink(n, linkProperties, caps)
                }
            }

            private fun updateLink(n: Network, lp: LinkProperties, caps: NetworkCapabilities) {
                val dns = dnsServers(lp)
                val dnsSignature = dns.joinToString(",")
                if (dnsSignature != lastDns) {
                    lastDns = dnsSignature
                    logDnsChange(n, dns)
                }
                val snapshot = describeNetwork(caps)
                onDecision(
                    tracker.onLinkPropertiesChanged(
                        netId = n.toString(),
                        ifname = lp.interfaceName.orEmpty(),
                        addressSignature = addressSignature(lp),
                        validated = snapshot.validated,
                        transport = snapshot.transport,
                    ),
                    snapshot.transport,
                    n,
                    linkUpdate = true,
                )
            }
        }

        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .apply {
                if (Build.VERSION.SDK_INT >= 28) {
                    addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                }
            }
            .build()
        try {
            when {
                // The best-matching request follows the system's preferred
                // physical network, which is the one Xray should ride on.
                Build.VERSION.SDK_INT >= 31 ->
                    manager.registerBestMatchingNetworkCallback(request, callback, handler)
                // The Handler overload exists from API 26.
                Build.VERSION.SDK_INT >= 26 ->
                    manager.registerNetworkCallback(request, callback, handler)
                // API 24-25: system handler; each callback re-posts to ours.
                else -> manager.registerNetworkCallback(request, callback)
            }
            // Recorded only after the platform accepted the callback, so a
            // failure below (or a later retry) can never unregister twice.
            watchLifecycle.registered(callback, api)
            AppLog.i(
                LogComponent.NETWORK,
                LogEvents.NET_WATCH,
                "physical network watch registered",
                mapOf(
                    "op" to "register",
                    "api" to api,
                    "sdk_int" to sdkInt,
                    "net_id" to "",
                    "ifname" to "",
                ),
                result = "ok",
            )
        } catch (e: Exception) {
            // Too many callbacks registered system-wide; the tunnel works without it.
            val ended = watchLifecycle.end()
            clearNetworkCache?.invoke()
            clearNetworkCache = null
            netTracker = null
            netHandler = null
            netThread = null
            try {
                handler.removeCallbacksAndMessages(null)
            } catch (_: Exception) {
                // The thread is going away; queued callbacks die with it.
            }
            // If the platform did register before the failure, undo it now:
            // otherwise the callback and this HandlerThread would leak.
            val registered = ended?.callback as? ConnectivityManager.NetworkCallback
            if (registered != null) {
                try {
                    manager.unregisterNetworkCallback(registered)
                } catch (_: Exception) {
                    // Already gone; nothing else to do.
                }
            }
            try {
                thread.quitSafely()
            } catch (_: Exception) {
                // Already stopped.
            }
            AppLog.w(
                LogComponent.NETWORK,
                LogEvents.NET_WATCH,
                "physical network watch registration failed",
                mapOf("op" to "register", "api" to api, "sdk_int" to sdkInt),
                throwable = e,
                result = "error",
            )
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
                    val savedApps = Store.pendingOrConfirmedApps(this@TunnelService)
                    if (pkg !in savedApps) return@later
                    AppLog.i(
                        LogComponent.ROUTING,
                        LogEvents.ROUTING_PACKAGE_CHANGE,
                        "tracked app package event",
                        mapOf(
                            "package" to pkg,
                            "action" to if (removed) "removed" else "added",
                            "tun_active" to (tun != null),
                        ),
                    )
                    if (removed) {
                        Store.removeApp(this@TunnelService, pkg) { ok, _, _ ->
                            later {
                                if (tun != null && desiredUp.get()) {
                                    val seq = workerSeq
                                    cancelRestart()
                                    if (ok && Store.apps(this@TunnelService).isEmpty()) {
                                        stop(null, seq, logReason = TunnelLogRules.PACKAGE_REMOVED)
                                    } else {
                                        blockedPolicy.reset()
                                        start(seq, TunnelLogRules.PACKAGE_REMOVED)
                                    }
                                }
                            }
                        }
                    } else if (tun != null) {
                        cancelRestart()
                        blockedPolicy.reset()
                        start(workerSeq, TunnelLogRules.PACKAGE_ADDED)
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
            AppLog.w(
                LogComponent.ROUTING,
                LogEvents.ROUTING_PACKAGE_CHANGE,
                "package receiver registration failed",
                throwable = e,
            )
        }
    }

    /**
     * Unregisters the physical-network callback and stops `ashgate-net`.
     *
     * Idempotent: [NetworkWatchLifecycle.end] hands the callback back at most
     * once, so `stop()`, `onDestroy()` and the defensive call at the start of
     * `watch()` cannot unregister it twice or leave the thread running. Every
     * step is guarded: a failing receiver/manager/unregister call never
     * prevents the thread from being stopped.
     */
    private fun unwatch() {
        deferredForDoze = false
        deferredRestartReason = null
        try {
            idleReceiver?.let { unregisterReceiver(it) }
        } catch (_: Exception) {
            // Already unregistered.
        } finally {
            idleReceiver = null
        }
        try {
            installs?.let { unregisterReceiver(it) }
        } catch (e: Exception) {
            AppLog.w(
                LogComponent.ROUTING,
                LogEvents.ROUTING_PACKAGE_CHANGE,
                "package receiver unregistration failed",
                throwable = e,
            )
        } finally {
            installs = null
        }
        val ended = watchLifecycle.end()
        clearNetworkCache?.invoke()
        clearNetworkCache = null
        val tracker = netTracker
        netTracker = null
        val handler = netHandler
        netHandler = null
        val thread = netThread
        netThread = null
        try {
            try {
                handler?.removeCallbacksAndMessages(null)
            } catch (_: Exception) {
                // The thread is about to stop; queued callbacks die with it.
            }
            val snapshot = tracker?.snapshot()
            tracker?.reset()
            val callback = ended?.callback as? ConnectivityManager.NetworkCallback
            val api = ended?.api ?: "network_callback"
            if (callback != null) {
                val manager = try {
                    getSystemService(ConnectivityManager::class.java)
                } catch (_: Exception) {
                    null
                }
                if (manager == null) {
                    // The callback may still be registered: report intent vs
                    // fact honestly, then stop the thread anyway.
                    AppLog.w(
                        LogComponent.NETWORK,
                        LogEvents.NET_WATCH,
                        "physical network watch unregistration failed",
                        mapOf(
                            "op" to "unregister",
                            "api" to api,
                            "sdk_int" to Build.VERSION.SDK_INT,
                            "reason" to "no_connectivity_manager",
                        ),
                        result = "error",
                    )
                } else {
                    try {
                        manager.unregisterNetworkCallback(callback)
                        AppLog.i(
                            LogComponent.NETWORK,
                            LogEvents.NET_WATCH,
                            "physical network watch unregistered",
                            mapOf(
                                "op" to "unregister",
                                "api" to api,
                                "sdk_int" to Build.VERSION.SDK_INT,
                                "net_id" to (snapshot?.netId ?: ""),
                                "ifname" to (snapshot?.ifname ?: ""),
                            ),
                            result = "ok",
                        )
                    } catch (e: Exception) {
                        AppLog.w(
                            LogComponent.NETWORK,
                            LogEvents.NET_WATCH,
                            "physical network watch unregistration failed",
                            mapOf(
                                "op" to "unregister",
                                "api" to api,
                                "sdk_int" to Build.VERSION.SDK_INT,
                            ),
                            throwable = e,
                            result = "error",
                        )
                    }
                }
            }
        } catch (e: Exception) {
            // Cleanup must never take the service down with it.
            AppLog.w(
                LogComponent.NETWORK,
                LogEvents.NET_WATCH,
                "physical network watch cleanup failed",
                mapOf("op" to "unregister", "sdk_int" to Build.VERSION.SDK_INT),
                throwable = e,
                result = "error",
            )
        } finally {
            // The thread is stopped even when the manager or logging failed.
            try {
                thread?.quitSafely()
            } catch (_: Exception) {
                // Nothing else can be done; the process is ending or the
                // thread was never started.
            }
        }
    }

    /**
     * Replays a restart that [NetworkChangeTracker] recommended while the
     * tunnel was `STARTING` (and therefore could not restart yet). Runs on
     * [worker] right after the tunnel reaches `ON`.
     */
    private fun flushPendingNetworkRestart() {
        if (destroyed || active !== this || state != State.ON) return
        val pending = netTracker?.takePendingRestart() ?: return
        blockedPolicy.reset()
        restartSoon(full = false, reason = pending.reason)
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
                AppLog.e(
                    LogComponent.DIAG,
                    LogEvents.SYS_GEODATA_COPY,
                    "geodata copy failed",
                    mapOf("file" to name),
                    throwable = e,
                    result = "error",
                )
                throw IllegalStateException(getString(R.string.geodata_missing), e)
            }
            AppLog.i(
                LogComponent.DIAG,
                LogEvents.SYS_GEODATA_COPY,
                "geodata copied",
                mapOf("file" to name, "bytes" to File(dir, name).length()),
                durationMs = SystemClock.elapsedRealtime() - started,
                result = "ok",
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

    /**
     * Once per install, and only while Android still optimizes Ashgate's
     * battery: explain that the system may stop the tunnel in the background
     * and open the battery-optimization settings. No REQUEST_IGNORE_BATTERY_
     * OPTIMIZATIONS permission is declared and the direct request dialog is
     * never used, so this stays a hint, not a prompt.
     */
    private fun maybeShowBatteryHint() {
        val pm = getSystemService(PowerManager::class.java) ?: return
        val ignoring = try {
            pm.isIgnoringBatteryOptimizations(packageName)
        } catch (_: Exception) {
            return
        }
        if (ignoring) return
        val prefs = getSharedPreferences(BATTERY_PREFS, MODE_PRIVATE)
        if (prefs.getBoolean(BATTERY_HINT_SHOWN, false)) return
        val manager = getSystemService(NotificationManager::class.java)
        // Notifications are off (or POST_NOTIFICATIONS was refused): the hint
        // cannot be seen, so do not spend the one-time flag on it.
        if (!manager.areNotificationsEnabled()) return
        // The user may have blocked our channel alone while app notifications
        // stay enabled; an invisible hint must not burn the flag either.
        if (Build.VERSION.SDK_INT >= 26) {
            val channel = manager.getNotificationChannel(BATTERY_CHANNEL)
            if (channel != null && channel.importance == NotificationManager.IMPORTANCE_NONE) return
        }
        val open = PendingIntent.getActivity(
            this,
            NOTE_BATTERY,
            Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val notification = notificationBuilder(
            BATTERY_CHANNEL,
            R.string.channel_battery,
            NotificationManager.IMPORTANCE_DEFAULT,
        )
            .setSmallIcon(R.drawable.ic_stat)
            .setContentTitle(getString(R.string.battery_hint_title))
            .setContentText(getString(R.string.battery_hint_text))
            .setContentIntent(open)
            .setAutoCancel(true)
            .addAction(
                Notification.Action.Builder(null, getString(R.string.battery_hint_open), open).build(),
            )
            .build()
        try {
            manager.notify(NOTE_BATTERY, notification)
        } catch (e: Exception) {
            // Notification permission refused: do not burn the one-time flag.
            AppLog.w(
                LogComponent.DIAG,
                LogEvents.SYS_PRIVILEGE_DENIED,
                "battery hint notification failed",
                mapOf("permission" to "POST_NOTIFICATIONS"),
                throwable = e,
            )
            return
        }
        prefs.edit().putBoolean(BATTERY_HINT_SHOWN, true).apply()
        AppLog.i(
            LogComponent.DIAG,
            LogEvents.SYS_PERMISSION_REQUEST,
            "battery optimization hint shown",
            mapOf(
                "permission" to "IGNORE_BATTERY_OPTIMIZATIONS",
                "via" to "notification",
                "trigger" to "tunnel_on",
            ),
        )
    }

    private enum class NoteMode { STARTING, ON, BLOCKED }

    private fun foreground(mode: NoteMode, profileName: String? = null): Boolean = try {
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
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTE_TUNNEL, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        } else {
            startForeground(NOTE_TUNNEL, notification)
        }
        foregroundActive = true
        true
    } catch (e: Exception) {
        if (foregroundActive) {
            AppLog.w(
                LogComponent.SERVICE, LogEvents.SYS_PRIVILEGE_DENIED, "foreground notification update failed",
                throwable = e, rateLimitKey = "foreground_update",
            )
        } else {
            AppLog.e(
                LogComponent.SERVICE, LogEvents.SYS_PRIVILEGE_DENIED, "foreground promotion failed",
                throwable = e,
            )
        }
        false
    }
}
