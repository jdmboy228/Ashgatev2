package io.ashgate.android

import android.content.Context
import android.os.Process
import java.io.File
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * The single structured logger of the app, Schema v1.
 *
 * Callers hand a level, a [LogComponent], an event code and a message;
 * [AppLog] sanitizes them, formats one JSON line and offers it to a daemon
 * writer thread. The calling thread never touches the disk and never blocks: a
 * full queue only increments a dropped counter, which the writer reports once
 * there is room.
 *
 * [init] must be called once before logging; calls made earlier are dropped.
 */
object AppLog {
    /** Stable id of this process run, 12 lower-case hex characters. */
    val runId: String = newId()

    /**
     * Records below this level are dropped. The default is [LogLevel.DEBUG]:
     * while the app is in beta every detail is kept, in release builds too.
     */
    @Volatile
    var minLevel: LogLevel = LogLevel.DEBUG

    /** Connection currently being set up or used, stamped on every record. */
    @Volatile
    var currentConnectionId: String? = null

    /** Optional hook notified whenever [minLevel] changes (e.g. to update the Go core). */
    @Volatile
    var onLevelChanged: ((LogLevel) -> Unit)? = null

    private const val QUEUE_CAPACITY = 2048
    private const val WRITER_NAME = "ashgate-log-writer"

    private val queue = ArrayBlockingQueue<Runnable>(QUEUE_CAPACITY)
    private val dropped = AtomicLong(0)
    private val reportingRotate = AtomicBoolean(false)
    private val rateLimiter = LogRateLimiter()
    private val initLock = Any()

    /** Process id, fetched lazily so plain JVM tests never touch Android. */
    private val pid: Int by lazy {
        try {
            Process.myPid()
        } catch (_: Throwable) {
            0
        }
    }

    @Volatile
    private var logStore: RotatingLogStore? = null

    /** Creates the store and starts the writer; safe to call more than once. */
    fun init(ctx: Context) {
        if (logStore != null) return
        synchronized(initLock) {
            if (logStore != null) return
            val app = ctx.applicationContext
            val store = RotatingLogStore(logsDir(app), onRotate = ::onRotated)
            logStore = store
            minLevel = LogSettings.getLevel(app)
            val thread = Thread(Runnable { writerLoop(store) }, WRITER_NAME)
            thread.isDaemon = true
            thread.start()
        }
    }

    /** Directory that holds the rotating log files. */
    fun logsDir(ctx: Context): File = File(ctx.applicationContext.filesDir, "logs")

    /** Generates a new 12 hex id, used for run, operation and connection ids. */
    fun newId(): String = UUID.randomUUID().toString().replace("-", "").take(12)

    /** Generates a new connection id and makes it current. */
    fun newConnectionId(): String {
        val id = newId()
        currentConnectionId = id
        return id
    }

    fun clearConnectionId() {
        currentConnectionId = null
    }

    /** Stores the level and records the change in the log itself. */
    fun setMinLevel(ctx: Context, level: LogLevel) {
        val previous = LogSettings.setLevel(ctx.applicationContext, level)
        minLevel = level
        onLevelChanged?.invoke(level)
        log(
            level = LogLevel.INFO,
            component = LogComponent.DIAG,
            event = LogEvents.LOG_LEVEL_CHANGE,
            msg = "log level changed: " + previous.shortName + " -> " + level.shortName,
            fields = mapOf(
                "old" to previous.shortName,
                "new" to level.shortName,
                "target" to "",
            ),
            force = true,
        )
    }

    // -----------------------------------------------------------------------
    // Schema v1 API
    // -----------------------------------------------------------------------

    /**
     * Writes one record. The message and every field are sanitized; a
     * [throwable] contributes the `err`, `err_type`, `err_code`, `err_chain`
     * and `stack` fields unless they are passed explicitly.
     */
    fun log(
        level: LogLevel,
        component: LogComponent,
        event: String,
        msg: String,
        fields: Map<String, Any?> = emptyMap(),
        throwable: Throwable? = null,
        opId: String? = null,
        connId: String? = currentConnectionId,
        parentId: String? = null,
        durationMs: Long? = null,
        result: String? = null,
        errCode: String? = null,
        errType: String? = null,
        errChain: List<String>? = null,
        rateLimitKey: String? = null,
        force: Boolean = false,
        includeStack: Boolean = true,
    ) {
        val store = logStore ?: return
        val line = try {
            buildLine(
                level = level,
                component = component.wireName,
                event = event,
                msg = msg,
                fields = fields,
                throwable = throwable,
                opId = opId,
                connId = connId,
                parentId = parentId,
                durationMs = durationMs,
                result = result,
                errText = null,
                errType = errType,
                errCode = errCode,
                errChain = errChain,
                stack = null,
                rateLimitKey = rateLimitKey,
                force = force,
                includeStack = includeStack,
            )
        } catch (_: RuntimeException) {
            // A logger that throws is worse than a lost record.
            dropped.incrementAndGet()
            return
        }
        if (line == null) return
        submit(Runnable { store.appendLine(line, flush = false) })
    }

    fun d(
        component: LogComponent,
        event: String,
        msg: String,
        fields: Map<String, Any?> = emptyMap(),
        throwable: Throwable? = null,
        opId: String? = null,
        connId: String? = currentConnectionId,
        parentId: String? = null,
        durationMs: Long? = null,
        result: String? = null,
        rateLimitKey: String? = null,
    ) {
        log(
            level = LogLevel.DEBUG,
            component = component,
            event = event,
            msg = msg,
            fields = fields,
            throwable = throwable,
            opId = opId,
            connId = connId,
            parentId = parentId,
            durationMs = durationMs,
            result = result,
            rateLimitKey = rateLimitKey,
        )
    }

    fun i(
        component: LogComponent,
        event: String,
        msg: String,
        fields: Map<String, Any?> = emptyMap(),
        throwable: Throwable? = null,
        opId: String? = null,
        connId: String? = currentConnectionId,
        parentId: String? = null,
        durationMs: Long? = null,
        result: String? = null,
        rateLimitKey: String? = null,
    ) {
        log(
            level = LogLevel.INFO,
            component = component,
            event = event,
            msg = msg,
            fields = fields,
            throwable = throwable,
            opId = opId,
            connId = connId,
            parentId = parentId,
            durationMs = durationMs,
            result = result,
            rateLimitKey = rateLimitKey,
        )
    }

    fun w(
        component: LogComponent,
        event: String,
        msg: String,
        fields: Map<String, Any?> = emptyMap(),
        throwable: Throwable? = null,
        opId: String? = null,
        connId: String? = currentConnectionId,
        parentId: String? = null,
        durationMs: Long? = null,
        result: String? = null,
        rateLimitKey: String? = null,
    ) {
        log(
            level = LogLevel.WARN,
            component = component,
            event = event,
            msg = msg,
            fields = fields,
            throwable = throwable,
            opId = opId,
            connId = connId,
            parentId = parentId,
            durationMs = durationMs,
            result = result,
            rateLimitKey = rateLimitKey,
        )
    }

    fun e(
        component: LogComponent,
        event: String,
        msg: String,
        fields: Map<String, Any?> = emptyMap(),
        throwable: Throwable? = null,
        opId: String? = null,
        connId: String? = currentConnectionId,
        parentId: String? = null,
        durationMs: Long? = null,
        result: String? = null,
        rateLimitKey: String? = null,
    ) {
        log(
            level = LogLevel.ERROR,
            component = component,
            event = event,
            msg = msg,
            fields = fields,
            throwable = throwable,
            opId = opId,
            connId = connId,
            parentId = parentId,
            durationMs = durationMs,
            result = result,
            rateLimitKey = rateLimitKey,
        )
    }

    /**
     * Writes one critical record directly to disk after flushing queued
     * records. Intended only for uncaught crash handlers so the crash is never
     * lost if the async queue is full.
     */
    fun logSync(
        level: LogLevel,
        component: LogComponent,
        event: String,
        msg: String,
        fields: Map<String, Any?> = emptyMap(),
        throwable: Throwable? = null,
        opId: String? = null,
        connId: String? = currentConnectionId,
        parentId: String? = null,
    ) {
        val store = logStore ?: return
        flushSync(500L)
        try {
            val line = buildLine(
                level = level,
                component = component.wireName,
                event = event,
                msg = msg,
                fields = fields,
                throwable = throwable,
                opId = opId,
                connId = connId,
                parentId = parentId,
                durationMs = null,
                result = null,
                errText = null,
                errType = null,
                errCode = null,
                errChain = null,
                stack = null,
                rateLimitKey = null,
                force = true,
                includeStack = true,
            ) ?: return
            store.appendLine(line)
        } catch (_: Throwable) {
            // Never mask the original crash.
        }
    }

    /**
     * Entry point for events produced by the Go core: [level] is a Schema v1
     * level name, [component] a component wire name and [event] an event code.
     * Recognised Schema v1 keys are lifted out of [ctxJson]; the rest become
     * record fields.
     */
    fun logFromCore(
        level: String,
        component: String,
        event: String,
        message: String,
        ctxJson: String?,
    ) {
        val store = logStore ?: return
        val incoming = LogLevel.fromName(level) ?: LogLevel.INFO
        if (incoming.priority < minLevel.priority) return
        // submit still checks offer in case another producer fills the queue.
        if (queue.remainingCapacity() == 0) {
            dropped.incrementAndGet()
            return
        }
        val extra = LinkedHashMap<String, Any?>(LogFormatter.parseSimpleJsonObject(ctxJson))
        val opId = (extra.remove("op_id") as? String)?.takeIf { it.isNotEmpty() }
        // The core writes conn_id on every event, empty once its session is
        // gone. An explicit key is authoritative: an empty one must not be
        // replaced by the next session's id. Only an old core without the key
        // falls back to the current connection.
        val connIdPresent = extra.containsKey("conn_id")
        val explicitConnId = extra.remove("conn_id") as? String
        val connId = ConnIdDecision.resolve(connIdPresent, explicitConnId, currentConnectionId)
        val parentId = (extra.remove("parent_id") as? String)?.takeIf { it.isNotEmpty() }
        val durationMs = removeLong(extra, "duration_ms")
        val result = (extra.remove("result") as? String)?.takeIf { it.isNotEmpty() }
        val errText = (extra.remove("err") as? String)?.takeIf { it.isNotEmpty() }
        val errType = (extra.remove("err_type") as? String)?.takeIf { it.isNotEmpty() }
        val errCode = (extra.remove("err_code") as? String)?.takeIf { it.isNotEmpty() }
        val errChain = removeStringList(extra, "err_chain")
        val stack = (extra.remove("stack") as? String)?.takeIf { it.isNotEmpty() }
        val wire = LogComponent.fromName(component)?.wireName
            ?: component.trim().lowercase(Locale.ROOT).ifEmpty { LogComponent.APP.wireName }
        val line = try {
            buildLine(
                level = incoming,
                component = wire,
                event = event.trim().ifEmpty { LogEvents.LOG_MESSAGE },
                msg = message,
                fields = extra,
                throwable = null,
                opId = opId,
                connId = connId,
                parentId = parentId,
                durationMs = durationMs,
                result = result,
                errText = errText,
                errType = errType,
                errCode = errCode,
                errChain = errChain,
                stack = stack,
                rateLimitKey = null,
                force = false,
                includeStack = true,
            )
        } catch (_: RuntimeException) {
            dropped.incrementAndGet()
            return
        }
        if (line == null) return
        submit(Runnable { store.appendLine(line, flush = false) })
    }

    // -----------------------------------------------------------------------
    // Operations (correlation and duration)
    // -----------------------------------------------------------------------

    /**
     * One timed operation, modelled after `logging.Op` in the Go core.
     *
     * [startOp] writes `<eventBase>.start`; [end] writes `<eventBase>.end` at
     * most once with `duration_ms` and `result`. [subOp] nests an operation
     * under this one: the parent id links the two records.
     */
    class LogOp internal constructor(
        val component: LogComponent,
        val event: String,
        val message: String,
        val id: String,
        private val startNanos: Long,
        private val startLevel: LogLevel,
        private val parentId: String?,
        private val connId: String?,
    ) {
        private val ended = AtomicBoolean(false)

        /** Starts a nested operation whose `parent_id` is this operation. */
        fun subOp(
            eventBase: String,
            msg: String,
            component: LogComponent = this.component,
            level: LogLevel = LogLevel.INFO,
            fields: Map<String, Any?> = emptyMap(),
        ): LogOp = AppLog.startOp(
            component = component,
            eventBase = eventBase,
            msg = msg,
            level = level,
            fields = fields,
            parentId = id,
            connId = connId,
        )

        /**
         * Finishes the operation. By default the level follows the result:
         * [startLevel] for `ok`, WARN for `cancelled`/`timeout`, ERROR
         * otherwise. Callers may override it (for example, a failed probe
         * that is only retried is a WARN, not an ERROR) and may suppress the
         * Java stack while keeping the error fields.
         */
        fun end(
            throwable: Throwable? = null,
            result: String? = null,
            fields: Map<String, Any?> = emptyMap(),
            level: LogLevel? = null,
            includeStack: Boolean = true,
            rateLimitKey: String? = null,
        ) {
            if (!ended.compareAndSet(false, true)) return
            val durationMs = maxOf(0L, (System.nanoTime() - startNanos) / 1_000_000L)
            val resolvedResult = result ?: LogError.classifyResult(throwable)
            val resolvedLevel = level ?: when (resolvedResult) {
                "ok" -> startLevel
                "cancelled", "timeout" -> LogLevel.WARN
                else -> LogLevel.ERROR
            }
            AppLog.log(
                level = resolvedLevel,
                component = component,
                event = event + ".end",
                msg = message,
                fields = fields,
                throwable = throwable,
                opId = id,
                connId = connId,
                parentId = parentId,
                durationMs = durationMs,
                result = resolvedResult,
                includeStack = includeStack,
                rateLimitKey = rateLimitKey,
            )
        }
    }

    /**
     * Starts a timed operation and emits `<eventBase>.start` at [level].
     *
     * @param opId an existing 12 hex id to reuse; a fresh one is generated
     *   when null.
     */
    fun startOp(
        component: LogComponent,
        eventBase: String,
        msg: String,
        level: LogLevel = LogLevel.INFO,
        fields: Map<String, Any?> = emptyMap(),
        parentId: String? = null,
        connId: String? = currentConnectionId,
        opId: String? = null,
        rateLimitKey: String? = null,
    ): LogOp {
        val id = opId?.takeIf { it.isNotEmpty() } ?: newId()
        val op = LogOp(component, eventBase, msg, id, System.nanoTime(), level, parentId, connId)
        log(
            level = level,
            component = component,
            event = eventBase + ".start",
            msg = msg,
            fields = fields,
            opId = id,
            connId = connId,
            parentId = parentId,
            rateLimitKey = rateLimitKey,
        )
        return op
    }

    // -----------------------------------------------------------------------
    // Reading, flushing and maintenance
    // -----------------------------------------------------------------------

    /**
     * Queues a barrier and waits up to [timeoutMs] until the writer has
     * consumed everything queued before it. Used before reading logs and on
     * the way to the crash handler.
     */
    fun flushSync(timeoutMs: Long = 1500L) {
        if (logStore == null) return
        val latch = CountDownLatch(1)
        val barrier = Runnable { latch.countDown() }
        val deadline = System.currentTimeMillis() + timeoutMs
        var queued = queue.offer(barrier)
        if (!queued && timeoutMs > 0) {
            queued = try {
                queue.offer(barrier, timeoutMs, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                false
            }
        }
        if (!queued) return
        val remaining = deadline - System.currentTimeMillis()
        if (remaining <= 0) return
        try {
            latch.await(remaining, TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }

    /** Reads the newest records, flushing the queue first. */
    fun readRecent(
        maxLines: Int = 500,
        minLevel: LogLevel? = null,
        exactLevel: LogLevel? = null,
        component: String? = null,
        isCancelled: () -> Boolean = { false },
    ): List<LogRecord> {
        val store = logStore ?: return emptyList()
        if (isCancelled()) return emptyList()
        flushSync(1000L)
        return store.readRecent(maxLines, minLevel, exactLevel, component, isCancelled)
    }

    /** Deletes all log files and starts a fresh file with a `log.clear.end` record. */
    fun clearLogs(opId: String? = null) {
        val store = logStore ?: return
        flushSync(1000L)
        store.clear()
        val now = System.currentTimeMillis()
        val record = LogRecord(
            ts = LogFormatter.formatTimestamp(now),
            tsLocal = LogFormatter.formatLocalTimestamp(now),
            level = LogLevel.INFO,
            event = LogEvents.LOG_CLEAR_END,
            component = LogComponent.DIAG.wireName,
            msg = "logs cleared",
            runId = runId,
            pid = pid,
            opId = opId,
            result = "ok",
            thread = Thread.currentThread().name,
        )
        try {
            store.appendLine(LogFormatter.toJsonLine(record))
        } catch (_: RuntimeException) {
            // Nothing useful to do.
        }
    }

    /** The initialized store, or null before [init]. */
    fun store(): RotatingLogStore? = logStore

    // -----------------------------------------------------------------------
    // Internals
    // -----------------------------------------------------------------------

    private fun buildLine(
        level: LogLevel,
        component: String,
        event: String,
        msg: String,
        fields: Map<String, Any?>,
        throwable: Throwable?,
        opId: String?,
        connId: String?,
        parentId: String?,
        durationMs: Long?,
        result: String?,
        errText: String?,
        errType: String?,
        errCode: String?,
        errChain: List<String>?,
        stack: String?,
        rateLimitKey: String?,
        force: Boolean,
        includeStack: Boolean,
    ): String? {
        if (!force && level.priority < minLevel.priority) return null
        val decision = if (rateLimitKey != null) {
            rateLimiter.check(component + ":" + rateLimitKey)
        } else {
            null
        }
        if (decision != null && !decision.allowed) return null
        val extra = LinkedHashMap<String, Any?>(fields)
        if (decision != null && decision.suppressedSinceLast > 0) {
            extra["suppressed"] = decision.suppressedSinceLast
        }
        val details = throwable?.let { LogError.describe(it, includeStack) }
        val now = System.currentTimeMillis()
        val record = LogRecord(
            ts = LogFormatter.formatTimestamp(now),
            tsLocal = LogFormatter.formatLocalTimestamp(now),
            level = level,
            event = event,
            component = component,
            msg = LogSanitizer.sanitizeText(msg),
            runId = runId,
            pid = pid,
            opId = opId,
            connId = connId,
            parentId = parentId,
            thread = Thread.currentThread().name,
            durationMs = durationMs,
            result = result,
            err = errText?.let { LogSanitizer.sanitizeText(it) } ?: details?.err?.takeIf { it.isNotEmpty() },
            errType = errType ?: details?.errType,
            errCode = errCode ?: details?.errCode,
            errChain = errChain?.map { LogSanitizer.sanitizeText(it) }
                ?: details?.errChain?.takeIf { it.isNotEmpty() },
            stack = stack?.let { LogSanitizer.sanitizeText(it) } ?: details?.stack?.takeIf { it.isNotEmpty() },
            fields = LogSanitizer.sanitizeContext(extra),
        )
        return LogFormatter.toJsonLine(record)
    }

    /** Removes a numeric key from [map]; accepts JSON numbers and numeric strings. */
    private fun removeLong(map: MutableMap<String, Any?>, key: String): Long? =
        when (val value = map.remove(key)) {
            is Number -> value.toLong()
            is String -> value.toLongOrNull()
            else -> null
        }

    /** Removes a string-array key from [map]; accepts arrays and single strings. */
    private fun removeStringList(map: MutableMap<String, Any?>, key: String): List<String>? =
        when (val value = map.remove(key)) {
            is List<*> -> value.mapNotNull { it as? String }.takeIf { it.isNotEmpty() }
            is String -> if (value.isEmpty()) null else listOf(value)
            else -> null
        }

    /** Writer-thread callback: records a successful rotation of the active file. */
    private fun onRotated(file: String, sizeBytes: Long, archive: String) {
        if (!reportingRotate.compareAndSet(false, true)) return
        try {
            val store = logStore ?: return
            val now = System.currentTimeMillis()
            val record = LogRecord(
                ts = LogFormatter.formatTimestamp(now),
                tsLocal = LogFormatter.formatLocalTimestamp(now),
                level = LogLevel.INFO,
                event = LogEvents.LOG_ROTATE,
                component = LogComponent.DIAG.wireName,
                msg = "log file rotated",
                runId = runId,
                pid = pid,
                thread = WRITER_NAME,
                fields = mapOf(
                    "file" to file,
                    "size_bytes" to sizeBytes,
                    "archive" to archive,
                ),
            )
            store.appendLine(LogFormatter.toJsonLine(record))
        } catch (_: RuntimeException) {
            // Nothing useful to do.
        } finally {
            reportingRotate.set(false)
        }
    }

    private fun submit(task: Runnable) {
        if (!queue.offer(task)) dropped.incrementAndGet()
    }

    private fun writerLoop(store: RotatingLogStore) {
        while (true) {
            val task = try {
                queue.take()
            } catch (_: InterruptedException) {
                return
            }
            reportDropped(store)
            try {
                task.run()
            } catch (_: RuntimeException) {
                // One bad record must not stop the writer.
            }
            if (queue.isEmpty()) {
                store.flush()
            }
        }
    }

    private fun reportDropped(store: RotatingLogStore) {
        val count = dropped.get()
        if (count == 0L) return
        if (!dropped.compareAndSet(count, 0L)) return
        val now = System.currentTimeMillis()
        val record = LogRecord(
            ts = LogFormatter.formatTimestamp(now),
            tsLocal = LogFormatter.formatLocalTimestamp(now),
            level = LogLevel.WARN,
            event = LogEvents.LOG_BUFFER_DROPPED,
            component = LogComponent.DIAG.wireName,
            msg = "log queue overflow",
            runId = runId,
            pid = pid,
            thread = WRITER_NAME,
            fields = mapOf("dropped_count" to count),
        )
        try {
            store.appendLine(LogFormatter.toJsonLine(record))
        } catch (_: RuntimeException) {
            // Nothing useful to do.
        }
    }
}
