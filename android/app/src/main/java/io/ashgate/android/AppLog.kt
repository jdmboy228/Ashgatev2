package io.ashgate.android

import android.content.Context
import java.io.File
import java.util.UUID
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

/**
 * The single structured logger of the app.
 *
 * Callers hand a message, a category and a context map; [AppLog] sanitizes
 * them, formats one JSON line and offers it to a daemon writer thread. The
 * calling thread never touches the disk and never blocks: a full queue only
 * increments a dropped counter, which the writer reports once there is room.
 *
 * [init] must be called once before logging; calls made earlier are dropped.
 */
object AppLog {
    /** Stable id of this process run, 12 hex characters. */
    val sessionId: String = UUID.randomUUID().toString().replace("-", "").take(12)

    @Volatile
    var minLevel: LogLevel = LogLevel.INFO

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
    private val rateLimiter = LogRateLimiter()
    private val initLock = Any()

    @Volatile
    private var logStore: RotatingLogStore? = null

    /** Creates the store and starts the writer; safe to call more than once. */
    fun init(ctx: Context) {
        if (logStore != null) return
        synchronized(initLock) {
            if (logStore != null) return
            val app = ctx.applicationContext
            val store = RotatingLogStore(logsDir(app))
            logStore = store
            minLevel = LogSettings.getLevel(app)
            val thread = Thread(Runnable { writerLoop(store) }, WRITER_NAME)
            thread.isDaemon = true
            thread.start()
        }
    }

    /** Directory that holds the rotating log files. */
    fun logsDir(ctx: Context): File = File(ctx.applicationContext.filesDir, "logs")

    /** Generates a new connection id and makes it current. */
    fun newConnectionId(): String {
        val id = UUID.randomUUID().toString().replace("-", "").take(8)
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
            category = LogCategory.UI,
            message = "log level changed: " + previous.name + " -> " + level.name,
            ctx = mapOf("old" to previous.name, "new" to level.name),
            force = true,
        )
    }

    /**
     * Writes one critical record directly to disk after flushing queued records.
     * Intended only for uncaught crash handlers so the crash is never lost if
     * the async queue is full.
     */
    fun logSync(
        level: LogLevel,
        category: LogCategory,
        message: String,
        ctx: Map<String, Any?> = emptyMap(),
        throwable: Throwable? = null,
        connectionId: String? = currentConnectionId,
    ) {
        val store = logStore ?: return
        flushSync(500L)
        try {
            val record = LogRecord(
                ts = LogFormatter.formatTimestamp(System.currentTimeMillis()),
                level = level,
                category = category,
                thread = Thread.currentThread().name,
                sessionId = sessionId,
                connectionId = connectionId,
                message = LogSanitizer.sanitizeText(message),
                context = LogSanitizer.sanitizeContext(ctx),
                errorType = throwable?.javaClass?.name,
                errorMessage = throwable?.let { LogSanitizer.maskThrowableMessage(it) },
                errorStack = throwable?.let { LogSanitizer.maskThrowableStack(it) },
            )
            store.appendLine(LogFormatter.toJsonLine(record))
        } catch (_: Throwable) {
            // Never mask the original crash.
        }
    }

    fun log(
        level: LogLevel,
        category: LogCategory,
        message: String,
        ctx: Map<String, Any?> = emptyMap(),
        throwable: Throwable? = null,
        connectionId: String? = currentConnectionId,
        rateLimitKey: String? = null,
        force: Boolean = false,
    ) {
        if (!force && level.priority < minLevel.priority) return
        val store = logStore ?: return
        val decision = if (rateLimitKey != null) {
            rateLimiter.check(category.name + ":" + rateLimitKey)
        } else {
            null
        }
        if (decision != null && !decision.allowed) return
        try {
            val context = LinkedHashMap<String, Any?>(LogSanitizer.sanitizeContext(ctx))
            if (decision != null && decision.suppressedSinceLast > 0) {
                context["suppressed"] = decision.suppressedSinceLast
            }
            val record = LogRecord(
                ts = LogFormatter.formatTimestamp(System.currentTimeMillis()),
                level = level,
                category = category,
                thread = Thread.currentThread().name,
                sessionId = sessionId,
                connectionId = connectionId,
                message = LogSanitizer.sanitizeText(message),
                context = context,
                errorType = throwable?.javaClass?.name,
                errorMessage = throwable?.let { LogSanitizer.maskThrowableMessage(it) },
                errorStack = throwable?.let { LogSanitizer.maskThrowableStack(it) },
            )
            val line = LogFormatter.toJsonLine(record)
            submit(Runnable { store.appendLine(line) })
        } catch (_: RuntimeException) {
            // A logger that throws is worse than a lost record.
            dropped.incrementAndGet()
        }
    }

    fun v(
        category: LogCategory,
        message: String,
        ctx: Map<String, Any?> = emptyMap(),
        throwable: Throwable? = null,
        connectionId: String? = currentConnectionId,
        rateLimitKey: String? = null,
    ) {
        log(LogLevel.VERBOSE, category, message, ctx, throwable, connectionId, rateLimitKey)
    }

    fun d(
        category: LogCategory,
        message: String,
        ctx: Map<String, Any?> = emptyMap(),
        throwable: Throwable? = null,
        connectionId: String? = currentConnectionId,
        rateLimitKey: String? = null,
    ) {
        log(LogLevel.DEBUG, category, message, ctx, throwable, connectionId, rateLimitKey)
    }

    fun i(
        category: LogCategory,
        message: String,
        ctx: Map<String, Any?> = emptyMap(),
        throwable: Throwable? = null,
        connectionId: String? = currentConnectionId,
        rateLimitKey: String? = null,
    ) {
        log(LogLevel.INFO, category, message, ctx, throwable, connectionId, rateLimitKey)
    }

    fun w(
        category: LogCategory,
        message: String,
        ctx: Map<String, Any?> = emptyMap(),
        throwable: Throwable? = null,
        connectionId: String? = currentConnectionId,
        rateLimitKey: String? = null,
    ) {
        log(LogLevel.WARN, category, message, ctx, throwable, connectionId, rateLimitKey)
    }

    fun e(
        category: LogCategory,
        message: String,
        ctx: Map<String, Any?> = emptyMap(),
        throwable: Throwable? = null,
        connectionId: String? = currentConnectionId,
        rateLimitKey: String? = null,
    ) {
        log(LogLevel.ERROR, category, message, ctx, throwable, connectionId, rateLimitKey)
    }

    /** Entry point for lines produced by the Go core. */
    fun logFromCore(level: String, category: String, message: String, ctxJson: String?) {
        log(
            level = LogLevel.fromName(level) ?: LogLevel.INFO,
            category = LogCategory.fromName(category) ?: LogCategory.NET,
            message = message,
            ctx = LogFormatter.parseSimpleJsonObject(ctxJson),
        )
    }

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
        category: LogCategory? = null,
    ): List<LogRecord> {
        val store = logStore ?: return emptyList()
        flushSync(1000L)
        return store.readRecent(maxLines, minLevel, exactLevel, category)
    }

    /** Deletes all log files and starts a fresh file with a "cleared" record. */
    fun clearLogs() {
        val store = logStore ?: return
        flushSync(1000L)
        store.clear()
        val record = LogRecord(
            ts = LogFormatter.formatTimestamp(System.currentTimeMillis()),
            level = LogLevel.INFO,
            category = LogCategory.SYSTEM,
            thread = Thread.currentThread().name,
            sessionId = sessionId,
            message = "logs cleared",
        )
        try {
            store.appendLine(LogFormatter.toJsonLine(record))
        } catch (_: RuntimeException) {
            // Nothing useful to do.
        }
    }

    /** The initialized store, or null before [init]. */
    fun store(): RotatingLogStore? = logStore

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
        }
    }

    private fun reportDropped(store: RotatingLogStore) {
        val count = dropped.get()
        if (count == 0L) return
        if (!dropped.compareAndSet(count, 0L)) return
        val record = LogRecord(
            ts = LogFormatter.formatTimestamp(System.currentTimeMillis()),
            level = LogLevel.WARN,
            category = LogCategory.SYSTEM,
            thread = WRITER_NAME,
            sessionId = sessionId,
            message = "log queue overflow",
            context = mapOf("dropped" to count),
        )
        try {
            store.appendLine(LogFormatter.toJsonLine(record))
        } catch (_: RuntimeException) {
            // Nothing useful to do.
        }
    }
}
