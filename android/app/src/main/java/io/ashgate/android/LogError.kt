package io.ashgate.android

import java.io.IOException
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.security.GeneralSecurityException
import java.util.IdentityHashMap
import java.util.concurrent.CancellationException
import java.util.concurrent.TimeoutException
import javax.net.ssl.SSLException

/**
 * Schema v1 error fields of one throwable: the sanitized message, the concrete
 * type, a stable machine code, the sanitized cause/suppressed chain and the
 * sanitized stack.
 *
 * Mirrors `describeError` / `errorChain` / `ClassifyResult` in
 * `ashgate-src/internal/logging/context.go`.
 *
 * Pure Kotlin: no `android.*` imports, so it runs in plain JVM tests.
 */
data class ErrorDetails(
    val err: String,
    val errType: String,
    val errCode: String?,
    val errChain: List<String>,
    val stack: String,
)

object LogError {
    private const val MAX_CODE_DEPTH = 16
    private const val MAX_CHAIN_DEPTH = 32

    /**
     * Describes [t] for a Schema v1 record.
     *
     * @param includeStack when false the stack is empty; crash handlers that
     *   already write a full stack trace can keep the record small.
     */
    fun describe(t: Throwable, includeStack: Boolean = true): ErrorDetails = ErrorDetails(
        err = LogSanitizer.maskThrowableMessage(t),
        errType = t.javaClass.name,
        errCode = errorCode(t),
        errChain = errorChain(t),
        stack = if (includeStack) LogSanitizer.maskThrowableStack(t) else "",
    )

    /**
     * Maps an error to the Schema v1 `result` value: `ok`, `cancelled`,
     * `timeout` or `error`.
     */
    fun classifyResult(t: Throwable?): String = when {
        t == null -> "ok"
        t is CancellationException || t is InterruptedException -> "cancelled"
        t is SocketTimeoutException || t is TimeoutException -> "timeout"
        else -> "error"
    }

    /**
     * Stable machine code for common error classes, checked along [t] and its
     * causes (up to 16 levels). Null when the error is not a known class.
     */
    fun errorCode(t: Throwable?): String? {
        var current = t
        var depth = 0
        while (current != null && depth < MAX_CODE_DEPTH) {
            val code = codeOf(current)
            if (code != null) return code
            current = current.cause
            depth++
        }
        return null
    }

    private fun codeOf(t: Throwable): String? = when {
        t is SocketTimeoutException -> "net:timeout"
        t is TimeoutException -> "net:timeout"
        t is UnknownHostException -> "net:dns"
        t is ConnectException -> "net:refused"
        t is NoRouteToHostException -> "net:unreachable"
        t is SSLException -> "net:tls"
        t is SocketException -> "net:socket"
        t is CancellationException -> "ctx:canceled"
        t is InterruptedException -> "ctx:canceled"
        t is OutOfMemoryError -> "sys:oom"
        t is SecurityException -> "sec:denied"
        t is GeneralSecurityException -> "sec:denied"
        t is IOException -> "io:error"
        else -> null
    }

    /**
     * Collects every throwable of the cause and suppressed tree in pre-order,
     * without duplicates, as sanitized messages. Identity tracking stops a
     * self-referencing cause from looping forever.
     */
    private fun errorChain(t: Throwable): List<String> {
        val out = ArrayList<String>(4)
        val seenText = HashSet<String>(4)
        val seen = IdentityHashMap<Throwable, Boolean>(4)

        fun walk(error: Throwable?, depth: Int) {
            if (error == null || depth > MAX_CHAIN_DEPTH || seen.containsKey(error)) return
            seen[error] = true
            val message = error.message
            val text = if (message == null || message.isBlank()) error.javaClass.name else message
            val sanitized = LogSanitizer.sanitizeText(text)
            if (seenText.add(sanitized)) {
                out.add(sanitized)
            }
            walk(error.cause, depth + 1)
            for (suppressed in error.suppressed) {
                walk(suppressed, depth + 1)
            }
        }

        walk(t, 0)
        return out
    }
}
