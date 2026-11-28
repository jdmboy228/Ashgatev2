package io.ashgate.android

import java.io.IOException
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.util.concurrent.CancellationException
import java.util.concurrent.TimeoutException
import javax.net.ssl.SSLException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Schema v1 error fields: [LogError.classifyResult], [LogError.errorCode] and
 * [LogError.describe]; mirrors `ClassifyResult`, `errorCode` and
 * `describeError` in `ashgate-src/internal/logging/context.go`.
 */
class LogErrorTest {
    private val uuid = "11111111-2222-4333-8444-555555555555"

    @Test
    fun classifiesResults() {
        assertEquals("ok", LogError.classifyResult(null))
        assertEquals("cancelled", LogError.classifyResult(CancellationException("stop")))
        assertEquals("cancelled", LogError.classifyResult(InterruptedException("stop")))
        assertEquals("timeout", LogError.classifyResult(SocketTimeoutException("slow")))
        assertEquals("timeout", LogError.classifyResult(TimeoutException("slow")))
        assertEquals("error", LogError.classifyResult(IllegalStateException("bad")))
        assertEquals("error", LogError.classifyResult(IOException("io")))
    }

    @Test
    fun mapsErrorClassesToStableCodes() {
        assertEquals("net:timeout", LogError.errorCode(SocketTimeoutException("t")))
        assertEquals("net:timeout", LogError.errorCode(TimeoutException("t")))
        assertEquals("net:dns", LogError.errorCode(UnknownHostException("host")))
        assertEquals("net:refused", LogError.errorCode(ConnectException("refused")))
        assertEquals("net:unreachable", LogError.errorCode(NoRouteToHostException("no route")))
        assertEquals("net:tls", LogError.errorCode(SSLException("tls")))
        assertEquals("net:socket", LogError.errorCode(SocketException("socket")))
        assertEquals("ctx:canceled", LogError.errorCode(CancellationException("stop")))
        assertEquals("ctx:canceled", LogError.errorCode(InterruptedException("stop")))
        assertEquals("sys:oom", LogError.errorCode(OutOfMemoryError("oom")))
        assertEquals("sec:denied", LogError.errorCode(SecurityException("denied")))
        assertEquals("io:error", LogError.errorCode(IOException("io")))
        assertNull(LogError.errorCode(IllegalArgumentException("unknown")))
        assertNull(LogError.errorCode(null))

        // The cause chain is walked until a known class is found.
        assertEquals(
            "net:timeout",
            LogError.errorCode(RuntimeException(SocketTimeoutException("slow"))),
        )
    }

    @Test
    fun describeCollectsSanitizedErrorChain() {
        val suppressed = IllegalStateException("secondary problem")
        val inner = IOException("inner password=hunter2")
        val outer = RuntimeException(
            "outer vless://$uuid@secret.example.com:443?pbk=SECRETKEY&sid=deadbeef",
            inner,
        )
        outer.addSuppressed(suppressed)

        val details = LogError.describe(outer)

        assertEquals("java.lang.RuntimeException", details.errType)
        assertEquals("io:error", details.errCode)

        // Secrets never reach the message, the chain or the stack.
        assertFalse(details.err.contains(uuid))
        assertFalse(details.err.contains("SECRETKEY"))
        assertFalse(details.err.contains("deadbeef"))
        assertFalse(details.err.contains("secret.example.com"))
        assertTrue(details.err.contains("outer"))

        // The chain runs from the outer error to its cause, then suppressed.
        assertEquals(3, details.errChain.size)
        assertTrue(details.errChain[0].contains("outer"))
        assertFalse(details.errChain[0].contains("secret.example.com"))
        assertTrue(details.errChain[1].contains("inner"))
        assertTrue(details.errChain[1].contains("password=[REDACTED]"))
        assertTrue(details.errChain[2].contains("secondary"))
        assertFalse(details.errChain.any { it.contains("hunter2") })
        assertFalse(details.errChain.any { it.contains("SECRETKEY") })

        assertTrue(details.stack.contains("RuntimeException"))
        assertFalse(details.stack.contains("hunter2"))
        assertFalse(details.stack.contains(uuid))
        assertFalse(details.stack.contains("secret.example.com"))
    }

    @Test
    fun describeDeduplicatesRepeatedMessages() {
        val outer = RuntimeException("same", IllegalStateException("same"))

        val details = LogError.describe(outer)

        assertEquals(listOf("same"), details.errChain)
    }

    @Test
    fun describeCanSkipTheStack() {
        val details = LogError.describe(RuntimeException("boom"), includeStack = false)

        assertEquals("", details.stack)
        assertEquals("java.lang.RuntimeException", details.errType)
        assertEquals("boom", details.err)
    }
}
