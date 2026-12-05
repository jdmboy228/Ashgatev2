package io.ashgate.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Schema v1 redaction rules of [LogSanitizer]; these mirror
 * `ashgate-src/internal/logging/sanitize_test.go` and the markers the Go core
 * writes, so a record from either side reads alike.
 */
class LogSanitizerTest {
    private val uuid = "11111111-2222-4333-8444-555555555555"

    @Test
    fun masksProxyLinksCompletely() {
        val links = listOf(
            "vless://$uuid@server.example.com:8443" +
                "?type=xhttp&security=reality&pbk=PUBKEY&sid=ab12&spx=%2Ffoo" +
                "&sni=server.example.com#My%20Server",
            "vmess://eyJhZGQiOiJob3N0In0=",
            "trojan://password@server.example.com:443",
            "ss://YWVzLTI1Ni1nY206cGFzcw==@server.example.com:8388#ss",
            "ssr://c2VydmVyLmV4YW1wbGUuY29tOjgzODg6b3JpZ2luOmFlcy0yNTYtY2ZiOnBsYWluOmNHRnpjdw",
            "socks5://user:pass@server.example.com:1080",
            "hysteria2://password@server.example.com:443",
            "tuic://$uuid:password@server.example.com:443",
        )

        for (link in links) {
            val out = LogSanitizer.sanitizeText(link)
            assertEquals(link, LogSanitizer.REDACTED_PROXY_LINK, out)
            assertFalse(out.contains(uuid))
            assertFalse(out.contains("server.example.com"))
        }
    }

    @Test
    fun masksUrlCredentialsAndKeepsPrivateHostsReadable() {
        val public = LogSanitizer.sanitizeText("http://user:pass@203.0.113.10:8080/path")
        assertEquals("http://[REDACTED]@203.0.*.*:8080/path", public)
        assertFalse(public.contains("user"))
        assertFalse(public.contains("pass"))

        val private = LogSanitizer.sanitizeText("http://user:pass@192.168.1.10:8080/path")
        assertEquals("http://[REDACTED]@192.168.1.10:8080/path", private)
        assertFalse(private.contains("user"))
        assertFalse(private.contains("pass"))
    }

    @Test
    fun masksSubscriptionUrls() {
        assertEquals(
            "https://p***.example.com/[REDACTED_SUB_URL]",
            LogSanitizer.sanitizeText("https://panel.example.com/sub/AbCdEfGhIjKlMnOp"),
        )
        assertEquals(
            "https://p***.example.com/[REDACTED_SUB_URL]",
            LogSanitizer.sanitizeText("https://panel.example.com/subscription/MySecretToken"),
        )
        assertEquals(
            "https://p***.example.com/[REDACTED_SUB_URL]",
            LogSanitizer.sanitizeText("https://panel.example.com/clash/SecretClashToken"),
        )
        assertEquals(
            "https://p***.example.com/api/v1?token=[REDACTED]&x=1",
            LogSanitizer.sanitizeText("https://panel.example.com/api/v1?token=abc123&x=1"),
        )
        assertEquals(
            "https://p***.example.com/api?shortId=[REDACTED]",
            LogSanitizer.sanitizeText("https://panel.example.com/api?shortId=deadbeef"),
        )
        assertEquals(
            "https://e***.com/x?pbk=[REDACTED]",
            LogSanitizer.sanitizeText("https://example.com/x?pbk=PUBKEY"),
        )

        val leak = LogSanitizer.sanitizeText("fetch https://panel.example.com/sub/AbCdEfGhIjKlMnOp failed")
        assertFalse(leak.contains("AbCdEfGhIjKlMnOp"))
        assertFalse(leak.contains("panel.example.com"))
        assertTrue(leak.startsWith("fetch "))
        assertTrue(leak.endsWith(" failed"))
    }

    @Test
    fun keepsBenignUrlsReadable() {
        val url = "https://example.com/download/file.zip"
        assertEquals(url, LogSanitizer.sanitizeText(url))
    }

    @Test
    fun masksUuidsAndKeepsNumericIds() {
        assertEquals(LogSanitizer.REDACTED_UUID, LogSanitizer.sanitizeText(uuid))
        assertEquals(
            LogSanitizer.REDACTED_UUID,
            LogSanitizer.sanitizeText("0123456789abcdef0123456789abcdef"),
        )
        // A 32-digit decimal number is not a dashless UUID and must survive.
        val decimal = "12345678901234567890123456789012"
        assertEquals(decimal, LogSanitizer.sanitizeText(decimal))
        assertTrue(LogSanitizer.sanitizeText("id $uuid").contains(LogSanitizer.REDACTED_UUID))
    }

    @Test
    fun masksAuthAndTokenHeaders() {
        assertEquals(
            "Authorization: [REDACTED]",
            LogSanitizer.sanitizeText("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"),
        )
        assertEquals(
            "Bearer [REDACTED]",
            LogSanitizer.sanitizeText("Bearer abcdefghij12345"),
        )
        assertEquals(
            "Cookie: [REDACTED]",
            LogSanitizer.sanitizeText("Cookie: sessionid=abc123; theme=dark"),
        )
        assertEquals(
            "Set-Cookie: [REDACTED]",
            LogSanitizer.sanitizeText("Set-Cookie: sid=abc; Path=/"),
        )
        assertEquals(
            "X-Ashgate-Token: [REDACTED]",
            LogSanitizer.sanitizeText("X-Ashgate-Token: tok_123456"),
        )
        assertEquals(
            "dpapi:[REDACTED]",
            LogSanitizer.sanitizeText("dpapi:AQAAANCMnd8BFdERjHoAwE/Cl+sBAAAA"),
        )
    }

    @Test
    fun masksKeyValueAndJsonSecrets() {
        assertEquals("password=[REDACTED]", LogSanitizer.sanitizeText("password=hunter2"))
        assertEquals(
            """{"password":"[REDACTED]","port":8080}""",
            LogSanitizer.sanitizeText("""{"password":"hunter2","port":8080}"""),
        )
        assertEquals(
            "\"secret\":'[REDACTED]'",
            LogSanitizer.sanitizeText("\"secret\":'abc'"),
        )
        assertEquals(
            "'secret':'[REDACTED]'",
            LogSanitizer.sanitizeText("'secret':'abc'"),
        )
        assertEquals("pbk=[REDACTED]", LogSanitizer.sanitizeText("pbk=KEY"))
        assertEquals("sid=[REDACTED]", LogSanitizer.sanitizeText("sid=ab12"))
        assertEquals("spx=[REDACTED]", LogSanitizer.sanitizeText("spx=/x"))
    }

    @Test
    fun masksServerAddresses() {
        // Loopback, private ranges and the unspecified address stay readable.
        assertEquals("127.0.0.1:34010", LogSanitizer.maskHost("127.0.0.1:34010"))
        assertEquals("localhost", LogSanitizer.maskHost("localhost"))
        assertEquals("localhost:34010", LogSanitizer.maskHost("localhost:34010"))
        assertEquals("10.1.2.3:1080", LogSanitizer.maskHost("10.1.2.3:1080"))
        assertEquals("192.168.1.5", LogSanitizer.maskHost("192.168.1.5"))
        assertEquals("::1", LogSanitizer.maskHost("::1"))

        // Public addresses keep only a prefix.
        assertEquals("203.0.*.*:443", LogSanitizer.maskHost("203.0.113.10:443"))
        assertEquals("[2001:db8:*:*]:443", LogSanitizer.maskHost("[2001:db8:85a3::1]:443"))

        // Host names keep the first code point of the first label.
        assertEquals("v***.example.com:443", LogSanitizer.maskHost("vpn-node1.example.com:443"))
        assertEquals("m***.ru:443", LogSanitizer.maskHost("myvps.ru:443"))
        assertEquals("m***:443", LogSanitizer.maskHost("myhost:443"))

        // An already masked address is returned as-is.
        assertEquals("203.0.*.*:443", LogSanitizer.maskHost("203.0.*.*:443"))
        assertEquals("v***.example.com:443", LogSanitizer.maskHost("v***.example.com:443"))

        // maskServerAddr is the same rule as maskHost.
        assertEquals(LogSanitizer.maskHost("myvps.ru:443"), LogSanitizer.maskServerAddr("myvps.ru:443"))
        assertEquals("", LogSanitizer.maskHost(""))
    }

    @Test
    fun sanitizesContext() {
        val ctx = mapOf(
            "password" to "hunter2",
            "token" to "abc123",
            "api_key" to "k-123",
            "private_key" to "-----BEGIN PRIVATE KEY-----",
            "uuid" to uuid,
            "link" to "vless://$uuid@server.example.com:8443?pbk=PUBKEY",
            "sub_url" to "https://panel.example.com/sub/MySecretSubToken123",
            "username" to "alice",
            "pbk" to "PUBKEY",
            "sid" to "ab12",
            "sealed" to "DPAPIblob",
            "empty_secret" to "",
            "port" to 8443,
            "secure" to true,
            "profile_kind" to "vless",
            "rate_limit_key" to "connect",
            "bypass" to true,
            "key_count" to 3,
            "missing" to null,
            "server" to "vpn-node1.example.com:443",
            "host" to "203.0.113.10",
            "endpoint" to "10.1.2.3:1080",
            "sni" to "myvps.ru",
        )

        val out = LogSanitizer.sanitizeContext(ctx)

        assertEquals(LogSanitizer.REDACTED, out["password"])
        assertEquals(LogSanitizer.REDACTED, out["token"])
        assertEquals(LogSanitizer.REDACTED, out["api_key"])
        assertEquals(LogSanitizer.REDACTED, out["private_key"])
        assertEquals(LogSanitizer.REDACTED, out["uuid"])
        assertEquals(LogSanitizer.REDACTED, out["link"])
        assertEquals(LogSanitizer.REDACTED, out["sub_url"])
        assertEquals(LogSanitizer.REDACTED, out["username"])
        assertEquals(LogSanitizer.REDACTED, out["pbk"])
        assertEquals(LogSanitizer.REDACTED, out["sid"])
        assertEquals(LogSanitizer.REDACTED, out["sealed"])
        // An absent sensitive value stays an empty string.
        assertEquals("", out["empty_secret"])

        // Non-secret debugging fields survive unchanged.
        assertEquals(8443, out["port"])
        assertEquals(true, out["secure"])
        assertEquals("vless", out["profile_kind"])
        assertEquals("connect", out["rate_limit_key"])
        assertEquals(true, out["bypass"])
        assertEquals(3, out["key_count"])
        assertNull(out["missing"])

        // Address keys are masked, private addresses stay readable.
        assertEquals("v***.example.com:443", out["server"])
        assertEquals("203.0.*.*", out["host"])
        assertEquals("10.1.2.3:1080", out["endpoint"])
        assertEquals("m***.ru", out["sni"])
    }

    @Test
    fun sanitizesNestedContextValues() {
        val ctx = mapOf(
            "nested" to mapOf(
                "password" to "hunter2",
                "port" to 1,
                "server" to "203.0.113.10",
            ),
            "list" to listOf(
                mapOf("token" to "abc123"),
                mapOf("port" to 2),
            ),
        )

        val out = LogSanitizer.sanitizeContext(ctx)

        assertEquals(
            mapOf(
                "password" to LogSanitizer.REDACTED,
                "port" to 1,
                "server" to "203.0.*.*",
            ),
            out["nested"],
        )
        assertEquals(
            listOf(
                mapOf("token" to LogSanitizer.REDACTED),
                mapOf("port" to 2),
            ),
            out["list"],
        )
    }

    @Test
    fun masksThrowableMessageAndStack() {
        val error = IllegalStateException(
            "failed vless://$uuid@server.example.com:443?pbk=KEY#x password=hunter2",
        )

        val message = LogSanitizer.maskThrowableMessage(error)
        assertFalse(message.contains(uuid))
        assertFalse(message.contains("hunter2"))
        assertFalse(message.contains("KEY"))
        assertFalse(message.contains("server.example.com"))
        assertFalse(message.contains("IllegalStateException"))
        assertTrue(message.startsWith("failed "))

        val stack = LogSanitizer.maskThrowableStack(error)
        assertTrue(stack.contains("IllegalStateException"))
        assertFalse(stack.contains(uuid))
        assertFalse(stack.contains("hunter2"))
        assertFalse(stack.contains("server.example.com"))

        // A throwable without a message falls back to its class name.
        assertEquals(
            "java.lang.IllegalStateException",
            LogSanitizer.maskThrowableMessage(IllegalStateException()),
        )
    }
}
