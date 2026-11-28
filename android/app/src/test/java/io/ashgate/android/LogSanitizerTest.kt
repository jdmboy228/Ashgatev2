package io.ashgate.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LogSanitizerTest {
    private val uuid = "11111111-2222-4333-8444-555555555555"

    @Test
    fun masksVlessLinkCompletely() {
        val link = "vless://$uuid@server.example.com:8443" +
            "?type=xhttp&security=reality&pbk=PUBKEY&sid=ab12&spx=%2Ffoo" +
            "&sni=server.example.com#My%20Server"

        val out = LogSanitizer.sanitizeText(link)

        assertTrue(out.startsWith("vless://"))
        assertTrue(out.contains("se***.com"))
        assertTrue(out.contains("/***"))
        assertFalse(out.contains(uuid))
        assertFalse(out.contains("PUBKEY"))
        assertFalse(out.contains("ab12"))
        assertFalse(out.contains("server.example.com"))
    }

    @Test
    fun masksSocksAndHttpCredentials() {
        val socks = LogSanitizer.sanitizeText("connect socks5://alice:s3cr3t@proxy.example.org:1080 now")
        assertFalse(socks.contains("alice"))
        assertFalse(socks.contains("s3cr3t"))
        assertTrue(socks.contains("pr***.org:1080"))
        assertTrue(socks.contains("connect "))
        assertTrue(socks.endsWith(" now"))

        val http = LogSanitizer.sanitizeText("http://user:pass@192.168.1.10:8080/path")
        assertFalse(http.contains("user:pass"))
        assertEquals("http://192.168.***.10:8080/***", http)
    }

    @Test
    fun masksSubscriptionUrls() {
        val pathToken = LogSanitizer.sanitizeText("sub https://panel.example.com/sub/AbCdEfGhIjKlMnOp")
        assertFalse(pathToken.contains("AbCdEfGhIjKlMnOp"))
        assertFalse(pathToken.contains("panel.example.com"))
        assertTrue(pathToken.contains("pa***.com"))
        assertTrue(pathToken.endsWith("/***"))

        val queryToken = LogSanitizer.sanitizeText("https://panel.example.com/api/v1?token=abc123&x=1")
        assertFalse(queryToken.contains("abc123"))
        assertFalse(queryToken.contains("panel.example.com"))
        assertTrue(queryToken.contains("/***"))

        val shortId = LogSanitizer.sanitizeText("https://panel.example.com/api?shortId=deadbeef")
        assertFalse(shortId.contains("deadbeef"))
    }

    @Test
    fun keepsBenignUrlsReadable() {
        val url = "https://example.com/download/file.zip"
        assertEquals(url, LogSanitizer.sanitizeText(url))
    }

    @Test
    fun masksUuidsTokensAndPasswordsInText() {
        val text = "uuid=$uuid token=abc123 secret=hunter2 " +
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"

        val out = LogSanitizer.sanitizeText(text)

        assertFalse(out.contains(uuid))
        assertFalse(out.contains("abc123"))
        assertFalse(out.contains("hunter2"))
        assertFalse(out.contains("eyJhbGciOiJIUzI1NiJ9"))
        assertTrue(out.contains("token=***"))
        assertTrue(out.contains("secret=***"))
        assertTrue(out.contains("Authorization: ***"))
    }

    @Test
    fun masksQuotedJsonSecrets() {
        val out = LogSanitizer.sanitizeText("""{"password":"hunter2","pbk":"PUBKEY","port":8080}""")
        assertFalse(out.contains("hunter2"))
        assertFalse(out.contains("PUBKEY"))
        assertTrue(out.contains("\"password\":\"***\""))
        assertTrue(out.contains("\"pbk\":\"***\""))
        assertTrue(out.contains("\"port\":8080"))
    }

    @Test
    fun masksDashlessUuid() {
        val hex = "0123456789abcdef0123456789abcdef"
        val out = LogSanitizer.sanitizeText("uuid $hex")
        assertFalse(out.contains(hex))
        assertTrue(out.contains("***-uuid-***"))
    }

    @Test
    fun masksHostsPartially() {
        assertEquals("1.2.***.4", LogSanitizer.maskHost("1.2.3.4"))
        assertEquals("1.2.***.4:443", LogSanitizer.maskHost("1.2.3.4:443"))
        assertEquals("2001:***", LogSanitizer.maskHost("2001:db8:85a3::8a2e:370:7334"))
        assertEquals("[2001:***]:443", LogSanitizer.maskHost("[2001:db8::1]:443"))
        assertEquals("my***.com", LogSanitizer.maskHost("myserver.example.com"))
        assertEquals("my***.com:8443", LogSanitizer.maskHost("myserver.example.com:8443"))
        assertEquals("ex***.com", LogSanitizer.maskHost("example.com"))
        assertEquals("***.com", LogSanitizer.maskHost("ab.example.com"))
        assertEquals("***", LogSanitizer.maskHost("ab"))
        assertEquals("ab***", LogSanitizer.maskHost("abcd"))
        assertEquals("***", LogSanitizer.maskHost(""))
        assertEquals("1.2.***.4", LogSanitizer.maskHost("1.2.***.4"))
        assertEquals("my***.com:8443", LogSanitizer.maskHost("my***.com:8443"))
    }

    @Test
    fun sanitizesContext() {
        val ctx = mapOf(
            "password" to "hunter2",
            "tokenCount" to 7,
            "serverHost" to "myserver.example.com",
            "port" to 8443,
            "secure" to true,
            "profileKind" to "vless",
            "rateLimitKey" to "connect",
            "keyCount" to 3,
            "link" to "vless://$uuid@server.example.com:8443?pbk=PUBKEY",
            "message" to "hello",
            "missing" to null,
        )

        val out = LogSanitizer.sanitizeContext(ctx)

        assertEquals("***", out["password"])
        assertEquals("***", out["tokenCount"])
        assertEquals("my***.com", out["serverHost"])
        assertEquals(8443, out["port"])
        assertEquals(true, out["secure"])
        assertEquals("vless", out["profileKind"])
        assertEquals("connect", out["rateLimitKey"])
        assertEquals(3, out["keyCount"])
        assertEquals("***", out["link"])
        assertEquals("hello", out["message"])
        assertNull(out["missing"])
    }

    @Test
    fun masksThrowableMessageAndStack() {
        val error = IllegalStateException(
            "failed vless://$uuid@server.example.com:443?pbk=KEY#x password=hunter2"
        )

        val message = LogSanitizer.maskThrowableMessage(error)
        assertFalse(message.contains(uuid))
        assertFalse(message.contains("hunter2"))
        assertFalse(message.contains("KEY"))
        assertFalse(message.contains("server.example.com"))

        val stack = LogSanitizer.maskThrowableStack(error)
        assertTrue(stack.contains("IllegalStateException"))
        assertFalse(stack.contains(uuid))
        assertFalse(stack.contains("hunter2"))
        assertFalse(stack.contains("server.example.com"))
    }
}
