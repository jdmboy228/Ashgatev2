package io.ashgate.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

// Fake servers only: documentation addresses and made-up ids.
class VlessIntentTest {
    private val actionView = "android.intent.action.VIEW"
    private val uuid = "11111111-2222-4333-8444-555555555555"
    private val pbk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

    @Test
    fun extractsValidVlessLink() {
        val link = "vless://$uuid@server.example:8443?type=xhttp&security=reality&pbk=$pbk&sid=ab12#Sweden"
        assertEquals(link, VlessIntent.extractLink(actionView, "  $link\n"))
    }

    @Test
    fun extractsUppercaseVlessScheme() {
        val link = "VLESS://$uuid@server.example:443?type=xhttp&security=tls#Test"
        assertEquals(link, VlessIntent.extractLink(actionView, link))
        assertEquals("VlEsS://$uuid@server.example:443", VlessIntent.extractLink(actionView, "VlEsS://$uuid@server.example:443"))
    }

    @Test
    fun rejectsNonViewAction() {
        val link = "vless://$uuid@server.example:8443?type=xhttp"
        assertNull(VlessIntent.extractLink("android.intent.action.MAIN", link))
        assertNull(VlessIntent.extractLink("android.intent.action.SEND", link))
        assertNull(VlessIntent.extractLink(null, link))
        assertNull(VlessIntent.extractLink("", link))
    }

    @Test
    fun rejectsNonVlessSchemes() {
        assertNull(VlessIntent.extractLink(actionView, "https://panel.example/sub/token"))
        assertNull(VlessIntent.extractLink(actionView, "http://panel.example/sub/token"))
        assertNull(VlessIntent.extractLink(actionView, "socks5://1.2.3.4:1080"))
        assertNull(VlessIntent.extractLink(actionView, "not-a-link"))
    }

    @Test
    fun rejectsNullOrBlankData() {
        assertNull(VlessIntent.extractLink(actionView, null))
        assertNull(VlessIntent.extractLink(actionView, ""))
        assertNull(VlessIntent.extractLink(actionView, "   \t\n "))
    }

    @Test
    fun displayHostStripsSecretsAndHandlesAddressVariants() {
        val domainWithPort = "vless://$uuid@server.example:8443/path?type=xhttp&security=reality&pbk=$pbk&sid=ab12#MyServer"
        val host1 = VlessIntent.displayHost(domainWithPort)
        assertEquals("server.example:8443", host1)
        assertFalse(host1.contains(uuid))
        assertFalse(host1.contains(pbk))
        assertFalse(host1.contains("ab12"))
        assertFalse(host1.contains("MyServer"))

        assertEquals(
            "server.example",
            VlessIntent.displayHost("VLESS://$uuid@server.example?type=xhttp&pbk=$pbk#Name"),
        )
        assertEquals(
            "203.0.113.10:443",
            VlessIntent.displayHost("vless://$uuid@203.0.113.10:443?type=xhttp&sid=ab12"),
        )
        assertEquals(
            "203.0.113.10",
            VlessIntent.displayHost("vless://$uuid@203.0.113.10?type=xhttp"),
        )
        assertEquals(
            "[2001:db8::1]:8443",
            VlessIntent.displayHost("vless://$uuid@[2001:db8::1]:8443?type=xhttp&pbk=$pbk#v6"),
        )
        assertEquals(
            "[2001:db8::1]",
            VlessIntent.displayHost("vless://$uuid@[2001:db8::1]?type=xhttp#v6"),
        )
    }

    @Test
    fun displayHostNeverExposesMalformedBareUserinfo() {
        assertEquals("", VlessIntent.displayHost("vless://$uuid"))
        assertEquals("", VlessIntent.displayHost("vless://$uuid@"))
        assertEquals("", VlessIntent.displayHost("vless://$uuid@:443"))
        assertEquals("", VlessIntent.displayHost("https://panel.example/sub"))
    }
}
