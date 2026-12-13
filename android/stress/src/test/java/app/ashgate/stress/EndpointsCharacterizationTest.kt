package app.ashgate.stress

import app.ashgate.stress.checks.Endpoints
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.ConcurrentHashMap

/**
 * Characterization tests for pure parsing/labeling/observation helpers in
 * [Endpoints] prior to extracting `EndpointParsers.kt` in S1.
 */
class EndpointsCharacterizationTest {

    private val salt = ByteArray(32) { (it + 3).toByte() }

    @Test
    fun targetLabelsCoverKnownAndFallbackValues() {
        assertEquals("Cloudflare", Endpoints.dnsTargetLabel("1.1.1.1"))
        assertEquals("Cloudflare", Endpoints.dnsTargetLabel(" 1.0.0.1 "))
        assertEquals("Google", Endpoints.dnsTargetLabel("8.8.8.8"))
        assertEquals("Google", Endpoints.dnsTargetLabel("8.8.4.4"))
        assertEquals("Quad9", Endpoints.dnsTargetLabel("9.9.9.9"))
        assertEquals("Yandex", Endpoints.dnsTargetLabel("77.88.8.8"))
        assertEquals("Yandex", Endpoints.dnsTargetLabel("77.88.8.1"))
        assertEquals("DNS", Endpoints.dnsTargetLabel("198.51.100.53"))

        assertEquals("Cloudflare DoH", Endpoints.dohTargetLabel("https://1.1.1.1/dns-query"))
        assertEquals("Google DoH", Endpoints.dohTargetLabel("https://dns.google/dns-query"))
        assertEquals("Yandex DoH (by IP)", Endpoints.dohTargetLabel("https://77.88.8.8/dns-query"))
        assertEquals("Yandex DoH (dns.yandex)", Endpoints.dohTargetLabel("https://common.dot.dns.yandex.net/dns-query"))
        assertEquals("DoH", Endpoints.dohTargetLabel("https://doh.example/dns-query"))
    }

    @Test
    fun ruPublicIpv4ExtractionAndUnknownEndpointHandling() {
        assertEquals(
            "198.51.100.42",
            Endpoints.extractRuPublicIpv4ByName("yandex.com", """<span class="general-info__parameter-value"> 198.51.100.42 </span>""")
        )
        assertNull(Endpoints.extractRuPublicIpv4ByName("unknown.ru", "IP: 198.51.100.42"))
        assertNull(Endpoints.extractRuPublicIpv4ByName("ip.mail.ru", "IP: 10.0.0.1"))
        assertNull(Endpoints.extractRuPublicIpv4ByName("ip.nic.ru", """<p class="ip-value">192.168.1.1</p>"""))
        assertNull(Endpoints.extractRuPublicIpv4ByName("whatismyip.ru", """<h1 title="x">169.254.1.1</h1>"""))
    }

    @Test
    fun buildIpv4ObservationAndOfflineAsnCacheBehavior() {
        val ok = Endpoints.buildIpv4Observation("test-src", "198.51.100.42", "as13335", salt)
        assertTrue(ok.success)
        assertNotNull(ok.ipHash)
        assertNotNull(ok.ipTag)
        assertNotNull(ok.asnHash)
        assertNotNull(ok.asnTag)

        val bad = Endpoints.buildIpv4Observation("test-src", "not-an-ip", null, salt)
        assertFalse(bad.success)
        assertNull(bad.ipHash)

        // Private IPs and known Cloudflare/Google DNS IPs resolve purely offline.
        val cache = ConcurrentHashMap<String, String?>()
        assertEquals("AS13335", Endpoints.lookupAsnInMemory("1.1.1.1", cache))
        assertEquals("AS13335", cache["1.1.1.1"])
        assertEquals("AS15169", Endpoints.lookupAsnInMemory("8.8.8.8", cache))
        assertNull(Endpoints.lookupAsnInMemory("192.168.1.5", cache))
        assertEquals("", cache["192.168.1.5"])
        assertNull(Endpoints.lookupAsnInMemory("not-an-ip", cache))
    }

    @Test
    fun parseTxtResolverEchoSkipsEdnsAndExtractsCanonicalIp() {
        assertEquals(
            "203.0.113.8",
            Endpoints.parseTxtResolverEcho(listOf("EDNS0-CLIENT-SUBNET 0.0.0.0/0", "NS 203.0.113.8"))
        )
        assertEquals("203.0.113.9", Endpoints.parseTxtResolverEcho(listOf("IP 203.0.113.9")))
        assertEquals("2001:db8::42", Endpoints.parseTxtResolverEcho(listOf("2001:0db8:0000:0000::42")))
        assertNull(Endpoints.parseTxtResolverEcho(emptyList()))
    }
}
