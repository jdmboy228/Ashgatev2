package app.ashgate.stress

import app.ashgate.stress.checks.Endpoints
import app.ashgate.stress.model.BaselineHash
import app.ashgate.stress.net.MetricsMath
import app.ashgate.stress.security.ReportSanitizer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.ConcurrentHashMap

class MetricsMathTest {

    @Test
    fun percentileHandlesEmptySingleSortedAndUnsortedLists() {
        assertEquals(0L, MetricsMath.percentile(emptyList(), 50.0))
        assertEquals(0L, MetricsMath.percentile(emptyList(), 95.0))

        assertEquals(42L, MetricsMath.percentile(listOf(42L), 50.0))
        assertEquals(42L, MetricsMath.percentile(listOf(42L), 99.0))

        val sorted = (1L..100L).toList()
        assertEquals(1L, MetricsMath.percentile(sorted, 0.0))
        assertEquals(50L, MetricsMath.percentile(sorted, 50.0))
        assertEquals(95L, MetricsMath.percentile(sorted, 95.0))
        assertEquals(99L, MetricsMath.percentile(sorted, 99.0))
        assertEquals(100L, MetricsMath.percentile(sorted, 100.0))

        val unsorted = listOf(500L, 10L, 200L, 50L, 100L, 400L, 300L, 20L, 30L, 40L)
        assertEquals(50L, MetricsMath.percentile(unsorted, 50.0))
        assertEquals(500L, MetricsMath.percentile(unsorted, 95.0))
        assertEquals(500L, MetricsMath.percentile(unsorted, 99.0))
    }

    @Test(expected = IllegalArgumentException::class)
    fun percentileRejectsOutOfRangeP() {
        MetricsMath.percentile(listOf(10L, 20L), 101.0)
    }

    @Test
    fun mbpsAndErrorRateCalculateAccurately() {
        assertEquals(0.0, MetricsMath.mbps(0L, 1000L), 0.0001)
        assertEquals(0.0, MetricsMath.mbps(1000L, 0L), 0.0001)
        assertEquals(0.0, MetricsMath.mbps(-5L, 1000L), 0.0001)
        // 1,250,000 bytes in 1,000 ms = 10,000,000 bits/s = 10.0 Mbps
        assertEquals(10.0, MetricsMath.mbps(1_250_000L, 1_000L), 0.0001)

        assertEquals(0.0, MetricsMath.errorRate(0, 0), 0.0001)
        assertEquals(0.0, MetricsMath.errorRate(0, -5), 0.0001)
        assertEquals(0.25, MetricsMath.errorRate(5, 20), 0.0001)
        assertEquals(1.0, MetricsMath.errorRate(99, 20), 0.0001)
        assertEquals(0.0, MetricsMath.errorRate(-3, 20), 0.0001)
    }

    @Test
    fun endpointsPureParsersExtractTraceIpTxtEchoAndNonce() {
        val traceV4 = "fl=29f12\nh=1.1.1.1\nip=198.51.100.42\nts=1700000000\n"
        assertEquals("198.51.100.42", Endpoints.extractTraceIp(traceV4))

        val traceV6 = "fl=29f12\nip=2606:4700:4700:0000:0000:0000:0000:1111\n"
        assertEquals("2606:4700:4700::1111", Endpoints.extractTraceIp(traceV6))

        assertNull(Endpoints.extractTraceIp("fl=29f12\ncolo=FRA\n"))
        assertNull(Endpoints.extractTraceIp("ip=not-an-ip\n"))

        assertEquals("172.68.10.5", Endpoints.parseTxtResolverEcho(listOf("edns0-client-subnet 0.0.0.0/0", "ns 172.68.10.5")))
        assertEquals("8.8.4.4", Endpoints.parseTxtResolverEcho(listOf("ip 8.8.4.4")))
        assertEquals("2001:db8::1", Endpoints.parseTxtResolverEcho(listOf("2001:0db8::1")))
        assertNull(Endpoints.parseTxtResolverEcho(listOf("edns0 only", "some-other-txt")))

        val nonce = Endpoints.randomNonce(12)
        assertEquals(12, nonce.length)
        assertTrue(nonce.all { it in 'a'..'z' || it in '0'..'9' })
    }

    @Test
    fun lookupAsnInMemoryHandlesConcurrentHashMapSentinelWithoutNpe() {
        val cache = ConcurrentHashMap<String, String?>()
        cache["198.51.100.10"] = ""
        cache["198.51.100.11"] = "AS13335"

        assertNull(Endpoints.lookupAsnInMemory("198.51.100.10", cache))
        assertEquals("AS13335", Endpoints.lookupAsnInMemory("198.51.100.11", cache))
    }

    @Test
    fun symbolicDnsAndDotLabelsContainNoRawIps() {
        for (srv in Endpoints.RAW_DNS_SERVERS) {
            val label = Endpoints.dnsTargetLabel(srv)
            assertTrue("Raw IP in label $label", ReportSanitizer.containsRawIpOrSecret(label).isEmpty())
        }
        for (url in Endpoints.FOREIGN_DOH_URLS + Endpoints.YANDEX_DOH_URLS) {
            val label = Endpoints.dohTargetLabel(url)
            assertTrue("Raw IP in DoH label $label", ReportSanitizer.containsRawIpOrSecret(label).isEmpty())
        }
        for (dot in Endpoints.FOREIGN_DOT_TARGETS + Endpoints.YANDEX_DOT_TARGETS) {
            assertTrue("Raw IP in DoT label ${dot.label}", ReportSanitizer.containsRawIpOrSecret(dot.label).isEmpty())
        }
    }

    @Test
    fun globalPublicIpv4AndOfflineExpectedDnsAsnRecognition() {
        assertFalse(BaselineHash.isGlobalPublicIpv4("127.0.0.1"))
        assertFalse(BaselineHash.isGlobalPublicIpv4("10.0.0.1"))
        assertFalse(BaselineHash.isGlobalPublicIpv4("172.16.5.1"))
        assertFalse(BaselineHash.isGlobalPublicIpv4("192.168.1.1"))
        assertFalse(BaselineHash.isGlobalPublicIpv4("169.254.1.1"))
        assertFalse(BaselineHash.isGlobalPublicIpv4("224.0.0.1"))
        assertTrue(BaselineHash.isGlobalPublicIpv4("198.51.100.42"))
        assertTrue(BaselineHash.isGlobalPublicIpv4("87.250.250.242"))

        assertEquals("AS13335", BaselineHash.knownExpectedDnsAsn("1.1.1.1"))
        assertEquals("AS13335", BaselineHash.knownExpectedDnsAsn("172.68.10.5"))
        assertEquals("AS13335", BaselineHash.knownExpectedDnsAsn("162.158.78.12"))
        assertEquals("AS15169", BaselineHash.knownExpectedDnsAsn("8.8.8.8"))
        assertEquals("AS15169", BaselineHash.knownExpectedDnsAsn("172.217.22.14"))
        assertNull(BaselineHash.knownExpectedDnsAsn("198.51.100.42"))
        assertNull(BaselineHash.knownExpectedDnsAsn("87.250.250.242"))
    }

    @Test
    fun ruHtmlExtractorsReturnPublicIpAndRejectLoopback() {
        assertEquals("198.51.100.42", Endpoints.extractRuPublicIpv4ByName("ip.mail.ru", "<p>IP: 198.51.100.42</p>"))
        assertEquals("198.51.100.42", Endpoints.extractRuPublicIpv4ByName("ip.nic.ru", """<p class="ip-value"> 198.51.100.42 </p>"""))
        assertEquals(
            "198.51.100.42",
            Endpoints.extractRuPublicIpv4ByName("yandex.ru", """<div class="general-info__parameter-value">198.51.100.42</div>""")
        )
        assertEquals(
            "198.51.100.42",
            Endpoints.extractRuPublicIpv4ByName("whatismyip.ru", """<h1 title="Нажмите">198.51.100.42</h1>""")
        )
        assertNull(Endpoints.extractRuPublicIpv4ByName("ip.mail.ru", "<p>IP: 127.0.0.1</p>"))
        assertNull(Endpoints.extractRuPublicIpv4ByName("yandex.ru", """<div class="general-info__parameter-value">127.0.0.1</div>"""))
    }
}
