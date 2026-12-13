package app.ashgate.stress

import app.ashgate.stress.checks.EndpointParsers
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Pure-JVM unit tests for [EndpointParsers] extracted from `Endpoints.kt`. */
class EndpointParsersTest {

    @Test
    fun parseJsonIpAndAsnHandlesFlatNestedAndMalformedJson() {
        val flat = EndpointParsers.parseJsonIpAndAsn("""{"ip":"198.51.100.12","asn":13335}""", nestedConnection = false)
        assertEquals("198.51.100.12" to "AS13335", flat)

        val nested = EndpointParsers.parseJsonIpAndAsn(
            """{"ip":"203.0.113.55","connection":{"asn":15169}}""",
            nestedConnection = true
        )
        assertEquals("203.0.113.55" to "AS15169", nested)

        // IPv6 is filtered out by isLikelyIpv4 check
        val v6 = EndpointParsers.parseJsonIpAndAsn("""{"ip":"2001:db8::1","asn":13335}""", nestedConnection = false)
        assertNull(v6.first)

        val malformed = EndpointParsers.parseJsonIpAndAsn("not-json", nestedConnection = false)
        assertEquals(null to null, malformed)
    }

    @Test
    fun parseIpInfoAsnExtractsNormalizedAsnFromOrgField() {
        assertEquals("AS13335", EndpointParsers.parseIpInfoAsn("""{"org":"AS13335 Cloudflare, Inc."}"""))
        assertNull(EndpointParsers.parseIpInfoAsn("""{"org":"Unknown Org"}"""))
        assertNull(EndpointParsers.parseIpInfoAsn("broken"))
    }

    @Test
    fun parseBashWsTestIdAndResolvers() {
        assertEquals("abc123XYZ", EndpointParsers.parseBashWsTestId("  abc123XYZ \n"))
        assertNull(EndpointParsers.parseBashWsTestId(""))
        assertNull(EndpointParsers.parseBashWsTestId("bad-id!"))
        assertNull(EndpointParsers.parseBashWsTestId("a".repeat(33)))

        val body = """[
            {"type":"conclusion","ip":"198.51.100.1","asn":"AS1"},
            {"type":"dns","ip":"198.51.100.53","asn":"AS12389"},
            {"type":"DNS","ip":"2001:0db8::53","asn":""},
            {"type":"dns","ip":"not-an-ip","asn":"AS1"}
        ]"""
        val parsed = EndpointParsers.parseBashWsResolvers(body)
        assertEquals(
            listOf("198.51.100.53" to "AS12389", "2001:db8::53" to null),
            parsed
        )
        assertTrue(EndpointParsers.parseBashWsResolvers("bad").isEmpty())
    }

    @Test
    fun extractIpv4AndIpv6FromTraceAndPlainResponses() {
        assertEquals("198.51.100.9", EndpointParsers.extractIpv4FromResponse("fl=1\nip=198.51.100.9\n"))
        assertEquals("198.51.100.9", EndpointParsers.extractIpv4FromResponse("198.51.100.9\n"))
        assertNull(EndpointParsers.extractIpv4FromResponse("2001:db8::1\n"))

        assertEquals("2001:db8::1", EndpointParsers.extractIpv6FromResponse("fl=1\nip=2001:0db8::1\n"))
        assertEquals("2001:db8::1", EndpointParsers.extractIpv6FromResponse("2001:0db8::1\n"))
        assertNull(EndpointParsers.extractIpv6FromResponse("198.51.100.9\n"))
    }
}
