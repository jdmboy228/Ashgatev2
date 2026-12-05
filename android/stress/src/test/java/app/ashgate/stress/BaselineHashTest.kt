package app.ashgate.stress

import app.ashgate.stress.model.BaselineHash
import app.ashgate.stress.model.BaselineProfile
import app.ashgate.stress.model.BaselineSnapshot
import app.ashgate.stress.model.NetworkKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BaselineHashTest {

    private val saltA = ByteArray(32) { (it + 1).toByte() }
    private val saltB = ByteArray(32) { (it + 101).toByte() }

    @Test
    fun saltedHashIsDeterministicAndDiffersAcrossSalts() {
        val rawIp = "198.51.100.42"
        val rawAsn = "AS12389"

        val ipHash1 = BaselineHash.hashIpv4(saltA, rawIp)
        val ipHash2 = BaselineHash.hashIpv4(saltA, " 198.51.100.42:443 ")
        val ipHashOtherSalt = BaselineHash.hashIpv4(saltB, rawIp)

        assertNotNull(ipHash1)
        assertEquals(64, ipHash1!!.length)
        assertEquals(ipHash1, ipHash2)
        assertNotEquals(ipHash1, ipHashOtherSalt)
        assertFalse(ipHash1.contains("198"))
        assertFalse(ipHash1.contains("51"))
        assertFalse(ipHash1.contains(rawIp))

        val asnHash1 = BaselineHash.hashAsn(saltA, rawAsn)
        val asnHash2 = BaselineHash.hashAsn(saltA, "as12389 Rostelecom")
        val asnHashOtherSalt = BaselineHash.hashAsn(saltB, rawAsn)

        assertNotNull(asnHash1)
        assertEquals(asnHash1, asnHash2)
        assertNotEquals(asnHash1, asnHashOtherSalt)
        assertFalse(asnHash1!!.contains("12389"))
        assertFalse(asnHash1.contains("AS12389"))

        val tag = BaselineHash.tagIpv4(saltA, rawIp)
        assertNotNull(tag)
        assertTrue(tag!!.startsWith("ip#"))
        assertEquals("ip#${ipHash1.take(8)}", tag)

        val generated = BaselineHash.generateSalt(32)
        assertEquals(32, generated.size)
    }

    @Test(expected = IllegalArgumentException::class)
    fun generateSaltRejectsTooShortSalt() {
        BaselineHash.generateSalt(8)
    }

    @Test
    fun canonicalizeIpHandlesIpv4Ipv6ZoneMappedAndInvalid() {
        assertEquals("192.0.2.1", BaselineHash.canonicalizeIp("192.0.2.1"))
        assertEquals("192.0.2.1", BaselineHash.canonicalizeIp(" 192.0.2.1:8080 "))
        assertEquals("2001:db8::1", BaselineHash.canonicalizeIp("[2001:0db8:0000:0000:0000:0000:0000:0001]"))
        assertEquals("2001:db8::1", BaselineHash.canonicalizeIp("[2001:0DB8::1]:443"))
        assertEquals("fe80::1", BaselineHash.canonicalizeIp("fe80::1%wlan0"))
        assertEquals("fe80::1", BaselineHash.canonicalizeIp("[fe80::1%25]:8080"))
        assertEquals("2001:db8:0:1::1", BaselineHash.canonicalizeIp("2001:0db8:0000:0001:0000:0000:0000:0001"))
        assertEquals("::1", BaselineHash.canonicalizeIp("0:0:0:0:0:0:0:1"))
        assertEquals("::", BaselineHash.canonicalizeIp("0:0:0:0:0:0:0:0"))
        assertEquals("192.0.2.1", BaselineHash.canonicalizeIp("::ffff:192.0.2.1"))
        assertEquals("192.0.2.1", BaselineHash.canonicalizeIp("::ffff:c000:0201"))

        assertNull(BaselineHash.canonicalizeIp(""))
        assertNull(BaselineHash.canonicalizeIp("   "))
        assertNull(BaselineHash.canonicalizeIp("not.an.ip"))
        assertNull(BaselineHash.canonicalizeIp("256.0.0.1"))
        assertNull(BaselineHash.canonicalizeIp("01.2.3.4"))
        assertNull(BaselineHash.canonicalizeIp("1.2.3"))
        assertNull(BaselineHash.canonicalizeIp("2001::1::2"))
        assertNull(BaselineHash.canonicalizeIp("gggg::1"))
        assertNull(BaselineHash.canonicalizeIp("[2001:db8::1"))
        assertNull(BaselineHash.canonicalizeIp("192.0.2.1:abc"))
    }

    @Test
    fun ipv6Prefix64GroupsPrivacyExtensionsAndHashesIdentically() {
        val addr1 = "2001:db8:abcd:12::1"
        val addr2 = "2001:db8:abcd:12:9999:8888:7777:6666"
        val otherPrefixAddr = "2001:db8:abcd:13::1"

        assertEquals("2001:db8:abcd:12::/64", BaselineHash.ipv6Prefix64(addr1))
        assertEquals("2001:db8:abcd:12::/64", BaselineHash.ipv6Prefix64(addr2))
        assertEquals("2001:db8:abcd:13::/64", BaselineHash.ipv6Prefix64(otherPrefixAddr))

        val hash1 = BaselineHash.hashIpv6Prefix64(saltA, addr1)
        val hash2 = BaselineHash.hashIpv6Prefix64(saltA, addr2)
        val otherHash = BaselineHash.hashIpv6Prefix64(saltA, otherPrefixAddr)

        assertNotNull(hash1)
        assertEquals(hash1, hash2)
        assertNotEquals(hash1, otherHash)

        assertNull(BaselineHash.ipv6Prefix64("fe80::1"))
        assertNull(BaselineHash.ipv6Prefix64("fd6f:a5b9:7e11::1"))
        assertNull(BaselineHash.ipv6Prefix64("::1"))
        assertNull(BaselineHash.ipv6Prefix64("::ffff:192.0.2.1"))
        assertNull(BaselineHash.ipv6Prefix64("192.0.2.1"))
    }

    @Test
    fun isGlobalUnicastIpv6FiltersNonGlobalAddresses() {
        assertFalse(BaselineHash.isGlobalUnicastIpv6("::1"))
        assertFalse(BaselineHash.isGlobalUnicastIpv6("fe80::1"))
        assertFalse(BaselineHash.isGlobalUnicastIpv6("fe80::1%wlan0"))
        assertFalse(BaselineHash.isGlobalUnicastIpv6("fc00::1"))
        assertFalse(BaselineHash.isGlobalUnicastIpv6("fd6f:a5b9:7e11::1"))
        assertFalse(BaselineHash.isGlobalUnicastIpv6("ff02::1"))
        assertFalse(BaselineHash.isGlobalUnicastIpv6("fec0::1"))
        assertFalse(BaselineHash.isGlobalUnicastIpv6("::"))
        assertFalse(BaselineHash.isGlobalUnicastIpv6("::ffff:1.2.3.4"))
        assertFalse(BaselineHash.isGlobalUnicastIpv6("192.0.2.1"))

        assertTrue(BaselineHash.isGlobalUnicastIpv6("2001:db8::1"))
        assertTrue(BaselineHash.isGlobalUnicastIpv6("2a02:6b8::1"))
        assertTrue(BaselineHash.isGlobalUnicastIpv6("2606:4700:4700::1111"))
        assertTrue(BaselineHash.isGlobalUnicastIpv6("[2606:4700:4700::1111]:443"))
    }

    @Test
    fun normalizeAsnParsesValidFormatsAndRejectsInvalid() {
        assertEquals("AS12389", BaselineHash.normalizeAsn("AS12389"))
        assertEquals("AS12389", BaselineHash.normalizeAsn("as12389"))
        assertEquals("AS12389", BaselineHash.normalizeAsn("12389"))
        assertEquals("AS12389", BaselineHash.normalizeAsn("AS12389 Rostelecom"))
        assertEquals("AS13335", BaselineHash.normalizeAsn("  as13335 Cloudflare, Inc.  "))

        assertNull(BaselineHash.normalizeAsn(null))
        assertNull(BaselineHash.normalizeAsn(""))
        assertNull(BaselineHash.normalizeAsn("   "))
        assertNull(BaselineHash.normalizeAsn("0"))
        assertNull(BaselineHash.normalizeAsn("AS0"))
        assertNull(BaselineHash.normalizeAsn("-1"))
        assertNull(BaselineHash.normalizeAsn("AS-123"))
        assertNull(BaselineHash.normalizeAsn("Rostelecom"))
    }

    @Test
    fun baselineSnapshotMatchesAcrossWifiAndCellularProfiles() {
        val wifiIp = "198.51.100.10"
        val wifiAsn = "AS12389"
        val wifiV6 = "2001:db8:1111:2222::1"
        val wifiDnsIp = "198.51.100.53"
        val wifiDnsAsn = "AS12389"

        val cellIp = "203.0.113.20"
        val cellAsn = "AS25159"
        val cellV6 = "2a00:1370:8123:4567::1"
        val cellDnsIp = "203.0.113.53"
        val cellDnsAsn = "AS31133"

        val wifiProfile = BaselineProfile(
            networkKind = NetworkKind.WIFI,
            capturedAtMs = 1_700_000_000_000L,
            homeV4Hash = BaselineHash.hashIpv4(saltA, wifiIp),
            homeV4Tag = BaselineHash.tagIpv4(saltA, wifiIp),
            homeV4AsnHash = BaselineHash.hashAsn(saltA, wifiAsn),
            homeV4AsnTag = BaselineHash.tagAsn(saltA, wifiAsn),
            hasGlobalIpv6 = true,
            homeV6Prefix64Hash = BaselineHash.hashIpv6Prefix64(saltA, wifiV6),
            homeV6Prefix64Tag = BaselineHash.tagIpv6Prefix64(saltA, wifiV6),
            ispDnsIpHashes = setOfNotNull(BaselineHash.hashDnsIp(saltA, wifiDnsIp)),
            ispDnsAsnHashes = setOfNotNull(BaselineHash.hashAsn(saltA, wifiDnsAsn)),
            ispDnsTags = listOfNotNull(BaselineHash.tagDnsIp(saltA, wifiDnsIp)),
            privateDnsActive = false
        )

        val cellProfile = BaselineProfile(
            networkKind = NetworkKind.CELLULAR,
            capturedAtMs = 1_700_000_010_000L,
            homeV4Hash = BaselineHash.hashIpv4(saltA, cellIp),
            homeV4Tag = BaselineHash.tagIpv4(saltA, cellIp),
            homeV4AsnHash = BaselineHash.hashAsn(saltA, cellAsn),
            homeV4AsnTag = BaselineHash.tagAsn(saltA, cellAsn),
            hasGlobalIpv6 = true,
            homeV6Prefix64Hash = BaselineHash.hashIpv6Prefix64(saltA, cellV6),
            homeV6Prefix64Tag = BaselineHash.tagIpv6Prefix64(saltA, cellV6),
            ispDnsIpHashes = setOfNotNull(BaselineHash.hashDnsIp(saltA, cellDnsIp)),
            ispDnsAsnHashes = setOfNotNull(BaselineHash.hashAsn(saltA, cellDnsAsn)),
            ispDnsTags = listOfNotNull(BaselineHash.tagDnsIp(saltA, cellDnsIp)),
            privateDnsActive = false
        )

        val snapshot = BaselineSnapshot(
            mapOf(
                NetworkKind.WIFI to wifiProfile,
                NetworkKind.CELLULAR to cellProfile
            )
        )

        val foreignV4Hash = BaselineHash.hashIpv4(saltA, "45.83.220.14")
        val foreignAsnHash = BaselineHash.hashAsn(saltA, "AS24940")

        // Home IPv4 / ASN matching across both networks
        assertTrue(snapshot.matchesAnyHomeV4(BaselineHash.hashIpv4(saltA, wifiIp), foreignAsnHash))
        assertTrue(snapshot.matchesAnyHomeV4(foreignV4Hash, BaselineHash.hashAsn(saltA, wifiAsn)))
        assertTrue(snapshot.matchesAnyHomeV4(BaselineHash.hashIpv4(saltA, cellIp), foreignAsnHash))
        assertTrue(snapshot.matchesAnyHomeV4(foreignV4Hash, BaselineHash.hashAsn(saltA, cellAsn)))
        assertFalse(snapshot.matchesAnyHomeV4(foreignV4Hash, foreignAsnHash))

        // Home IPv6 /64 prefix matching across both networks (including privacy-extension sibling)
        assertTrue(snapshot.matchesAnyHomeV6Prefix64(BaselineHash.hashIpv6Prefix64(saltA, "2001:db8:1111:2222:aaaa:bbbb:cccc:dddd")))
        assertTrue(snapshot.matchesAnyHomeV6Prefix64(BaselineHash.hashIpv6Prefix64(saltA, "2a00:1370:8123:4567:1234::99")))
        assertFalse(snapshot.matchesAnyHomeV6Prefix64(BaselineHash.hashIpv6Prefix64(saltA, "2001:db8:9999:8888::1")))

        // ISP DNS matching across both networks' DNS IP, DNS ASN, and home ISP ASN
        val foreignDnsIpHash = BaselineHash.hashDnsIp(saltA, "1.1.1.1")
        val cfAsnHash = BaselineHash.hashAsn(saltA, "AS13335")
        assertTrue(snapshot.matchesAnyIspDns(BaselineHash.hashDnsIp(saltA, wifiDnsIp), cfAsnHash))
        assertTrue(snapshot.matchesAnyIspDns(foreignDnsIpHash, BaselineHash.hashAsn(saltA, wifiDnsAsn)))
        assertTrue(snapshot.matchesAnyIspDns(BaselineHash.hashDnsIp(saltA, cellDnsIp), cfAsnHash))
        assertTrue(snapshot.matchesAnyIspDns(foreignDnsIpHash, BaselineHash.hashAsn(saltA, cellDnsAsn)))
        assertTrue(snapshot.matchesAnyIspDns(foreignDnsIpHash, BaselineHash.hashAsn(saltA, cellAsn)))
        assertFalse(snapshot.matchesAnyIspDns(foreignDnsIpHash, cfAsnHash))
    }
}
