package io.ashgate.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.Inet6Address
import java.net.InetAddress

class PhysicalIpv6Test {
    private fun signature(vararg hosts: String, gateway: String = "192.168.1.1") =
        PhysicalIpv6.routingSignature("wlan0", hosts.map { InetAddress.getByName(it) }, listOf(gateway))

    @Test
    fun privacyRotationLinkLocalAndOrderingDoNotChangeRouting() {
        val original = signature("192.168.1.10", "2001:db8::1", "fe80::1", "192.168.1.11")
        val rotated = signature("192.168.1.11", "2001:db8::2", "169.254.1.1", "127.0.0.1", "192.168.1.10")
        assertEquals(original, rotated)
    }

    @Test
    fun familyAddressAndGatewayChangesAffectRouting() {
        val original = signature("192.168.1.10")
        assertNotEquals(original, signature("192.168.1.10", "2001:db8::1"))
        assertNotEquals(original, signature("192.168.1.11"))
        assertNotEquals(original, signature("192.168.1.10", gateway = "192.168.1.2"))
        assertNotEquals(signature("2001:db8::1"), signature())
    }

    @Test
    fun acceptsGlobalUnicastIpv6Only() {
        assertTrue(PhysicalIpv6.isGlobalUnicastIpv6(InetAddress.getByName("2001:db8::1")))
        assertTrue(PhysicalIpv6.isGlobalUnicastIpv6(InetAddress.getByName("2a02:6b8::1")))
        assertTrue(PhysicalIpv6.isGlobalUnicastIpv6(InetAddress.getByName("2606:4700:4700::1111")))

        assertFalse(PhysicalIpv6.isGlobalUnicastIpv6(null))
        assertFalse(PhysicalIpv6.isGlobalUnicastIpv6(InetAddress.getByName("192.0.2.1")))
        assertFalse(PhysicalIpv6.isGlobalUnicastIpv6(InetAddress.getByName("::1")))
        assertFalse(PhysicalIpv6.isGlobalUnicastIpv6(InetAddress.getByName("::")))
        assertFalse(PhysicalIpv6.isGlobalUnicastIpv6(InetAddress.getByName("fe80::1")))
        assertFalse(PhysicalIpv6.isGlobalUnicastIpv6(InetAddress.getByName("fc00::1")))
        assertFalse(PhysicalIpv6.isGlobalUnicastIpv6(InetAddress.getByName("fd6f:a5b9:7e11::1")))
        assertFalse(PhysicalIpv6.isGlobalUnicastIpv6(InetAddress.getByName("ff02::1")))
        assertFalse(PhysicalIpv6.isGlobalUnicastIpv6(InetAddress.getByName("fec0::1")))
        assertFalse(PhysicalIpv6.isGlobalUnicastIpv6(InetAddress.getByName("::ffff:192.0.2.1")))

        // Explicit 16-byte Inet6Address with ::ffff:0:0/96 prefix.
        val rawMapped = ByteArray(16)
        rawMapped[10] = 0xff.toByte()
        rawMapped[11] = 0xff.toByte()
        rawMapped[12] = 192.toByte()
        rawMapped[15] = 1
        assertFalse(PhysicalIpv6.isGlobalUnicastIpv6(Inet6Address.getByAddress(null, rawMapped, -1)))
    }

    @Test
    fun hasGlobalIpv6ChecksAddressList() {
        assertFalse(PhysicalIpv6.hasGlobalIpv6(emptyList()))
        assertFalse(
            PhysicalIpv6.hasGlobalIpv6(
                listOf(
                    null,
                    InetAddress.getByName("192.168.1.10"),
                    InetAddress.getByName("fe80::1"),
                    InetAddress.getByName("fd00::1"),
                ),
            ),
        )
        assertTrue(
            PhysicalIpv6.hasGlobalIpv6(
                listOf(
                    InetAddress.getByName("192.168.1.10"),
                    InetAddress.getByName("fe80::1"),
                    InetAddress.getByName("2a02:6b8::1"),
                ),
            ),
        )
    }

    @Test
    fun ipv6GainAndLossTriggersAddressChangedRestart() {
        var now = 0L
        val tracker = NetworkChangeTracker(clock = { now })

        tracker.onAvailable("net-1", validated = true, ifname = "wlan0", transport = "WIFI")
        val initial = tracker.onLinkPropertiesChanged(
            netId = "net-1",
            ifname = "wlan0",
            addressSignature = signature("192.168.1.10"),
            validated = true,
            transport = "WIFI",
        )
        assertEquals(NetworkChangeTracker.Kind.SAME, initial.kind)
        assertFalse(initial.restart)

        // Gaining a global IPv6 address changes addressSignature -> ADDRESS_CHANGED -> restart.
        now = 1_000L
        val gained = tracker.onLinkPropertiesChanged(
            netId = "net-1",
            ifname = "wlan0",
            addressSignature = signature("192.168.1.10", "2001:db8::1"),
            validated = true,
            transport = "WIFI",
        )
        assertEquals(NetworkChangeTracker.Kind.ADDRESS_CHANGED, gained.kind)
        assertTrue(gained.restart)
        tracker.takePendingRestart()

        // Losing the global IPv6 address (after cooldown) also changes addressSignature -> restart.
        now = 7_000L
        val lost = tracker.onLinkPropertiesChanged(
            netId = "net-1",
            ifname = "wlan0",
            addressSignature = signature("192.168.1.10"),
            validated = true,
            transport = "WIFI",
        )
        assertEquals(NetworkChangeTracker.Kind.ADDRESS_CHANGED, lost.kind)
        assertTrue(lost.restart)
    }
}
