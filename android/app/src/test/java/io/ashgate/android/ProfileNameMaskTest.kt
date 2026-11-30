package io.ashgate.android

import org.junit.Assert.assertEquals
import org.junit.Test

/** A profile name is masked only when it is really an address. */
class ProfileNameMaskTest {
    @Test
    fun masksTheProfileHost() {
        // Equality with the profile host, case-insensitively and with a port.
        assertEquals(
            "v***.example.com",
            maskProfileName("vpn.example.com", "vpn.example.com"),
        )
        assertEquals(
            "v***.example.com",
            maskProfileName("VPN.Example.Com", "vpn.example.com"),
        )
        assertEquals(
            "v***.example.com:443",
            maskProfileName("vpn.example.com:443", "vpn.example.com"),
        )
        assertEquals(
            "[2001:db8:*:*]:443",
            maskProfileName("[2001:db8::1]:443", "2001:db8::1"),
        )
    }

    @Test
    fun masksAddressLikeNamesWithoutAHost() {
        assertEquals("203.0.*.*", maskProfileName("203.0.113.10", ""))
        assertEquals(
            "203.0.*.*:443",
            maskProfileName("203.0.113.10:443", ""),
        )
        assertEquals("v***.example.com", maskProfileName("vpn.example.com", ""))
        assertEquals("2001:db8:*:*", maskProfileName("2001:db8::1", ""))
        // The masked value is stable regardless of the profile name's case.
        assertEquals("v***.example.com", maskProfileName("VPN.EXAMPLE.COM", ""))
        assertEquals(
            "v***.example.com:443",
            maskProfileName("VPN.Example.Com:443", ""),
        )
    }

    @Test
    fun keepsHumanNames() {
        assertEquals("Мой сервер", maskProfileName("Мой сервер", ""))
        assertEquals("My server", maskProfileName("My server", ""))
        assertEquals("Дом.Сеть", maskProfileName("Дом.Сеть", ""))
        // A bare single-label name is not address-like unless it is the host.
        assertEquals("myhost", maskProfileName("myhost", "other.example.com"))
        assertEquals("m***", maskProfileName("myhost", "myhost"))
    }

    @Test
    fun handlesEmpty() {
        assertEquals("", maskProfileName("", "vpn.example.com"))
        assertEquals("   ", maskProfileName("   ", "vpn.example.com"))
    }
}
