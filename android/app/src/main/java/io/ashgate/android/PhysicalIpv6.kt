package io.ashgate.android

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

/**
 * Pure-JVM helper to detect whether a physical network has a routable global
 * unicast IPv6 address (excluding loopback, link-local, any-local, multicast,
 * site-local, and Unique Local Addresses `fc00::/7`).
 *
 * No `android.*` imports, so it runs directly in JVM unit tests.
 */
object PhysicalIpv6 {
    fun isGlobalUnicastIpv6(address: InetAddress?): Boolean {
        val v6 = address as? Inet6Address ?: return false
        if (v6.isLoopbackAddress ||
            v6.isLinkLocalAddress ||
            v6.isAnyLocalAddress ||
            v6.isMulticastAddress ||
            v6.isSiteLocalAddress
        ) {
            return false
        }
        val bytes = v6.address
        if (bytes.size != 16) return false
        // Exclude Unique Local Addresses (ULA, fc00::/7).
        if ((bytes[0].toInt() and 0xfe) == 0xfc) return false
        // Exclude ::/96 and ::ffff:0:0/96 if constructed directly as Inet6Address.
        if (isZeroPrefix96(bytes) || isIpv4Mapped(bytes)) return false
        return true
    }

    fun hasGlobalIpv6(addresses: Iterable<InetAddress?>): Boolean =
        addresses.any { isGlobalUnicastIpv6(it) }

    /** IPv6 privacy addresses may rotate without changing the usable address families. */
    fun routingSignature(
        ifname: String,
        addresses: List<InetAddress?>,
        defaultRoutes: List<String> = emptyList(),
    ): String {
        val ipv4 = addresses.filterIsInstance<Inet4Address>()
            .filterNot { it.isLoopbackAddress || it.isLinkLocalAddress || it.isAnyLocalAddress || it.isMulticastAddress }
            .mapNotNull { it.hostAddress }
            .sorted()
        val ipv6 = hasGlobalIpv6(addresses)
        return listOf(ifname, ipv4.joinToString(","), "ipv6=$ipv6", defaultRoutes.sorted().joinToString(",")).joinToString("|")
    }

    private fun isZeroPrefix96(bytes: ByteArray): Boolean {
        for (i in 0 until 12) {
            if (bytes[i].toInt() != 0) return false
        }
        return true
    }

    private fun isIpv4Mapped(bytes: ByteArray): Boolean {
        for (i in 0 until 10) {
            if (bytes[i].toInt() != 0) return false
        }
        return (bytes[10].toInt() and 0xff) == 0xff && (bytes[11].toInt() and 0xff) == 0xff
    }
}
