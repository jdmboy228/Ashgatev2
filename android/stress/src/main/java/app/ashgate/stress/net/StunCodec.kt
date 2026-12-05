package app.ashgate.stress.net

import app.ashgate.stress.model.BaselineHash
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet6Address
import java.net.InetAddress
import java.security.SecureRandom

data class StunAddress(
    val ip: String,
    val port: Int,
    val isIpv6: Boolean
)

data class StunProbeResult(
    val server: String,
    val port: Int,
    val success: Boolean,
    val address: StunAddress? = null,
    val rttMs: Long = 0L,
    val error: String? = null
)

/**
 * Pure-Kotlin RFC 5389 STUN Binding Request/Response codec and UDP probe.
 */
object StunCodec {
    private const val STUN_BINDING_REQUEST = 0x0001
    private const val STUN_BINDING_RESPONSE = 0x0101
    private const val MAGIC_COOKIE = 0x2112A442
    private const val ATTR_MAPPED_ADDRESS = 0x0001
    private const val ATTR_XOR_MAPPED_ADDRESS = 0x0020
    private const val FAMILY_IPV4 = 0x01
    private const val FAMILY_IPV6 = 0x02

    private val random = SecureRandom()

    fun buildBindingRequest(txId: ByteArray): ByteArray {
        require(txId.size == 12) { "STUN transaction ID must be 12 bytes" }
        val out = ByteArray(20)
        // Message type: 0x0001 (Binding Request), Length: 0x0000
        out[0] = ((STUN_BINDING_REQUEST ushr 8) and 0xff).toByte()
        out[1] = (STUN_BINDING_REQUEST and 0xff).toByte()
        out[2] = 0
        out[3] = 0
        // Magic cookie: 0x2112A442
        out[4] = ((MAGIC_COOKIE ushr 24) and 0xff).toByte()
        out[5] = ((MAGIC_COOKIE ushr 16) and 0xff).toByte()
        out[6] = ((MAGIC_COOKIE ushr 8) and 0xff).toByte()
        out[7] = (MAGIC_COOKIE and 0xff).toByte()
        System.arraycopy(txId, 0, out, 8, 12)
        return out
    }

    fun parseBindingResponse(packet: ByteArray, expectedTxId: ByteArray): StunAddress? {
        require(expectedTxId.size == 12) { "Expected STUN transaction ID must be 12 bytes" }
        if (packet.size < 20) return null

        val msgType = readU16(packet, 0)
        if (msgType != STUN_BINDING_RESPONSE) return null
        val msgLen = readU16(packet, 2)
        if (20 + msgLen > packet.size) return null

        val cookie = readU32(packet, 4)
        if (cookie != MAGIC_COOKIE) return null

        for (i in 0 until 12) {
            if (packet[8 + i] != expectedTxId[i]) return null
        }

        var fallbackMapped: StunAddress? = null
        var offset = 20
        val end = 20 + msgLen
        while (offset + 4 <= end) {
            val attrType = readU16(packet, offset)
            val attrLen = readU16(packet, offset + 2)
            offset += 4
            if (offset + attrLen > end) break

            when (attrType) {
                ATTR_XOR_MAPPED_ADDRESS -> {
                    decodeAddress(packet, offset, attrLen, xor = true, txId = expectedTxId)?.let {
                        return it
                    }
                }
                ATTR_MAPPED_ADDRESS -> {
                    if (fallbackMapped == null) {
                        fallbackMapped = decodeAddress(packet, offset, attrLen, xor = false, txId = expectedTxId)
                    }
                }
            }
            val paddedLen = (attrLen + 3) and 0x7ffffffc
            offset += paddedLen
        }
        return fallbackMapped
    }

    fun probeUdp(
        hostOrIp: String,
        port: Int,
        preferIpv6: Boolean = false,
        timeoutMs: Int = 3000
    ): StunProbeResult {
        val startNs = System.nanoTime()
        return try {
            val candidates = InetAddress.getAllByName(hostOrIp)
            val targetAddr = if (preferIpv6) {
                candidates.firstOrNull { it is Inet6Address }
                    ?: return StunProbeResult(hostOrIp, port, success = false, error = "Нет IPv6-адреса для STUN-сервера")
            } else {
                candidates.firstOrNull { it !is Inet6Address }
                    ?: candidates.firstOrNull()
                    ?: return StunProbeResult(hostOrIp, port, success = false, error = "Не удалось разрешить STUN-сервер")
            }

            val txId = ByteArray(12).also { random.nextBytes(it) }
            val req = buildBindingRequest(txId)
            val socket = DatagramSocket()
            try {
                socket.soTimeout = timeoutMs
                socket.send(DatagramPacket(req, req.size, targetAddr, port))
                val buf = ByteArray(1024)
                val deadlineNs = System.nanoTime() + timeoutMs * 1_000_000L
                while (true) {
                    val remainingMs = ((deadlineNs - System.nanoTime()) / 1_000_000L).toInt()
                    if (remainingMs <= 0) {
                        return StunProbeResult(
                            server = hostOrIp,
                            port = port,
                            success = false,
                            rttMs = (System.nanoTime() - startNs) / 1_000_000L,
                            error = "Таймаут STUN"
                        )
                    }
                    socket.soTimeout = remainingMs
                    val resp = DatagramPacket(buf, buf.size)
                    socket.receive(resp)
                    val parsed = parseBindingResponse(resp.data.copyOf(resp.length), txId)
                    if (parsed != null) {
                        val rtt = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(0L)
                        return StunProbeResult(
                            server = hostOrIp,
                            port = port,
                            success = true,
                            address = parsed,
                            rttMs = rtt
                        )
                    }
                }
            } finally {
                socket.close()
            }
        } catch (e: Exception) {
            StunProbeResult(
                server = hostOrIp,
                port = port,
                success = false,
                rttMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(0L),
                error = e.message ?: e::class.java.simpleName
            )
        }
    }

    private fun decodeAddress(
        packet: ByteArray,
        offset: Int,
        len: Int,
        xor: Boolean,
        txId: ByteArray
    ): StunAddress? {
        if (len < 4) return null
        val family = packet[offset + 1].toInt() and 0xff
        val rawPort = readU16(packet, offset + 2)
        val port = if (xor) rawPort xor ((MAGIC_COOKIE ushr 16) and 0xffff) else rawPort

        return when (family) {
            FAMILY_IPV4 -> {
                if (len < 8) return null
                val rawIp = packet.copyOfRange(offset + 4, offset + 8)
                if (xor) {
                    rawIp[0] = (rawIp[0].toInt() xor ((MAGIC_COOKIE ushr 24) and 0xff)).toByte()
                    rawIp[1] = (rawIp[1].toInt() xor ((MAGIC_COOKIE ushr 16) and 0xff)).toByte()
                    rawIp[2] = (rawIp[2].toInt() xor ((MAGIC_COOKIE ushr 8) and 0xff)).toByte()
                    rawIp[3] = (rawIp[3].toInt() xor (MAGIC_COOKIE and 0xff)).toByte()
                }
                val ipStr = "${rawIp[0].toInt() and 0xff}." +
                    "${rawIp[1].toInt() and 0xff}." +
                    "${rawIp[2].toInt() and 0xff}." +
                    "${rawIp[3].toInt() and 0xff}"
                StunAddress(ip = ipStr, port = port, isIpv6 = false)
            }
            FAMILY_IPV6 -> {
                if (len < 20) return null
                val rawIp = packet.copyOfRange(offset + 4, offset + 20)
                if (xor) {
                    val mask = ByteArray(16)
                    mask[0] = ((MAGIC_COOKIE ushr 24) and 0xff).toByte()
                    mask[1] = ((MAGIC_COOKIE ushr 16) and 0xff).toByte()
                    mask[2] = ((MAGIC_COOKIE ushr 8) and 0xff).toByte()
                    mask[3] = (MAGIC_COOKIE and 0xff).toByte()
                    System.arraycopy(txId, 0, mask, 4, 12)
                    for (i in 0 until 16) {
                        rawIp[i] = (rawIp[i].toInt() xor mask[i].toInt()).toByte()
                    }
                }
                val hostAddr = InetAddress.getByAddress(rawIp).hostAddress ?: return null
                val canon = BaselineHash.canonicalizeIp(hostAddr) ?: hostAddr
                StunAddress(ip = canon, port = port, isIpv6 = !BaselineHash.isLikelyIpv4(canon))
            }
            else -> null
        }
    }

    private fun readU16(bytes: ByteArray, offset: Int): Int =
        ((bytes[offset].toInt() and 0xff) shl 8) or (bytes[offset + 1].toInt() and 0xff)

    private fun readU32(bytes: ByteArray, offset: Int): Int =
        ((bytes[offset].toInt() and 0xff) shl 24) or
            ((bytes[offset + 1].toInt() and 0xff) shl 16) or
            ((bytes[offset + 2].toInt() and 0xff) shl 8) or
            (bytes[offset + 3].toInt() and 0xff)
}
