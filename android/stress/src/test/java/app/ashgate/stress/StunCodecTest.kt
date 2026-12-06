package app.ashgate.stress

import app.ashgate.stress.net.StunCodec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class StunCodecTest {

    private val txId = byteArrayOf(
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65,
        0x76, 0x87.toByte(), 0x98.toByte(), 0xa9.toByte(), 0xba.toByte(), 0xcb.toByte()
    )

    @Test
    fun buildBindingRequestCreates20ByteRfc5389Header() {
        val req = StunCodec.buildBindingRequest(txId)
        assertEquals(20, req.size)
        // Message type = 0x0001 (Binding Request)
        assertEquals(0x00, req[0].toInt() and 0xff)
        assertEquals(0x01, req[1].toInt() and 0xff)
        // Message length = 0x0000
        assertEquals(0x00, req[2].toInt() and 0xff)
        assertEquals(0x00, req[3].toInt() and 0xff)
        // Magic cookie = 0x2112A442
        assertEquals(0x21, req[4].toInt() and 0xff)
        assertEquals(0x12, req[5].toInt() and 0xff)
        assertEquals(0xA4, req[6].toInt() and 0xff)
        assertEquals(0x42, req[7].toInt() and 0xff)
        // Transaction ID
        assertArrayEquals(txId, req.copyOfRange(8, 20))
    }

    @Test(expected = IllegalArgumentException::class)
    fun buildBindingRequestRejectsInvalidTxIdLength() {
        StunCodec.buildBindingRequest(ByteArray(8))
    }

    @Test
    fun parseBindingResponseDecodesXorMappedIpv4() {
        val rawIp = byteArrayOf(198.toByte(), 51, 100, 42)
        val cookieBytes = byteArrayOf(0x21, 0x12, 0xA4.toByte(), 0x42)
        val xorIp = ByteArray(4) { i -> (rawIp[i].toInt() xor cookieBytes[i].toInt()).toByte() }
        val port = 54321
        val xorPort = port xor 0x2112

        val attr = ByteArrayOutputStream().apply {
            write(0x00)
            write(0x01) // IPv4 family
            write((xorPort ushr 8) and 0xff)
            write(xorPort and 0xff)
            write(xorIp)
        }.toByteArray()

        val pkt = buildStunResponse(txId, listOf(0x0020 to attr))
        val parsed = StunCodec.parseBindingResponse(pkt, txId)
        assertNotNull(parsed)
        assertEquals("198.51.100.42", parsed!!.ip)
        assertEquals(54321, parsed.port)
        assertFalse(parsed.isIpv6)
    }

    @Test
    fun parseBindingResponseDecodesXorMappedIpv6() {
        val rawIp = byteArrayOf(
            0x20, 0x01, 0x0d, 0xb8.toByte(), 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0x00, 0x42
        )
        val mask = ByteArray(16).apply {
            this[0] = 0x21
            this[1] = 0x12
            this[2] = 0xA4.toByte()
            this[3] = 0x42
            System.arraycopy(txId, 0, this, 4, 12)
        }
        val xorIp = ByteArray(16) { i -> (rawIp[i].toInt() xor mask[i].toInt()).toByte() }
        val port = 12345
        val xorPort = port xor 0x2112

        val attr = ByteArrayOutputStream().apply {
            write(0x00)
            write(0x02) // IPv6 family
            write((xorPort ushr 8) and 0xff)
            write(xorPort and 0xff)
            write(xorIp)
        }.toByteArray()

        val pkt = buildStunResponse(txId, listOf(0x0020 to attr))
        val parsed = StunCodec.parseBindingResponse(pkt, txId)
        assertNotNull(parsed)
        assertEquals("2001:db8::42", parsed!!.ip)
        assertEquals(12345, parsed.port)
        assertTrue(parsed.isIpv6)
    }

    @Test
    fun parseBindingResponseFallsBackToMappedAddress() {
        val attr = byteArrayOf(
            0x00, 0x01, // IPv4
            (3478 ushr 8).toByte(), (3478 and 0xff).toByte(),
            203.toByte(), 0, 113, 5
        )
        val pkt = buildStunResponse(txId, listOf(0x0001 to attr))
        val parsed = StunCodec.parseBindingResponse(pkt, txId)
        assertNotNull(parsed)
        assertEquals("203.0.113.5", parsed!!.ip)
        assertEquals(3478, parsed.port)
        assertFalse(parsed.isIpv6)
    }

    @Test
    fun parseBindingResponseRejectsMismatchedTxIdAndMalformedPackets() {
        val attr = byteArrayOf(
            0x00, 0x01, 0x0d, 0x96.toByte(),
            203.toByte(), 0, 113, 5
        )
        val pkt = buildStunResponse(txId, listOf(0x0001 to attr))

        val wrongTx = txId.copyOf().apply { this[0] = (this[0].toInt() xor 0xff).toByte() }
        assertNull(StunCodec.parseBindingResponse(pkt, wrongTx))

        // Truncated packet (< 20 bytes)
        assertNull(StunCodec.parseBindingResponse(pkt.copyOf(10), txId))

        // Wrong message type (not 0x0101)
        val wrongType = pkt.copyOf().apply { this[0] = 0x01; this[1] = 0x11 }
        assertNull(StunCodec.parseBindingResponse(wrongType, txId))

        // Wrong magic cookie
        val wrongCookie = pkt.copyOf().apply { this[4] = 0x00 }
        assertNull(StunCodec.parseBindingResponse(wrongCookie, txId))

        // Truncated payload relative to declared msgLen
        val truncatedAttr = pkt.copyOf(pkt.size - 3)
        assertNull(StunCodec.parseBindingResponse(truncatedAttr, txId))
    }

    private fun buildStunResponse(tx: ByteArray, attrs: List<Pair<Int, ByteArray>>): ByteArray {
        val body = ByteArrayOutputStream()
        for ((type, value) in attrs) {
            body.write((type ushr 8) and 0xff)
            body.write(type and 0xff)
            body.write((value.size ushr 8) and 0xff)
            body.write(value.size and 0xff)
            body.write(value)
            val pad = (4 - (value.size % 4)) % 4
            repeat(pad) { body.write(0) }
        }
        val bodyBytes = body.toByteArray()

        val out = ByteArray(20 + bodyBytes.size)
        out[0] = 0x01
        out[1] = 0x01 // Binding Response
        out[2] = ((bodyBytes.size ushr 8) and 0xff).toByte()
        out[3] = (bodyBytes.size and 0xff).toByte()
        out[4] = 0x21
        out[5] = 0x12
        out[6] = 0xA4.toByte()
        out[7] = 0x42
        System.arraycopy(tx, 0, out, 8, 12)
        System.arraycopy(bodyBytes, 0, out, 20, bodyBytes.size)
        return out
    }
}
