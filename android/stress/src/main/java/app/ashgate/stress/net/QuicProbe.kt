package app.ashgate.stress.net

import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

data class QuicProbeResult(
    val target: String,
    val sni: String,
    val port: Int,
    val reachable: Boolean,
    val packetType: String? = null,
    val rttMs: Long = 0L,
    val error: String? = null
)

/**
 * Pure-Kotlin RFC 9000 / RFC 9001 QUIC v1 Initial packet generator and UDP prober.
 *
 * Encrypts a 1200-byte QUIC v1 Initial packet with Initial AEAD + Header Protection
 * containing a TLS 1.3 ClientHello with the specified SNI so real QUIC servers and
 * Xray's QUIC SNI sniffer can parse the SNI and reply with Initial / Retry / VersionNegotiation.
 */
object QuicProbe {
    private val INITIAL_SALT_V1 = byteArrayOf(
        0x38, 0x76, 0x2c, 0xf7.toByte(), 0xf5.toByte(), 0x59, 0x34, 0xb3.toByte(),
        0x4d, 0x17, 0x9a.toByte(), 0xe6.toByte(), 0xa4.toByte(), 0xc8.toByte(), 0x0c, 0xad.toByte(),
        0xcc.toByte(), 0xbb.toByte(), 0x7f, 0x0a
    )

    private const val TARGET_INITIAL_SIZE = 1200
    private const val AEAD_TAG_LEN = 16
    private val random = SecureRandom()

    fun probeQuicInitial(
        hostOrIp: String,
        sni: String,
        port: Int = 443,
        timeoutMs: Int = 3000
    ): QuicProbeResult {
        val startNs = System.nanoTime()
        return try {
            val targetAddr = InetAddress.getByName(hostOrIp)
            val dcid = ByteArray(8).also { random.nextBytes(it) }
            val scid = ByteArray(8).also { random.nextBytes(it) }
            val packet = buildInitialPacket(sni = sni, dcid = dcid, scid = scid)

            val socket = DatagramSocket()
            try {
                socket.soTimeout = timeoutMs
                socket.send(DatagramPacket(packet, packet.size, targetAddr, port))
                val buf = ByteArray(2048)
                val resp = DatagramPacket(buf, buf.size)
                socket.receive(resp)
                val rtt = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(0L)
                if (resp.length <= 0) {
                    return QuicProbeResult(hostOrIp, sni, port, reachable = false, rttMs = rtt, error = "Пустой ответ")
                }
                val first = resp.data[0].toInt() and 0xff
                val packetType = classifyResponsePacket(resp.data, resp.length)
                val isQuicLike = (first and 0x80) != 0 || (first and 0x40) != 0
                QuicProbeResult(
                    target = hostOrIp,
                    sni = sni,
                    port = port,
                    reachable = isQuicLike,
                    packetType = packetType,
                    rttMs = rtt,
                    error = if (isQuicLike) null else "Не-QUIC ответ"
                )
            } finally {
                socket.close()
            }
        } catch (e: Exception) {
            QuicProbeResult(
                target = hostOrIp,
                sni = sni,
                port = port,
                reachable = false,
                rttMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(0L),
                error = e.message ?: e::class.java.simpleName
            )
        }
    }

    internal fun buildInitialPacket(
        sni: String,
        dcid: ByteArray,
        scid: ByteArray
    ): ByteArray {
        require(dcid.size in 1..20) { "DCID length must be 1..20" }
        require(scid.size in 0..20) { "SCID length must be 0..20" }

        val clientHello = buildTls13ClientHello(sni = sni, scid = scid)
        val cryptoFrame = buildCryptoFrame(clientHello)

        // Header prefix before Length + PN:
        // firstByte(1) + version(4) + dcidLen(1) + dcid + scidLen(1) + scid + tokenLen(1)
        val headerPrefixLen = 1 + 4 + 1 + dcid.size + 1 + scid.size + 1
        // 2-byte varint Length + 2-byte Packet Number
        val lenFieldLen = 2
        val pnLen = 2
        val pnOffset = headerPrefixLen + lenFieldLen
        val plaintextLen = TARGET_INITIAL_SIZE - pnOffset - pnLen - AEAD_TAG_LEN
        require(plaintextLen >= cryptoFrame.size) {
            "ClientHello too large for 1200-byte QUIC Initial packet (${cryptoFrame.size} > $plaintextLen)"
        }

        val plaintext = ByteArray(plaintextLen) // zero-filled = QUIC PADDING frames (0x00)
        System.arraycopy(cryptoFrame, 0, plaintext, 0, cryptoFrame.size)

        val payloadPlusTagLen = pnLen + plaintext.size + AEAD_TAG_LEN
        val header = ByteArray(pnOffset + pnLen)
        var pos = 0
        // Long header (0x80), Fixed bit (0x40), Initial type (0x00), PN length = 2 bytes -> 0x01
        header[pos++] = (0xC0 or (pnLen - 1)).toByte()
        // Version 1 (0x00000001)
        header[pos++] = 0x00
        header[pos++] = 0x00
        header[pos++] = 0x00
        header[pos++] = 0x01
        header[pos++] = dcid.size.toByte()
        System.arraycopy(dcid, 0, header, pos, dcid.size)
        pos += dcid.size
        header[pos++] = scid.size.toByte()
        if (scid.isNotEmpty()) {
            System.arraycopy(scid, 0, header, pos, scid.size)
            pos += scid.size
        }
        // Token length = 0
        header[pos++] = 0x00
        // 2-byte varint Length (0x4000 | payloadPlusTagLen)
        header[pos++] = (0x40 or ((payloadPlusTagLen ushr 8) and 0x3f)).toByte()
        header[pos++] = (payloadPlusTagLen and 0xff).toByte()
        // Packet number = 1 (2 bytes: 0x00, 0x01)
        header[pos++] = 0x00
        header[pos] = 0x01

        // Derive RFC 9001 Client Initial keys
        val initialSecret = hkdfExtract(INITIAL_SALT_V1, dcid)
        val clientInitialSecret = hkdfExpandLabel(initialSecret, "client in", ByteArray(0), 32)
        val quicKey = hkdfExpandLabel(clientInitialSecret, "quic key", ByteArray(0), 16)
        val quicIv = hkdfExpandLabel(clientInitialSecret, "quic iv", ByteArray(0), 12)
        val quicHp = hkdfExpandLabel(clientInitialSecret, "quic hp", ByteArray(0), 16)

        // AEAD nonce = quicIv XOR padded packet number (pn = 1 -> last byte XOR 1)
        val nonce = quicIv.copyOf()
        nonce[nonce.size - 1] = (nonce[nonce.size - 1].toInt() xor 0x01).toByte()

        val aeadCipher = Cipher.getInstance("AES/GCM/NoPadding")
        aeadCipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(quicKey, "AES"),
            GCMParameterSpec(128, nonce)
        )
        aeadCipher.updateAAD(header)
        val ciphertext = aeadCipher.doFinal(plaintext)

        val packet = ByteArray(header.size + ciphertext.size)
        System.arraycopy(header, 0, packet, 0, header.size)
        System.arraycopy(ciphertext, 0, packet, header.size, ciphertext.size)

        // Header Protection (RFC 9001 §5.4): sample starts at pnOffset + 4
        val sampleOffset = pnOffset + 4
        val sample = packet.copyOfRange(sampleOffset, sampleOffset + 16)
        val hpCipher = Cipher.getInstance("AES/ECB/NoPadding")
        hpCipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(quicHp, "AES"))
        val mask = hpCipher.doFinal(sample)

        packet[0] = (packet[0].toInt() xor (mask[0].toInt() and 0x0f)).toByte()
        for (i in 0 until pnLen) {
            packet[pnOffset + i] = (packet[pnOffset + i].toInt() xor (mask[1 + i].toInt() and 0xff)).toByte()
        }
        return packet
    }

    private fun buildCryptoFrame(data: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(data.size + 4)
        out.write(0x06) // CRYPTO frame type
        out.write(0x00) // offset = 0
        writeVarInt(out, data.size)
        out.write(data)
        return out.toByteArray()
    }

    private fun buildTls13ClientHello(sni: String, scid: ByteArray): ByteArray {
        val sniBytes = sni.trim().toByteArray(StandardCharsets.UTF_8)
        val ext = ByteArrayOutputStream(192)

        // 1. server_name (0x0000)
        if (sniBytes.isNotEmpty()) {
            val sniPayload = ByteArrayOutputStream()
            writeU16(sniPayload, 3 + sniBytes.size) // server_name_list length
            sniPayload.write(0x00) // host_name
            writeU16(sniPayload, sniBytes.size)
            sniPayload.write(sniBytes)
            writeExtension(ext, 0x0000, sniPayload.toByteArray())
        }

        // 2. supported_groups (0x000a): x25519 (0x001d), secp256r1 (0x0017)
        writeExtension(ext, 0x000a, byteArrayOf(0x00, 0x04, 0x00, 0x1d, 0x00, 0x17))

        // 3. signature_algorithms (0x000d): ecdsa_secp256r1_sha256 (0x0403), rsa_pss_rsae_sha256 (0x0804)
        writeExtension(ext, 0x000d, byteArrayOf(0x00, 0x04, 0x04, 0x03, 0x08, 0x04))

        // 4. ALPN (0x0010): "h3"
        writeExtension(ext, 0x0010, byteArrayOf(0x00, 0x03, 0x02, 'h'.code.toByte(), '3'.code.toByte()))

        // 5. supported_versions (0x002b): TLS 1.3 (0x0304)
        writeExtension(ext, 0x002b, byteArrayOf(0x02, 0x03, 0x04))

        // 6. key_share (0x0033): x25519 (0x001d) with 32 random bytes
        val ks = ByteArrayOutputStream(40)
        writeU16(ks, 36) // client_shares length
        writeU16(ks, 0x001d) // x25519
        writeU16(ks, 32)
        ks.write(ByteArray(32).also { random.nextBytes(it) })
        writeExtension(ext, 0x0033, ks.toByteArray())

        // 7. quic_transport_parameters (0x0039)
        val tp = ByteArrayOutputStream(32)
        // max_idle_timeout (0x01) = 10000 ms
        writeTransportParamVarInt(tp, 0x01, 10_000)
        // initial_max_data (0x04) = 1048576
        writeTransportParamVarInt(tp, 0x04, 1_048_576)
        // initial_source_connection_id (0x0f) = scid
        tp.write(0x0f)
        writeVarInt(tp, scid.size)
        tp.write(scid)
        writeExtension(ext, 0x0039, tp.toByteArray())

        val extBytes = ext.toByteArray()

        val body = ByteArrayOutputStream(256)
        // legacy_version TLS 1.2 (0x0303)
        writeU16(body, 0x0303)
        // random (32 bytes)
        body.write(ByteArray(32).also { random.nextBytes(it) })
        // legacy_session_id (0 bytes)
        body.write(0x00)
        // cipher_suites: TLS_AES_128_GCM_SHA256 (0x1301), TLS_CHACHA20_POLY1305_SHA256 (0x1303)
        writeU16(body, 4)
        writeU16(body, 0x1301)
        writeU16(body, 0x1303)
        // legacy_compression_methods: [0x01, 0x00]
        body.write(0x01)
        body.write(0x00)
        // extensions
        writeU16(body, extBytes.size)
        body.write(extBytes)

        val bodyBytes = body.toByteArray()
        val handshake = ByteArrayOutputStream(4 + bodyBytes.size)
        handshake.write(0x01) // ClientHello
        handshake.write((bodyBytes.size ushr 16) and 0xff)
        handshake.write((bodyBytes.size ushr 8) and 0xff)
        handshake.write(bodyBytes.size and 0xff)
        handshake.write(bodyBytes)
        return handshake.toByteArray()
    }

    private fun classifyResponsePacket(data: ByteArray, length: Int): String {
        if (length < 5) return "short"
        val first = data[0].toInt() and 0xff
        if ((first and 0x80) == 0) return "ShortHeader"
        val version = ((data[1].toInt() and 0xff) shl 24) or
            ((data[2].toInt() and 0xff) shl 16) or
            ((data[3].toInt() and 0xff) shl 8) or
            (data[4].toInt() and 0xff)
        if (version == 0) return "VersionNegotiation"
        return when ((first ushr 4) and 0x03) {
            0 -> "Initial"
            1 -> "0-RTT"
            2 -> "Handshake"
            3 -> "Retry"
            else -> "LongHeader"
        }
    }

    private fun hkdfExtract(salt: ByteArray, ikm: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(salt, "HmacSHA256"))
        return mac.doFinal(ikm)
    }

    private fun hkdfExpandLabel(
        secret: ByteArray,
        label: String,
        context: ByteArray,
        length: Int
    ): ByteArray {
        val fullLabel = ("tls13 $label").toByteArray(StandardCharsets.US_ASCII)
        val hkdfLabel = ByteArrayOutputStream(4 + fullLabel.size + context.size)
        writeU16(hkdfLabel, length)
        hkdfLabel.write(fullLabel.size)
        hkdfLabel.write(fullLabel)
        hkdfLabel.write(context.size)
        hkdfLabel.write(context)
        return hkdfExpand(secret, hkdfLabel.toByteArray(), length)
    }

    private fun hkdfExpand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        val keySpec = SecretKeySpec(prk, "HmacSHA256")
        val out = ByteArray(length)
        var t = ByteArray(0)
        var offset = 0
        var counter = 1
        while (offset < length) {
            mac.init(keySpec)
            mac.update(t)
            mac.update(info)
            mac.update(counter.toByte())
            t = mac.doFinal()
            val copyLen = minOf(t.size, length - offset)
            System.arraycopy(t, 0, out, offset, copyLen)
            offset += copyLen
            counter++
        }
        return out
    }

    private fun writeTransportParamVarInt(out: ByteArrayOutputStream, id: Int, value: Int) {
        val valBuf = ByteArrayOutputStream(4)
        writeVarInt(valBuf, value)
        val valBytes = valBuf.toByteArray()
        writeVarInt(out, id)
        writeVarInt(out, valBytes.size)
        out.write(valBytes)
    }

    private fun writeExtension(out: ByteArrayOutputStream, type: Int, data: ByteArray) {
        writeU16(out, type)
        writeU16(out, data.size)
        out.write(data)
    }

    private fun writeVarInt(out: ByteArrayOutputStream, value: Int) {
        when {
            value < 64 -> out.write(value)
            value < 16384 -> {
                out.write(0x40 or ((value ushr 8) and 0x3f))
                out.write(value and 0xff)
            }
            else -> {
                out.write(0x80 or ((value ushr 24) and 0x3f))
                out.write((value ushr 16) and 0xff)
                out.write((value ushr 8) and 0xff)
                out.write(value and 0xff)
            }
        }
    }

    private fun writeU16(out: ByteArrayOutputStream, value: Int) {
        out.write((value ushr 8) and 0xff)
        out.write(value and 0xff)
    }
}
