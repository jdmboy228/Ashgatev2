package app.ashgate.stress.net

import app.ashgate.stress.model.BaselineHash
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets

data class DnsPacket(
    val id: Int,
    val rcode: Int,
    val aRecords: List<String>,
    val aaaaRecords: List<String>,
    val txtRecords: List<String>
)

/**
 * Pure-Kotlin RFC 1035 DNS wire-format encoder/decoder and raw UDP/TCP :53 client.
 */
object DnsWireCodec {
    const val QTYPE_A = 1
    const val QTYPE_TXT = 16
    const val QTYPE_AAAA = 28
    const val QCLASS_IN = 1
    const val RCODE_NOERROR = 0
    const val RCODE_NXDOMAIN = 3

    private const val MAX_COMPRESSION_JUMPS = 16

    fun buildQuery(id: Int, domain: String, qType: Int): ByteArray {
        val cleanDomain = domain.trim().trimEnd('.')
        require(cleanDomain.isNotEmpty()) { "Domain must not be empty" }

        val out = ByteArrayOutputStream(64)
        // Header: ID, Flags (RD=1 -> 0x0100), QDCOUNT=1, AN/NS/AR=0
        writeU16(out, id and 0xffff)
        writeU16(out, 0x0100)
        writeU16(out, 1)
        writeU16(out, 0)
        writeU16(out, 0)
        writeU16(out, 0)

        for (label in cleanDomain.split('.')) {
            val labelBytes = label.toByteArray(StandardCharsets.UTF_8)
            require(labelBytes.isNotEmpty() && labelBytes.size <= 63) {
                "Invalid DNS label length in domain: $domain"
            }
            out.write(labelBytes.size)
            out.write(labelBytes)
        }
        out.write(0)
        writeU16(out, qType and 0xffff)
        writeU16(out, QCLASS_IN)
        return out.toByteArray()
    }

    fun parseResponse(packet: ByteArray): DnsPacket {
        require(packet.size >= 12) { "DNS packet too short: ${packet.size} bytes" }

        val id = readU16(packet, 0)
        val flags = readU16(packet, 2)
        val rcode = flags and 0x0f
        val qdCount = readU16(packet, 4)
        val anCount = readU16(packet, 6)

        var offset = 12
        repeat(qdCount) {
            offset = skipName(packet, offset)
            require(offset + 4 <= packet.size) { "Truncated DNS question section" }
            offset += 4
        }

        val aRecords = mutableListOf<String>()
        val aaaaRecords = mutableListOf<String>()
        val txtRecords = mutableListOf<String>()

        repeat(anCount) {
            if (offset >= packet.size) return@repeat
            offset = skipName(packet, offset)
            require(offset + 10 <= packet.size) { "Truncated DNS answer header" }
            val rType = readU16(packet, offset)
            val rClass = readU16(packet, offset + 2)
            // skip TTL (4 bytes)
            val rdLength = readU16(packet, offset + 8)
            offset += 10
            require(offset + rdLength <= packet.size) { "Truncated DNS answer rdata" }

            if (rClass == QCLASS_IN) {
                when (rType) {
                    QTYPE_A -> if (rdLength == 4) {
                        val ip = "${packet[offset].toInt() and 0xff}." +
                            "${packet[offset + 1].toInt() and 0xff}." +
                            "${packet[offset + 2].toInt() and 0xff}." +
                            "${packet[offset + 3].toInt() and 0xff}"
                        aRecords += ip
                    }
                    QTYPE_AAAA -> if (rdLength == 16) {
                        val raw = packet.copyOfRange(offset, offset + 16)
                        val hostAddr = InetAddress.getByAddress(raw).hostAddress
                        if (hostAddr != null) {
                            aaaaRecords += (BaselineHash.canonicalizeIp(hostAddr) ?: hostAddr)
                        }
                    }
                    QTYPE_TXT -> {
                        val txt = parseTxtRdata(packet, offset, rdLength)
                        if (txt != null) txtRecords += txt
                    }
                }
            }
            offset += rdLength
        }

        return DnsPacket(
            id = id,
            rcode = rcode,
            aRecords = aRecords,
            aaaaRecords = aaaaRecords,
            txtRecords = txtRecords
        )
    }

    fun queryUdp(
        serverIp: String,
        port: Int = 53,
        domain: String,
        qType: Int,
        timeoutMs: Int = 3500
    ): DnsPacket {
        val queryId = ((System.nanoTime() xor domain.hashCode().toLong()) and 0xffffL).toInt()
        val wire = buildQuery(queryId, domain, qType)
        val addr = resolveIpLiteralOrHost(serverIp)
        val socket = DatagramSocket()
        return try {
            socket.soTimeout = timeoutMs
            socket.send(DatagramPacket(wire, wire.size, addr, port))
            val buf = ByteArray(4096)
            val resp = DatagramPacket(buf, buf.size)
            socket.receive(resp)
            parseResponse(resp.data.copyOf(resp.length))
        } finally {
            socket.close()
        }
    }

    fun queryTcp(
        serverIp: String,
        port: Int = 53,
        domain: String,
        qType: Int,
        timeoutMs: Int = 3500
    ): DnsPacket {
        val queryId = ((System.nanoTime() xor domain.hashCode().toLong()) and 0xffffL).toInt()
        val wire = buildQuery(queryId, domain, qType)
        val addr = resolveIpLiteralOrHost(serverIp)
        val socket = Socket()
        return try {
            socket.connect(InetSocketAddress(addr, port), timeoutMs)
            socket.soTimeout = timeoutMs
            val out = socket.getOutputStream()
            out.write((wire.size ushr 8) and 0xff)
            out.write(wire.size and 0xff)
            out.write(wire)
            out.flush()

            val input = DataInputStream(socket.getInputStream())
            val respLen = input.readUnsignedShort()
            require(respLen in 12..65535) { "Invalid TCP DNS response length: $respLen" }
            val respBytes = ByteArray(respLen)
            input.readFully(respBytes)
            parseResponse(respBytes)
        } finally {
            socket.close()
        }
    }

    private fun resolveIpLiteralOrHost(serverIp: String): InetAddress {
        val canon = BaselineHash.canonicalizeIp(serverIp)
        if (canon != null) {
            val v4 = BaselineHash.parseIpv4Bytes(canon)
            if (v4 != null) return InetAddress.getByAddress(v4)
            val v6 = BaselineHash.parseIpv6Bytes(canon)
            if (v6 != null) return InetAddress.getByAddress(v6)
        }
        return InetAddress.getByName(serverIp)
    }

    private fun skipName(packet: ByteArray, startOffset: Int): Int {
        var offset = startOffset
        var endOffset = -1
        var jumps = 0
        val visited = HashSet<Int>()
        while (true) {
            require(offset < packet.size) { "DNS name exceeds packet bounds" }
            val len = packet[offset].toInt() and 0xff
            if (len == 0) {
                return if (endOffset != -1) endOffset else offset + 1
            }
            if ((len and 0xc0) == 0xc0) {
                require(offset + 1 < packet.size) { "Truncated DNS compression pointer" }
                val ptr = ((len and 0x3f) shl 8) or (packet[offset + 1].toInt() and 0xff)
                require(ptr < packet.size) { "DNS compression pointer out of bounds: $ptr" }
                require(ptr != offset) { "DNS compression pointer loop detected" }
                require(visited.add(ptr)) { "DNS compression pointer loop detected" }
                jumps++
                require(jumps <= MAX_COMPRESSION_JUMPS) { "Too many DNS compression jumps" }
                if (endOffset == -1) {
                    endOffset = offset + 2
                }
                offset = ptr
                continue
            }
            require((len and 0xc0) == 0) { "Invalid DNS label type bits: $len" }
            offset += 1 + len
        }
    }

    private fun parseTxtRdata(packet: ByteArray, startOffset: Int, rdLength: Int): String? {
        val end = startOffset + rdLength
        var pos = startOffset
        val sb = StringBuilder()
        while (pos < end) {
            val chunkLen = packet[pos++].toInt() and 0xff
            if (pos + chunkLen > end) break
            sb.append(String(packet, pos, chunkLen, StandardCharsets.UTF_8))
            pos += chunkLen
        }
        return sb.toString()
    }

    private fun writeU16(out: ByteArrayOutputStream, value: Int) {
        out.write((value ushr 8) and 0xff)
        out.write(value and 0xff)
    }

    private fun readU16(bytes: ByteArray, offset: Int): Int =
        ((bytes[offset].toInt() and 0xff) shl 8) or (bytes[offset + 1].toInt() and 0xff)
}
