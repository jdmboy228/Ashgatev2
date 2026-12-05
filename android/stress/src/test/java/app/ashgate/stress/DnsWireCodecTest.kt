package app.ashgate.stress

import app.ashgate.stress.net.DnsWireCodec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets

class DnsWireCodecTest {

    @Test
    fun buildQueryEncodesHeaderQnameAndTypesCorrectly() {
        val wireA = DnsWireCodec.buildQuery(0x1234, "ya.ru.", DnsWireCodec.QTYPE_A)
        assertEquals(23, wireA.size)
        // ID = 0x1234
        assertEquals(0x12, wireA[0].toInt() and 0xff)
        assertEquals(0x34, wireA[1].toInt() and 0xff)
        // Flags = 0x0100 (RD=1)
        assertEquals(0x01, wireA[2].toInt() and 0xff)
        assertEquals(0x00, wireA[3].toInt() and 0xff)
        // QDCOUNT = 1
        assertEquals(0x00, wireA[4].toInt() and 0xff)
        assertEquals(0x01, wireA[5].toInt() and 0xff)
        // QNAME = 2ya2ru0
        assertEquals(2, wireA[12].toInt() and 0xff)
        assertEquals('y'.code, wireA[13].toInt() and 0xff)
        assertEquals('a'.code, wireA[14].toInt() and 0xff)
        assertEquals(2, wireA[15].toInt() and 0xff)
        assertEquals('r'.code, wireA[16].toInt() and 0xff)
        assertEquals('u'.code, wireA[17].toInt() and 0xff)
        assertEquals(0, wireA[18].toInt() and 0xff)
        // QTYPE = A (1), QCLASS = IN (1)
        assertEquals(1, wireA[20].toInt() and 0xff)
        assertEquals(1, wireA[22].toInt() and 0xff)

        val wireAaaa = DnsWireCodec.buildQuery(0xabcd, "cloudflare.com", DnsWireCodec.QTYPE_AAAA)
        assertEquals(DnsWireCodec.QTYPE_AAAA, wireAaaa[wireAaaa.size - 3].toInt() and 0xff)

        val wireTxt = DnsWireCodec.buildQuery(0x0001, "google.com", DnsWireCodec.QTYPE_TXT)
        assertEquals(DnsWireCodec.QTYPE_TXT, wireTxt[wireTxt.size - 3].toInt() and 0xff)
    }

    @Test(expected = IllegalArgumentException::class)
    fun buildQueryRejectsEmptyDomain() {
        DnsWireCodec.buildQuery(1, "   ", DnsWireCodec.QTYPE_A)
    }

    @Test
    fun parseResponseDecodesARecordWithCompressionPointer() {
        val pkt = buildSyntheticResponse(
            id = 0x4242,
            rcode = DnsWireCodec.RCODE_NOERROR,
            domain = "example.com",
            qType = DnsWireCodec.QTYPE_A,
            answers = listOf(
                AnswerSpec(
                    useCompressionPointer = true,
                    rType = DnsWireCodec.QTYPE_A,
                    rdata = byteArrayOf(198.toByte(), 51, 100, 42)
                )
            )
        )

        val parsed = DnsWireCodec.parseResponse(pkt)
        assertEquals(0x4242, parsed.id)
        assertEquals(DnsWireCodec.RCODE_NOERROR, parsed.rcode)
        assertEquals(listOf("198.51.100.42"), parsed.aRecords)
        assertTrue(parsed.aaaaRecords.isEmpty())
        assertTrue(parsed.txtRecords.isEmpty())
    }

    @Test
    fun parseResponseDecodesAaaaAndMultiChunkTxt() {
        val v6Bytes = byteArrayOf(
            0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x11
        )
        val txtRdata = ByteArrayOutputStream().apply {
            val c1 = "hello ".toByteArray(StandardCharsets.UTF_8)
            val c2 = "world".toByteArray(StandardCharsets.UTF_8)
            write(c1.size)
            write(c1)
            write(c2.size)
            write(c2)
        }.toByteArray()

        val pkt = buildSyntheticResponse(
            id = 0x7788,
            rcode = DnsWireCodec.RCODE_NOERROR,
            domain = "test.example.org",
            qType = DnsWireCodec.QTYPE_AAAA,
            answers = listOf(
                AnswerSpec(useCompressionPointer = true, rType = DnsWireCodec.QTYPE_AAAA, rdata = v6Bytes),
                AnswerSpec(useCompressionPointer = true, rType = DnsWireCodec.QTYPE_TXT, rdata = txtRdata)
            )
        )

        val parsed = DnsWireCodec.parseResponse(pkt)
        assertEquals(0x7788, parsed.id)
        assertEquals(listOf("2606:4700:4700::1111"), parsed.aaaaRecords)
        assertEquals(listOf("hello world"), parsed.txtRecords)
    }

    @Test
    fun parseResponseHandlesNodataAndNxdomain() {
        val nodata = buildSyntheticResponse(
            id = 0x1111,
            rcode = DnsWireCodec.RCODE_NOERROR,
            domain = "cloudflare.com",
            qType = DnsWireCodec.QTYPE_AAAA,
            answers = emptyList()
        )
        val parsedNodata = DnsWireCodec.parseResponse(nodata)
        assertEquals(DnsWireCodec.RCODE_NOERROR, parsedNodata.rcode)
        assertTrue(parsedNodata.aaaaRecords.isEmpty())

        val nxdomain = buildSyntheticResponse(
            id = 0x2222,
            rcode = DnsWireCodec.RCODE_NXDOMAIN,
            domain = "nonexistent.example.com",
            qType = DnsWireCodec.QTYPE_A,
            answers = emptyList()
        )
        val parsedNx = DnsWireCodec.parseResponse(nxdomain)
        assertEquals(DnsWireCodec.RCODE_NXDOMAIN, parsedNx.rcode)
        assertTrue(parsedNx.aRecords.isEmpty())
    }

    @Test(expected = IllegalArgumentException::class)
    fun parseResponseRejectsSelfLoopCompressionPointerWithoutHanging() {
        val pkt = ByteArray(20)
        pkt[0] = 0x12
        pkt[1] = 0x34
        pkt[2] = 0x81.toByte()
        pkt[3] = 0x80.toByte()
        pkt[5] = 0x01 // QDCOUNT = 1
        // Question QNAME at offset 12: 0xC0 0x0C pointing to offset 12 itself!
        pkt[12] = 0xC0.toByte()
        pkt[13] = 0x0C
        pkt[15] = 0x01
        pkt[17] = 0x01
        DnsWireCodec.parseResponse(pkt)
    }

    @Test(expected = IllegalArgumentException::class)
    fun parseResponseRejectsMutualLoopCompressionPointersWithoutHanging() {
        val out = ByteArrayOutputStream()
        // Header: id=1, flags=0x8180, qd=1, an=1, ns=0, ar=0
        writeU16(out, 1)
        writeU16(out, 0x8180)
        writeU16(out, 1)
        writeU16(out, 1)
        writeU16(out, 0)
        writeU16(out, 0)
        // Question at offset 12: "abc" (4 bytes) + 0x00 (1 byte) + QTYPE(2) + QCLASS(2) -> ends at offset 21
        out.write(3)
        out.write("abc".toByteArray(StandardCharsets.US_ASCII))
        out.write(0)
        writeU16(out, DnsWireCodec.QTYPE_A)
        writeU16(out, DnsWireCodec.QCLASS_IN)
        // Answer at offset 21: pointer to 23 (0xC0 0x17) -> at offset 23: pointer to 21 (0xC0 0x15)
        out.write(0xC0)
        out.write(23)
        out.write(0xC0)
        out.write(21)
        DnsWireCodec.parseResponse(out.toByteArray())
    }

    @Test(expected = IllegalArgumentException::class)
    fun parseResponseRejectsOutOfBoundsCompressionPointer() {
        val out = ByteArrayOutputStream()
        writeU16(out, 1)
        writeU16(out, 0x8180)
        writeU16(out, 1)
        writeU16(out, 0)
        writeU16(out, 0)
        writeU16(out, 0)
        out.write(0xC0)
        out.write(0xFF)
        writeU16(out, DnsWireCodec.QTYPE_A)
        writeU16(out, DnsWireCodec.QCLASS_IN)
        DnsWireCodec.parseResponse(out.toByteArray())
    }

    private data class AnswerSpec(
        val useCompressionPointer: Boolean,
        val rType: Int,
        val rdata: ByteArray
    )

    private fun buildSyntheticResponse(
        id: Int,
        rcode: Int,
        domain: String,
        qType: Int,
        answers: List<AnswerSpec>
    ): ByteArray {
        val out = ByteArrayOutputStream()
        writeU16(out, id)
        writeU16(out, 0x8180 or (rcode and 0x0f))
        writeU16(out, 1) // QDCOUNT
        writeU16(out, answers.size) // ANCOUNT
        writeU16(out, 0)
        writeU16(out, 0)

        for (label in domain.split('.')) {
            val b = label.toByteArray(StandardCharsets.UTF_8)
            out.write(b.size)
            out.write(b)
        }
        out.write(0)
        writeU16(out, qType)
        writeU16(out, DnsWireCodec.QCLASS_IN)

        for (ans in answers) {
            if (ans.useCompressionPointer) {
                out.write(0xC0)
                out.write(0x0C) // points to offset 12 (Question QNAME)
            } else {
                out.write(0)
            }
            writeU16(out, ans.rType)
            writeU16(out, DnsWireCodec.QCLASS_IN)
            // TTL = 60
            out.write(0)
            out.write(0)
            out.write(0)
            out.write(60)
            writeU16(out, ans.rdata.size)
            out.write(ans.rdata)
        }
        return out.toByteArray()
    }

    private fun writeU16(out: ByteArrayOutputStream, value: Int) {
        out.write((value ushr 8) and 0xff)
        out.write(value and 0xff)
    }
}
