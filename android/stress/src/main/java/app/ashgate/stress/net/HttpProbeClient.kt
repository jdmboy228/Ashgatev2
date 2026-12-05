package app.ashgate.stress.net

import app.ashgate.stress.model.BaselineHash
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.nio.charset.StandardCharsets
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

data class HttpResponse(
    val statusCode: Int,
    val body: String,
    val elapsedMs: Long,
    val error: String? = null
)

data class DownloadResult(
    val bytesRead: Long,
    val elapsedMs: Long,
    val statusCode: Int,
    val error: String? = null
)

/**
 * Pure JVM/Android HTTP/HTTPS, custom-SNI, DoH (RFC 8484), and DoT (RFC 7858) probe client.
 */
object HttpProbeClient {

    fun getText(
        url: String,
        timeoutMs: Int = 5000,
        freshConnection: Boolean = true
    ): HttpResponse {
        val startNs = System.nanoTime()
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(url).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                instanceFollowRedirects = true
                useCaches = false
                setRequestProperty("User-Agent", "AshgateStress/1.0")
                if (freshConnection) {
                    setRequestProperty("Connection", "close")
                }
            }
            val code = conn.responseCode
            val stream = if (code in 200..399) conn.inputStream else (conn.errorStream ?: conn.inputStream)
            val body = stream?.bufferedReader(StandardCharsets.UTF_8)?.use { it.readText() } ?: ""
            HttpResponse(
                statusCode = code,
                body = body,
                elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(0L)
            )
        } catch (e: Exception) {
            HttpResponse(
                statusCode = -1,
                body = "",
                elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(0L),
                error = e.message ?: e::class.java.simpleName
            )
        } finally {
            conn?.disconnect()
        }
    }

    /**
     * Connects to [ipLiteral]:[port] over TCP, wraps the socket in TLS with an explicit
     * [sniHost] (or no SNI if [sniHost] is blank), and sends a minimal HTTP/1.1 GET
     * request with `Host: [httpHost]` and `Connection: close`.
     */
    fun getWithCustomSni(
        ipLiteral: String,
        port: Int = 443,
        sniHost: String,
        httpHost: String = sniHost,
        path: String = "/cdn-cgi/trace",
        timeoutMs: Int = 5000
    ): HttpResponse {
        val startNs = System.nanoTime()
        var rawSocket: Socket? = null
        var sslSocket: SSLSocket? = null
        return try {
            val addr = resolveIpLiteralOrHost(ipLiteral)
            rawSocket = Socket().apply {
                connect(InetSocketAddress(addr, port), timeoutMs)
                soTimeout = timeoutMs
            }
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val peerHost = sniHost.trim().ifEmpty { ipLiteral }
            sslSocket = (factory.createSocket(rawSocket, peerHost, port, true) as SSLSocket).apply {
                soTimeout = timeoutMs
                val params = sslParameters
                if (sniHost.isNotBlank()) {
                    params.serverNames = listOf(SNIHostName(sniHost.trim()))
                    params.endpointIdentificationAlgorithm = "HTTPS"
                } else {
                    // Raw-IP conflict probe intentionally omits SNI; disable hostname check
                    // so we can read the trace response even when the default cert SAN differs.
                    params.serverNames = emptyList()
                    params.endpointIdentificationAlgorithm = null
                }
                sslParameters = params
                startHandshake()
            }

            val reqPath = if (path.startsWith("/")) path else "/$path"
            val hostHeader = httpHost.trim().ifEmpty { ipLiteral }
            val request = "GET $reqPath HTTP/1.1\r\n" +
                "Host: $hostHeader\r\n" +
                "User-Agent: AshgateStress/1.0\r\n" +
                "Accept: text/plain, */*\r\n" +
                "Connection: close\r\n\r\n"
            val out = sslSocket.outputStream
            out.write(request.toByteArray(StandardCharsets.US_ASCII))
            out.flush()

            val (code, body) = readHttp1Response(sslSocket.inputStream)
            HttpResponse(
                statusCode = code,
                body = body,
                elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(0L)
            )
        } catch (e: Exception) {
            HttpResponse(
                statusCode = -1,
                body = "",
                elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(0L),
                error = e.message ?: e::class.java.simpleName
            )
        } finally {
            try {
                sslSocket?.close()
            } catch (_: Exception) {
            }
            try {
                rawSocket?.close()
            } catch (_: Exception) {
            }
        }
    }

    fun postDoh(
        url: String,
        dnsQueryWire: ByteArray,
        timeoutMs: Int = 4000
    ): DnsPacket {
        var conn: HttpURLConnection? = null
        try {
            conn = (URL(url).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                useCaches = false
                setRequestProperty("Content-Type", "application/dns-message")
                setRequestProperty("Accept", "application/dns-message")
                setRequestProperty("Connection", "close")
            }
            conn.outputStream.use { it.write(dnsQueryWire) }
            val code = conn.responseCode
            require(code in 200..299) { "DoH HTTP $code" }
            val respBytes = conn.inputStream.use { it.readBytes() }
            return DnsWireCodec.parseResponse(respBytes)
        } finally {
            conn?.disconnect()
        }
    }

    fun queryDot(
        hostOrIp: String,
        sniHost: String?,
        port: Int = 853,
        dnsQueryWire: ByteArray,
        timeoutMs: Int = 4000
    ): DnsPacket {
        var rawSocket: Socket? = null
        var sslSocket: SSLSocket? = null
        try {
            val addr = resolveIpLiteralOrHost(hostOrIp)
            rawSocket = Socket().apply {
                connect(InetSocketAddress(addr, port), timeoutMs)
                soTimeout = timeoutMs
            }
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val peerHost = sniHost?.trim()?.takeIf { it.isNotEmpty() } ?: hostOrIp
            sslSocket = (factory.createSocket(rawSocket, peerHost, port, true) as SSLSocket).apply {
                soTimeout = timeoutMs
                if (!sniHost.isNullOrBlank()) {
                    val params = sslParameters
                    params.serverNames = listOf(SNIHostName(sniHost.trim()))
                    params.endpointIdentificationAlgorithm = "HTTPS"
                    sslParameters = params
                }
                startHandshake()
            }

            val out = sslSocket.outputStream
            out.write((dnsQueryWire.size ushr 8) and 0xff)
            out.write(dnsQueryWire.size and 0xff)
            out.write(dnsQueryWire)
            out.flush()

            val input = DataInputStream(sslSocket.inputStream)
            val respLen = input.readUnsignedShort()
            require(respLen in 12..65535) { "Invalid DoT response length: $respLen" }
            val respBytes = ByteArray(respLen)
            input.readFully(respBytes)
            return DnsWireCodec.parseResponse(respBytes)
        } finally {
            try {
                sslSocket?.close()
            } catch (_: Exception) {
            }
            try {
                rawSocket?.close()
            } catch (_: Exception) {
            }
        }
    }

    fun downloadBytes(
        url: String,
        maxBytes: Long,
        timeoutMs: Int = 15000
    ): DownloadResult {
        val startNs = System.nanoTime()
        var conn: HttpURLConnection? = null
        var totalRead = 0L
        var code = -1
        return try {
            conn = (URL(url).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                instanceFollowRedirects = true
                useCaches = false
                setRequestProperty("User-Agent", "AshgateStress/1.0")
                setRequestProperty("Connection", "close")
            }
            code = conn.responseCode
            if (code !in 200..299) {
                return DownloadResult(
                    bytesRead = 0L,
                    elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(0L),
                    statusCode = code,
                    error = "HTTP $code"
                )
            }
            val buf = ByteArray(8192)
            conn.inputStream.use { stream ->
                while (totalRead < maxBytes) {
                    val toRead = minOf(buf.size.toLong(), maxBytes - totalRead).toInt()
                    val n = stream.read(buf, 0, toRead)
                    if (n < 0) break
                    totalRead += n
                }
            }
            DownloadResult(
                bytesRead = totalRead,
                elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(0L),
                statusCode = code
            )
        } catch (e: Exception) {
            DownloadResult(
                bytesRead = totalRead,
                elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(0L),
                statusCode = code,
                error = e.message ?: e::class.java.simpleName
            )
        } finally {
            conn?.disconnect()
        }
    }

    private fun resolveIpLiteralOrHost(hostOrIp: String): InetAddress {
        val canon = BaselineHash.canonicalizeIp(hostOrIp)
        if (canon != null) {
            val v4 = BaselineHash.parseIpv4Bytes(canon)
            if (v4 != null) return InetAddress.getByAddress(v4)
            val v6 = BaselineHash.parseIpv6Bytes(canon)
            if (v6 != null) return InetAddress.getByAddress(v6)
        }
        return InetAddress.getByName(hostOrIp)
    }

    private fun readHttp1Response(input: InputStream): Pair<Int, String> {
        val raw = input.readBytes()
        val sep = findHeaderSeparator(raw)
        if (sep < 0) {
            return -1 to String(raw, StandardCharsets.UTF_8)
        }
        val headerText = String(raw, 0, sep, StandardCharsets.US_ASCII)
        val lines = headerText.split("\r\n")
        val statusCode = lines.firstOrNull()
            ?.split(' ')
            ?.getOrNull(1)
            ?.toIntOrNull()
            ?: -1
        val isChunked = lines.any {
            it.startsWith("Transfer-Encoding:", ignoreCase = true) &&
                it.contains("chunked", ignoreCase = true)
        }
        val bodyStart = sep + 4
        val bodyBytes = if (isChunked) {
            decodeChunked(raw, bodyStart)
        } else {
            raw.copyOfRange(bodyStart, raw.size)
        }
        return statusCode to String(bodyBytes, StandardCharsets.UTF_8)
    }

    private fun findHeaderSeparator(bytes: ByteArray): Int {
        for (i in 0 until bytes.size - 3) {
            if (bytes[i] == '\r'.code.toByte() &&
                bytes[i + 1] == '\n'.code.toByte() &&
                bytes[i + 2] == '\r'.code.toByte() &&
                bytes[i + 3] == '\n'.code.toByte()
            ) {
                return i
            }
        }
        return -1
    }

    private fun decodeChunked(raw: ByteArray, startOffset: Int): ByteArray {
        val out = ByteArrayOutputStream()
        var pos = startOffset
        while (pos < raw.size) {
            val lineEnd = findCrlf(raw, pos)
            if (lineEnd < 0) break
            val sizeLine = String(raw, pos, lineEnd - pos, StandardCharsets.US_ASCII)
                .substringBefore(';')
                .trim()
            val chunkSize = sizeLine.toIntOrNull(16) ?: break
            pos = lineEnd + 2
            if (chunkSize == 0) break
            val available = minOf(chunkSize, raw.size - pos)
            out.write(raw, pos, available)
            pos += available
            if (pos + 2 <= raw.size && raw[pos] == '\r'.code.toByte() && raw[pos + 1] == '\n'.code.toByte()) {
                pos += 2
            }
        }
        return out.toByteArray()
    }

    private fun findCrlf(bytes: ByteArray, start: Int): Int {
        for (i in start until bytes.size - 1) {
            if (bytes[i] == '\r'.code.toByte() && bytes[i + 1] == '\n'.code.toByte()) {
                return i
            }
        }
        return -1
    }
}
