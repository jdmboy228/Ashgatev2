package io.ashgate.android

import android.content.Context
import io.ashgate.mobile.Mobile
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

object ProfileImporter {
    data class ImportResult(val count: Int, val firstName: String, val changedIds: Set<String>)

    fun importQr(ctx: Context, raw: String): ImportResult {
        var type = "unknown"
        try {
            val payload = ProfileQr.parse(raw)
            type = when (payload) {
                is QrPayload.Invalid -> "invalid"
                is QrPayload.InsecureSubscription -> "insecure_subscription"
                is QrPayload.VlessLink -> "vless"
                is QrPayload.Subscription -> "subscription"
                is QrPayload.Proxy -> payload.kind
            }
            AppLog.i(LogCategory.UI, "qr import", mapOf("type" to type))
            val found: List<JSONObject> = when (payload) {
                is QrPayload.Invalid -> throw Exception(ctx.getString(R.string.qr_invalid))
                is QrPayload.InsecureSubscription -> throw Exception(ctx.getString(R.string.sub_insecure))
                is QrPayload.VlessLink -> listOf(JSONObject(Mobile.parseLink(payload.link)))
                is QrPayload.Subscription -> {
                    val arr = JSONArray(Mobile.parseSubscription(download(ctx, payload.url)))
                    List(arr.length()) { arr.getJSONObject(it) }
                }
                is QrPayload.Proxy -> listOf(
                    JSONObject(
                        Mobile.parseProxy(
                            payload.kind, payload.name, payload.host, payload.port.toLong(), payload.user, payload.pass,
                        ),
                    ),
                )
            }
            val result = saveProfiles(ctx, found, null)
            AppLog.i(
                LogCategory.UI,
                "qr imported",
                mapOf("type" to type, "count" to result.count, "changed" to result.changedIds.size),
            )
            return result
        } catch (e: Exception) {
            // The raw QR text (a link, a UUID, a password) never reaches the log.
            AppLog.w(LogCategory.ERROR, "qr import failed", mapOf("type" to type), throwable = e)
            throw e
        }
    }

    fun importForm(
        ctx: Context,
        isVless: Boolean,
        pasted: String,
        proxyKind: String,
        name: String,
        host: String,
        port: Long,
        user: String,
        pass: String,
        editedId: String?,
    ): ImportResult {
        val mode = if (editedId == null) "create" else "edit"
        var type = if (isVless) "vless" else proxyKind
        try {
            val found: List<JSONObject> = when {
                !isVless -> listOf(
                    JSONObject(
                        Mobile.parseProxy(
                            proxyKind, name, host, port, user, pass,
                        ),
                    ),
                )
                else -> when (ProfileInput.kind(pasted)) {
                    ProfileInput.Kind.INSECURE_SUBSCRIPTION -> {
                        type = "insecure_subscription"
                        throw Exception(ctx.getString(R.string.sub_insecure))
                    }
                    ProfileInput.Kind.SUBSCRIPTION -> {
                        type = "subscription"
                        val arr = JSONArray(Mobile.parseSubscription(download(ctx, pasted)))
                        List(arr.length()) { arr.getJSONObject(it) }
                    }
                    ProfileInput.Kind.LINK -> listOf(JSONObject(Mobile.parseLink(pasted)))
                }
            }
            val result = saveProfiles(ctx, found, editedId)
            AppLog.i(
                LogCategory.UI,
                "profile import",
                mapOf(
                    "type" to type,
                    "mode" to mode,
                    "count" to result.count,
                    "changed" to result.changedIds.size,
                ),
            )
            return result
        } catch (e: Exception) {
            // The pasted link, the subscription URL and the password never reach the log.
            AppLog.w(
                LogCategory.ERROR,
                "profile import failed",
                mapOf("type" to type, "mode" to mode),
                throwable = e,
            )
            throw e
        }
    }

    private fun saveProfiles(ctx: Context, found: List<JSONObject>, editedId: String?): ImportResult {
        if (found.isEmpty()) return ImportResult(0, "", emptySet())
        val saved = Store.profiles(ctx)
            .mapNotNull { p ->
                val k = p.optString("kind").ifEmpty { "vless" }
                ProfileQr.profileKey(k, p.optString("link"), p.optString("host"), p.optInt("port"), p.optString("user"))
                    ?.let { it to p.getString("id") }
            }
            .groupBy({ it.first }, { it.second })
        val incomingKeys = found.map { p ->
            val k = p.optString("kind").ifEmpty { "vless" }
            ProfileQr.profileKey(k, p.optString("link"), p.optString("host"), p.optInt("port"), p.optString("user"))
        }
        val ids = ProfileInput.ids(saved, incomingKeys, editedId)
        found.forEachIndexed { i, p -> ids[i]?.let { p.put("id", it) } }
        Store.putAll(ctx, found)
        if (editedId != null) {
            ProfileInput.duplicateOnEdit(saved, incomingKeys, ids, editedId)?.let { Store.delete(ctx, it) }
        }
        val changedIds = found.map { it.getString("id") }.toSet()
        reconnectIfNeeded(ctx, changedIds)
        return ImportResult(found.size, found.first().optString("name"), changedIds)
    }

    fun reconnectIfNeeded(ctx: Context, changedIds: Set<String>) {
        if (TunnelService.state != TunnelService.State.OFF && Store.selectedId(ctx)?.let { it in changedIds } == true) {
            TunnelService.connect(ctx)
        }
    }

    private fun download(ctx: Context, address: String): ByteArray {
        val startedAt = System.currentTimeMillis()
        var host = ""
        var statusCode = -1
        try {
            // Only the masked host is logged: the path of a subscription URL is its token.
            host = LogSanitizer.maskHost(URL(address).host ?: "")
            AppLog.i(LogCategory.NET, "subscription download", mapOf("host" to host))
            val conn = URL(address).openConnection() as HttpURLConnection
            conn.connectTimeout = 15_000
            conn.readTimeout = 15_000
            // Запрещаем авто-редиректы, чтобы токен подписки в URL не утёк на сторонний хост.
            conn.instanceFollowRedirects = false
            try {
                statusCode = conn.responseCode
                if (statusCode != 200) throw Exception()
                val bytes = conn.inputStream.use { readAtMost(it, 1 shl 20) }
                AppLog.i(
                    LogCategory.NET,
                    "subscription downloaded",
                    mapOf(
                        "host" to host,
                        "statusCode" to statusCode,
                        "bytes" to bytes.size,
                        "durationMs" to (System.currentTimeMillis() - startedAt),
                    ),
                )
                return bytes
            } finally {
                conn.disconnect()
            }
        } catch (e: Exception) {
            AppLog.w(
                LogCategory.NET,
                "subscription download failed",
                mapOf(
                    "host" to host,
                    "statusCode" to statusCode,
                    "durationMs" to (System.currentTimeMillis() - startedAt),
                ),
                throwable = e,
            )
            throw Exception(ctx.getString(R.string.sub_failed))
        }
    }

    private fun readAtMost(input: java.io.InputStream, limit: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var zeroReads = 0
        while (out.size() <= limit) {
            val n = input.read(buf, 0, minOf(buf.size, limit + 1 - out.size()))
            if (n < 0) break
            if (n == 0) {
                if (++zeroReads > 16) throw Exception()
                continue
            }
            zeroReads = 0
            out.write(buf, 0, n)
        }
        if (out.size() > limit) throw Exception()
        return out.toByteArray()
    }
}
