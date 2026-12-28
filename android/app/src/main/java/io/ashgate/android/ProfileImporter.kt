package io.ashgate.android

import android.content.Context
import android.os.SystemClock
import io.ashgate.mobile.Mobile
import org.json.JSONArray
import org.json.JSONObject
import java.io.InterruptedIOException
import java.net.HttpURLConnection
import java.net.URL
import java.util.Timer
import kotlin.concurrent.timerTask

object ProfileImporter {
    data class ImportResult(val count: Int, val firstName: String, val changedIds: Set<String>)

    /**
     * Imports the text of a scanned or picked QR. [parentOp] is the caller's
     * operation (`ui.qr.scan`), so the download and the saves nest under it;
     * without one the import runs its own timed operation.
     */
    fun importQr(
        ctx: Context, raw: String, parentOp: AppLog.LogOp? = null, isCancelled: () -> Boolean = { false },
    ): ImportResult {
        if (parentOp == null) {
            val op = AppLog.startOp(LogComponent.UI, "ui.profile.import", "qr import")
            return try {
                importQr(ctx, raw, op, isCancelled).also { op.end() }
            } catch (e: Exception) {
                op.end(throwable = e)
                throw e
            }
        }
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
            AppLog.d(LogComponent.UI, LogEvents.LOG_MESSAGE, "qr import", mapOf("type" to type), opId = parentOp.id)
            val found: List<JSONObject> = when (payload) {
                is QrPayload.Invalid -> throw Exception(ctx.getString(R.string.qr_invalid))
                is QrPayload.InsecureSubscription -> throw Exception(ctx.getString(R.string.sub_insecure))
                is QrPayload.VlessLink -> listOf(JSONObject(Mobile.parseLink(payload.link)))
                is QrPayload.Subscription -> {
                    val arr = JSONArray(Mobile.parseSubscription(download(ctx, payload.url, parentOp, isCancelled)))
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
            if (isCancelled()) throw InterruptedIOException()
            val result = saveProfiles(ctx, found, null, parentOp.id)
            if (type == "subscription") logSubscriptionApplied(result, parentOp.id)
            return result
        } catch (e: Exception) {
            // The raw QR text (a link, a UUID, a password) never reaches the log.
            AppLog.w(
                LogComponent.UI,
                LogEvents.LOG_MESSAGE,
                "qr import failed",
                mapOf("type" to type),
                throwable = e,
                opId = parentOp.id,
            )
            throw e
        }
    }

    /**
     * Imports the form of `ProfileActivity`. [parentOp] is the caller's
     * `ui.profile.import` operation; the subscription fetch nests under it.
     */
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
        parentOp: AppLog.LogOp? = null,
        isCancelled: () -> Boolean = { false },
    ): ImportResult {
        val mode = if (editedId == null) "create" else "edit"
        if (parentOp == null) {
            val op = AppLog.startOp(
                LogComponent.UI,
                "ui.profile.import",
                "profile import",
                fields = mapOf("mode" to mode),
            )
            return try {
                importForm(ctx, isVless, pasted, proxyKind, name, host, port, user, pass, editedId, op, isCancelled)
                    .also { op.end() }
            } catch (e: Exception) {
                op.end(throwable = e)
                throw e
            }
        }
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
                        val arr = JSONArray(Mobile.parseSubscription(download(ctx, pasted, parentOp, isCancelled)))
                        List(arr.length()) { arr.getJSONObject(it) }
                    }
                    ProfileInput.Kind.LINK -> listOf(JSONObject(Mobile.parseLink(pasted)))
                    else -> throw Exception(ctx.getString(R.string.invalid_proxy_link))
                }
            }
            if (isCancelled()) throw InterruptedIOException()
            val result = saveProfiles(ctx, found, editedId, parentOp.id)
            if (type == "subscription") logSubscriptionApplied(result, parentOp.id)
            return result
        } catch (e: Exception) {
            // The pasted link, the subscription URL and the password never reach the log.
            AppLog.w(
                LogComponent.UI,
                LogEvents.LOG_MESSAGE,
                "profile import failed",
                mapOf("type" to type, "mode" to mode),
                throwable = e,
                opId = parentOp.id,
            )
            throw e
        }
    }

    /** One record for a subscription that was parsed and stored: counts only, never the servers. */
    private fun logSubscriptionApplied(result: ImportResult, opId: String?) {
        AppLog.i(
            LogComponent.SUBS,
            LogEvents.SUBS_UPDATE_APPLIED,
            "subscription applied",
            mapOf("servers" to result.count, "changed" to result.changedIds.size),
            opId = opId,
        )
    }

    private fun saveProfiles(
        ctx: Context,
        found: List<JSONObject>,
        editedId: String?,
        opId: String? = null,
    ): ImportResult {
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
        val changedIds = ProfileInput.saveAndReconnect(
            saved, incomingKeys, editedId,
            persist = { assigned, duplicate ->
                found.forEachIndexed { i, p -> assigned[i]?.let { p.put("id", it) } }
                Store.putAll(ctx, found, duplicate)
            },
            activeSelection = { Store.selectedId(ctx) },
            reconnect = { TunnelService.reloadIfConnected(ctx, opId, TunnelLogRules.PROFILE_SWITCH) },
        )
        return ImportResult(found.size, found.first().optString("name"), changedIds)
    }

    private fun download(
        ctx: Context, address: String, parentOp: AppLog.LogOp?, isCancelled: () -> Boolean = { false },
    ): ByteArray {
        val deadline = SystemClock.elapsedRealtime() + 25_000L
        fun expired() = SystemClock.elapsedRealtime() >= deadline || isCancelled()
        // Only the masked host is logged: the path of a subscription URL is its token.
        val host = try {
            LogSanitizer.maskServerAddr(URL(address).host ?: "")
        } catch (_: Exception) {
            ""
        }
        val subOp = parentOp?.subOp(
            "subs.fetch",
            "download subscription",
            component = LogComponent.SUBS,
            fields = mapOf("server" to host),
        ) ?: AppLog.startOp(
            LogComponent.SUBS,
            "subs.fetch",
            "download subscription",
            fields = mapOf("server" to host),
        )
        var statusCode = -1
        try {
            val url = URL(address)
            require(url.protocol.equals("https", ignoreCase = true))
            if (expired()) throw InterruptedIOException()
            val conn = url.openConnection() as HttpURLConnection
            conn.connectTimeout = 15_000
            conn.readTimeout = 15_000
            // Запрещаем авто-редиректы, чтобы токен подписки в URL не утёк на сторонний хост.
            conn.instanceFollowRedirects = false
            // Interrupt blocked headers/reads too, even if the peer keeps the socket busy.
            val watchdog = Timer("subscription-deadline", true)
            try {
                watchdog.schedule(timerTask {
                    if (expired()) {
                        cancel()
                        runCatching { conn.disconnect() }
                    }
                }, 100L, 100L)
                statusCode = conn.responseCode
                if (expired() || statusCode != 200) throw Exception()
                val bytes = conn.inputStream.use { readAtMost(it, 1 shl 20, ::expired) }
                if (expired()) throw InterruptedIOException()
                subOp.end(fields = mapOf("status_code" to statusCode, "bytes" to bytes.size))
                return bytes
            } finally {
                watchdog.cancel()
                conn.disconnect()
            }
        } catch (e: Exception) {
            subOp.end(throwable = e, fields = mapOf("status_code" to statusCode))
            throw Exception(ctx.getString(R.string.sub_failed))
        }
    }

    private fun readAtMost(input: java.io.InputStream, limit: Int, expired: () -> Boolean): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var zeroReads = 0
        while (out.size() <= limit) {
            if (expired()) throw InterruptedIOException()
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
