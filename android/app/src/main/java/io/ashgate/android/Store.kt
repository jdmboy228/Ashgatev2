package io.ashgate.android

import android.content.Context
import android.os.Looper
import org.json.JSONObject
import java.util.UUID
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Everything the app saves: profiles (with their keys and passwords), the
 * selected profile and the tunneled apps. It lives only in
 * EncryptedSharedPreferences; the key stays in the Android Keystore.
 *
 * A profile is the JSON object the Go core produced (name, kind, link or
 * host/port/user/pass) plus an "id" added here.
 */
object Store {
    /** The Keystore is failing right now; the saved data is untouched. */
    class Unavailable : Exception()

    private val openLock = Any()
    private val ioExecutor: ExecutorService = Executors.newSingleThreadExecutor { r ->
        Thread(r, "ashgate-store-io")
    }

    @Volatile
    private var writer: StoreWriter? = null

    /** Set when saved data could not be decrypted and was wiped; the main screen says so once. */
    private val wiped = AtomicBoolean(false)

    /** True once the data is open: reading it no longer touches the Keystore. */
    val isOpen: Boolean get() = writer != null

    /** Opens the data if needed; false while the Keystore is failing. Slow the first time. */
    fun usable(ctx: Context): Boolean = try {
        openIfNeeded(ctx)
        true
    } catch (e: Unavailable) {
        // Called from several threads and on every resume: keep one line per window.
        AppLog.w(
            LogComponent.CONFIG,
            LogEvents.CONFIG_STORE_UNAVAILABLE,
            "store unavailable",
            throwable = e,
            rateLimitKey = "store_unavailable",
        )
        false
    }

    private fun openIfNeeded(ctx: Context): StoreWriter {
        writer?.let { return it }
        synchronized(openLock) {
            writer?.let { return it }
            val (prefs, initial) = EncryptedStoreOpener.openOrWipe(ctx, wiped)
            val created = StoreWriter(
                initial = initial,
                backend = SharedPreferencesBackend(prefs, initial),
                ioExecutor = ioExecutor,
                isMainThread = ::isMainThread,
                onAsyncWriteError = { err ->
                    AppLog.e(
                        LogComponent.CONFIG,
                        LogEvents.CONFIG_SAVE_END,
                        "async store write failed",
                        throwable = err,
                        rateLimitKey = "store_async_write",
                        result = "error",
                    )
                },
            )
            writer = created
            return created
        }
    }

    private fun isMainThread(): Boolean = try {
        Looper.myLooper() == Looper.getMainLooper()
    } catch (_: Throwable) {
        false
    }

    /** True once after the saved data had to be wiped. */
    fun takeWiped(ctx: Context): Boolean {
        openIfNeeded(ctx)
        return wiped.getAndSet(false)
    }

    fun hasProfiles(ctx: Context): Boolean = openIfNeeded(ctx).profileCount() > 0

    fun profiles(ctx: Context): MutableList<JSONObject> {
        val raw = openIfNeeded(ctx).confirmed().profiles
        return MutableList(raw.size) { JSONObject(raw[it].json) }
    }

    /** Adds a profile, or replaces the one with the same id. */
    fun put(ctx: Context, profile: JSONObject) {
        putAll(ctx, listOf(profile))
    }

    /** Adds or replaces several profiles in one encrypted write. */
    fun putAll(ctx: Context, incoming: List<JSONObject>, removeDuplicateId: String? = null): Set<String> {
        if (incoming.isEmpty()) return emptySet()
        val w = openIfNeeded(ctx)
        val entries = incoming.map { profile ->
            if (!profile.has("id")) profile.put("id", UUID.randomUUID().toString())
            StoreProfile(profile.getString("id"), profile.toString())
        }
        try {
            val result = w.putAll(entries, removeDuplicateId) { res ->
                AppLog.d(
                    LogComponent.CONFIG,
                    LogEvents.CONFIG_SAVE_END,
                    "profiles stored",
                    mapOf(
                        "incoming" to incoming.size,
                        "added" to res.added,
                        "profiles_count" to res.total,
                    ),
                    result = "ok",
                )
                if (res.autoSelectedId != null) {
                    AppLog.d(
                        LogComponent.CONFIG,
                        LogEvents.CONFIG_SAVE_END,
                        "selection stored",
                        mapOf("old_selected" to res.oldSelected?.take(8), "new_selected" to res.autoSelectedId.take(8)),
                        result = "ok",
                    )
                }
            }
            // Compare only final values, outside the writer lock. Last repeated id wins.
            return ProfileInput.changedIds(result.previous, entries.associate { it.id to it.json }) { json ->
                val p = JSONObject(json)
                ProfileInput.connection(
                    p.optString("kind"), p.optString("link"), p.optString("host"),
                    p.optInt("port"), p.optString("user"), p.optString("pass"),
                )
            }
        } catch (e: Exception) {
            AppLog.e(
                LogComponent.CONFIG,
                LogEvents.CONFIG_SAVE_END,
                "profiles store failed",
                mapOf("incoming" to incoming.size),
                throwable = e,
                result = "error",
            )
            throw StoreWriteException(ctx.getString(R.string.store_save_failed), e)
        }
    }

    fun delete(ctx: Context, id: String): Boolean {
        val w = openIfNeeded(ctx)
        try {
            return w.delete(id) { res ->
                if (res.selectionChanged) {
                    AppLog.d(
                        LogComponent.CONFIG,
                        LogEvents.CONFIG_SAVE_END,
                        "selection stored",
                        mapOf("old_selected" to res.oldSelected?.take(8), "new_selected" to res.newSelected?.take(8)),
                        result = "ok",
                    )
                }
                AppLog.d(
                    LogComponent.CONFIG,
                    LogEvents.CONFIG_SAVE_END,
                    "profile deleted",
                    mapOf(
                        "profiles_count" to res.total,
                        "old_selected" to res.oldSelected?.take(8),
                        "new_selected" to res.newSelected?.take(8),
                    ),
                    result = "ok",
                )
            }.selectionChanged
        } catch (e: Exception) {
            AppLog.e(
                LogComponent.CONFIG,
                LogEvents.CONFIG_SAVE_END,
                "profile delete failed",
                mapOf("profile_id" to id.take(8)),
                throwable = e,
                result = "error",
            )
            throw StoreWriteException(ctx.getString(R.string.store_save_failed), e)
        }
    }

    fun find(ctx: Context, id: String?): JSONObject? {
        val raw = openIfNeeded(ctx).confirmed().profiles.firstOrNull { it.id == id }?.json ?: return null
        return JSONObject(raw)
    }

    fun selectedId(ctx: Context): String? = openIfNeeded(ctx).confirmed().selectedId

    fun select(ctx: Context, id: String?, onResult: ((Boolean, Throwable?) -> Unit)? = null) {
        val w = openIfNeeded(ctx)
        w.select(id) { ok, old, err ->
            if (ok && old != id) {
                AppLog.d(
                    LogComponent.CONFIG,
                    LogEvents.CONFIG_SAVE_END,
                    "selection stored",
                    mapOf("old_selected" to old?.take(8), "new_selected" to id?.take(8)),
                    result = "ok",
                )
            }
            onResult?.invoke(ok, err)
        }
    }

    fun selected(ctx: Context): JSONObject? {
        val state = openIfNeeded(ctx).confirmed()
        val raw = state.profiles.firstOrNull { it.id == state.selectedId }?.json ?: return null
        return JSONObject(raw)
    }

    /** Package names of the apps that go through the tunnel. */
    fun apps(ctx: Context): Set<String> = openIfNeeded(ctx).confirmed().apps

    fun pendingOrConfirmedApps(ctx: Context): Set<String> = openIfNeeded(ctx).apps().toSet()

    internal val appListeners = CopyOnWriteArraySet<() -> Unit>()

    fun toggleApp(ctx: Context, pkg: String, onDone: (Boolean, Set<String>, Throwable?) -> Unit): Set<String> =
        openIfNeeded(ctx).toggleApp(pkg) { ok, apps, error ->
            appListeners.forEach { it() }
            onDone(ok, apps, error)
        }

    fun removeApp(ctx: Context, pkg: String, onDone: (Boolean, Set<String>, Throwable?) -> Unit): Set<String> =
        openIfNeeded(ctx).removeApp(pkg) { ok, apps, error ->
            appListeners.forEach { it() }
            onDone(ok, apps, error)
        }

    fun saveApps(ctx: Context, apps: Set<String>, onResult: ((Boolean, Throwable?) -> Unit)? = null) {
        val w = openIfNeeded(ctx)
        val copy = apps.toSet()
        w.saveApps(copy) { ok, oldCount, err ->
            if (ok) {
                AppLog.d(
                    LogComponent.CONFIG,
                    LogEvents.CONFIG_SAVE_END,
                    "apps stored",
                    mapOf("apps_count" to copy.size, "old_count" to oldCount),
                    result = "ok",
                )
            }
            onResult?.invoke(ok, err)
        }
    }
}
