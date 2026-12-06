package io.ashgate.android

import android.content.Context
import android.content.SharedPreferences
import android.os.Looper
import android.security.keystore.KeyPermanentlyInvalidatedException
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKeys
import org.json.JSONArray
import org.json.JSONObject
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import java.util.UUID
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Cipher
import javax.crypto.SecretKey

internal data class StoreProfile(val id: String, val json: String)

internal data class StoreSnapshot(
    val profiles: List<StoreProfile> = emptyList(),
    val selectedId: String? = null,
    val apps: Set<String> = emptySet(),
)

internal interface StoreBackend {
    fun writeProfiles(profiles: List<StoreProfile>): Boolean
    fun writeSelected(id: String?): Boolean
    fun writeApps(apps: Set<String>): Boolean
}

/**
 * In-memory snapshot + FIFO single-thread writer for encrypted preferences.
 *
 * [stateLock] protects only tiny in-memory copies and [ioExecutor] queue submission,
 * never crypto or disk I/O. Reads never wait on in-flight disk writes; UI writes
 * ([select], [saveApps]) return immediately after updating memory and enqueueing the
 * write in FIFO order.
 */
internal class StoreWriter(
    initial: StoreSnapshot,
    private val backend: StoreBackend,
    private val ioExecutor: ExecutorService,
    private val isMainThread: () -> Boolean = { false },
    private val onAsyncWriteError: (Throwable) -> Unit = {},
) {
    private val stateLock = Any()
    private var snapshot = initial

    fun profiles(): List<String> = synchronized(stateLock) {
        snapshot.profiles.map { it.json }
    }

    fun find(id: String?): String? {
        if (id == null) return null
        return synchronized(stateLock) {
            snapshot.profiles.firstOrNull { it.id == id }?.json
        }
    }

    fun selectedId(): String? = synchronized(stateLock) {
        snapshot.selectedId
    }

    fun selected(): String? = synchronized(stateLock) {
        val id = snapshot.selectedId ?: return@synchronized null
        snapshot.profiles.firstOrNull { it.id == id }?.json
    }

    fun apps(): Set<String> = synchronized(stateLock) {
        snapshot.apps
    }

    /** Updates the in-memory selection immediately and enqueues persistence; returns the old id. */
    fun select(id: String?): String? {
        val old: String?
        synchronized(stateLock) {
            old = snapshot.selectedId
            snapshot = snapshot.copy(selectedId = id)
            submitAsync { backend.writeSelected(id) }
        }
        return old
    }

    /** Updates the in-memory app set immediately and enqueues persistence; returns the old count. */
    fun saveApps(apps: Set<String>): Int {
        val copy = apps.toSet()
        val oldCount: Int
        synchronized(stateLock) {
            oldCount = snapshot.apps.size
            snapshot = snapshot.copy(apps = copy)
            submitAsync { backend.writeApps(copy) }
        }
        return oldCount
    }

    data class PutResult(
        val added: Int,
        val total: Int,
        val autoSelectedId: String?,
    )

    fun putAll(incoming: List<StoreProfile>): PutResult {
        if (incoming.isEmpty()) {
            val total = synchronized(stateLock) { snapshot.profiles.size }
            return PutResult(added = 0, total = total, autoSelectedId = null)
        }
        val callerIsMain = isMainThread()
        val listFuture: Future<*>
        val selFuture: Future<*>?
        val added: Int
        val total: Int
        val autoSelectedId: String?
        synchronized(stateLock) {
            val list = snapshot.profiles.toMutableList()
            val before = list.size
            for (profile in incoming) {
                val at = list.indexOfFirst { it.id == profile.id }
                if (at >= 0) list[at] = profile else list.add(profile)
            }
            val updated = list.toList()
            added = updated.size - before
            total = updated.size
            val needAutoSelect = snapshot.selectedId == null
            autoSelectedId = if (needAutoSelect) incoming.first().id else null
            snapshot = if (needAutoSelect) {
                snapshot.copy(profiles = updated, selectedId = autoSelectedId)
            } else {
                snapshot.copy(profiles = updated)
            }
            listFuture = submitWrite(callerIsMain) { backend.writeProfiles(updated) }
            selFuture = if (needAutoSelect) {
                submitWrite(callerIsMain) { backend.writeSelected(autoSelectedId) }
            } else {
                null
            }
        }
        if (!callerIsMain) {
            await(listFuture)
            if (selFuture != null) await(selFuture)
        }
        return PutResult(added = added, total = total, autoSelectedId = autoSelectedId)
    }

    data class DeleteResult(
        val total: Int,
        val oldSelected: String?,
        val newSelected: String?,
        val selectionChanged: Boolean,
    )

    fun delete(id: String): DeleteResult {
        val callerIsMain = isMainThread()
        val listFuture: Future<*>
        val selFuture: Future<*>?
        val total: Int
        val oldSelected: String?
        val newSelected: String?
        val selectionChanged: Boolean
        synchronized(stateLock) {
            oldSelected = snapshot.selectedId
            val updated = snapshot.profiles.filter { it.id != id }
            total = updated.size
            selectionChanged = oldSelected == id
            newSelected = if (selectionChanged) updated.firstOrNull()?.id else oldSelected
            snapshot = snapshot.copy(profiles = updated, selectedId = newSelected)
            listFuture = submitWrite(callerIsMain) { backend.writeProfiles(updated) }
            selFuture = if (selectionChanged) {
                submitWrite(callerIsMain) { backend.writeSelected(newSelected) }
            } else {
                null
            }
        }
        if (!callerIsMain) {
            await(listFuture)
            if (selFuture != null) await(selFuture)
        }
        return DeleteResult(
            total = total,
            oldSelected = oldSelected,
            newSelected = newSelected,
            selectionChanged = selectionChanged,
        )
    }

    private fun submitAsync(block: () -> Unit): Future<*> = submitWrite(callerIsMain = true, block = block)

    private fun submitWrite(callerIsMain: Boolean, block: () -> Unit): Future<*> =
        ioExecutor.submit(
            Runnable {
                try {
                    block()
                } catch (t: Throwable) {
                    if (callerIsMain) {
                        onAsyncWriteError(t)
                    } else {
                        throw t
                    }
                }
            },
        )

    private fun await(future: Future<*>) {
        try {
            future.get()
        } catch (e: ExecutionException) {
            val cause = e.cause
            if (cause is Exception) throw cause else throw e
        }
    }
}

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

    private class SharedPreferencesBackend(private val prefs: SharedPreferences) : StoreBackend {
        override fun writeProfiles(profiles: List<StoreProfile>): Boolean {
            val json = profiles.joinToString(separator = ",", prefix = "[", postfix = "]") { it.json }
            return prefs.edit().putString("profiles", json).commit()
        }

        override fun writeSelected(id: String?): Boolean =
            prefs.edit().putString("selected", id).commit()

        override fun writeApps(apps: Set<String>): Boolean =
            prefs.edit().putStringSet("apps", apps).commit()
    }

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
            val (prefs, initial) = openOrWipe(ctx)
            val created = StoreWriter(
                initial = initial,
                backend = SharedPreferencesBackend(prefs),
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

    // Две попытки с короткой паузой: Android Keystore иногда отвечает отказом сразу после загрузки.
    private fun openOrWipe(ctx: Context): Pair<SharedPreferences, StoreSnapshot> {
        var lastError: Exception? = null
        tryOpen(ctx) { lastError = it }?.let { return it }
        AppLog.w(
            LogComponent.CONFIG,
            LogEvents.CONFIG_STORE_UNAVAILABLE,
            "store open failed, retrying",
            throwable = lastError,
            rateLimitKey = "store_open",
        )
        try {
            Thread.sleep(50)
        } catch (_: InterruptedException) {
        }
        tryOpen(ctx) { lastError = it }?.let { return it }
        if (!fileIsLost(lastError)) {
            AppLog.e(
                LogComponent.CONFIG,
                LogEvents.CONFIG_STORE_UNAVAILABLE,
                "store unavailable",
                throwable = lastError,
                rateLimitKey = "store_unavailable",
            )
            throw Unavailable()
        }
        AppLog.e(
            LogComponent.CONFIG,
            LogEvents.CONFIG_STORE_WIPED,
            "encrypted store lost, wiping",
            throwable = lastError,
            rateLimitKey = "store_wipe",
        )
        // Ключ либо окончательно потерян, либо рабочий ключ не может расшифровать повреждённый файл.
        return tryOpen(ctx) { lastError = it } ?: wipeAndOpen(ctx)
    }

    private fun tryOpen(ctx: Context, onError: (Exception) -> Unit = {}): Pair<SharedPreferences, StoreSnapshot>? = try {
        open(ctx)
    } catch (e: Exception) {
        onError(e)
        null
    }

    /**
     * Проверяет, потеряны ли зашифрованные данные безвозвратно:
     * — ключ в Keystore отсутствует или окончательно инвалидирован;
     * — либо ключ исправен, но само расшифровывание файла/keyset упало с крипто-ошибкой.
     * Транзиентные сбои Keystore или ошибки парсинга не приводят к удалению профилей.
     */
    private fun fileIsLost(lastError: Exception?): Boolean {
        try {
            val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            val key = store.getKey(MASTER_KEY, null) as SecretKey? ?: return true
            Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }.doFinal(ByteArray(16))
            return isCryptoFileFailure(lastError)
        } catch (e: KeyPermanentlyInvalidatedException) {
            return true
        } catch (e: UnrecoverableKeyException) {
            return true
        } catch (e: Exception) {
            return false
        }
    }

    /** Ищет в цепочке причин подтверждённую ошибку расшифровки или битого keyset Tink. */
    private fun isCryptoFileFailure(err: Throwable?): Boolean {
        var cur: Throwable? = err
        var depth = 0
        while (cur != null && depth++ < 16) {
            if (cur is GeneralSecurityException || cur is SecurityException) return true
            val name = cur.javaClass.name
            if (name.contains("InvalidProtocolBuffer") || name.contains("AEAD")) return true
            cur = cur.cause
        }
        return false
    }

    /**
     * Ключ в Keystore пропал или не подходит к файлу (например, перенос данных на другой телефон).
     * Прочитать старый файл невозможно, поэтому очищаем его и начинаем с чистого состояния.
     */
    private fun wipeAndOpen(ctx: Context): Pair<SharedPreferences, StoreSnapshot> {
        ctx.applicationContext.deleteSharedPreferences(FILE)
        try {
            KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(MASTER_KEY)
        } catch (e: Exception) {
        }
        wiped.set(true)
        AppLog.e(LogComponent.CONFIG, LogEvents.CONFIG_STORE_WIPED, "encrypted store wiped")
        return tryOpen(ctx) ?: throw Unavailable()
    }

    private fun open(ctx: Context): Pair<SharedPreferences, StoreSnapshot> {
        val p = EncryptedSharedPreferences.create(
            FILE,
            MasterKeys.getOrCreate(MasterKeys.AES256_GCM_SPEC),
            ctx.applicationContext,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )
        // Неверный ключ может открыть файл и упасть только на первом чтении.
        // Кэшируем расшифрованные значения, чтобы последующие чтения UI не дёргали Keystore.
        val rawProfiles = p.getString("profiles", null)
        val selected = p.getString("selected", null)
        val apps = p.getStringSet("apps", emptySet())?.toSet() ?: emptySet()
        // Разбор JSON выполняем отдельно от криптографии: один битый элемент не должен стирать все профили.
        val snapshot = StoreSnapshot(
            profiles = parseProfiles(rawProfiles),
            selectedId = selected,
            apps = apps,
        )
        return p to snapshot
    }

    private fun parseProfiles(raw: String?): List<StoreProfile> {
        if (raw.isNullOrBlank()) return emptyList()
        val arr = try {
            JSONArray(raw)
        } catch (e: Exception) {
            // JSONException messages quote the input, which holds links and passwords: only the type.
            AppLog.w(
                LogComponent.CONFIG,
                LogEvents.CONFIG_LOAD_END,
                "profiles parse failed",
                mapOf("error_type" to e.javaClass.name),
                rateLimitKey = "profiles_parse",
                result = "error",
            )
            return emptyList()
        }
        val out = ArrayList<StoreProfile>(arr.length())
        for (i in 0 until arr.length()) {
            val obj = arr.optJSONObject(i) ?: continue
            val id = obj.optString("id")
            if (id.isEmpty()) continue
            out.add(StoreProfile(id, obj.toString()))
        }
        return out
    }

    private const val FILE = "ashgate"

    /** The alias MasterKeys.getOrCreate(AES256_GCM_SPEC) uses. */
    private const val MASTER_KEY = "_androidx_security_master_key_"

    /** True once after the saved data had to be wiped. */
    fun takeWiped(ctx: Context): Boolean {
        openIfNeeded(ctx)
        return wiped.getAndSet(false)
    }

    fun profiles(ctx: Context): MutableList<JSONObject> {
        val raw = openIfNeeded(ctx).profiles()
        return MutableList(raw.size) { JSONObject(raw[it]) }
    }

    /** Adds a profile, or replaces the one with the same id. */
    fun put(ctx: Context, profile: JSONObject) {
        putAll(ctx, listOf(profile))
    }

    /** Adds or replaces several profiles in one encrypted write. */
    fun putAll(ctx: Context, incoming: List<JSONObject>) {
        if (incoming.isEmpty()) return
        val w = openIfNeeded(ctx)
        val entries = incoming.map { profile ->
            if (!profile.has("id")) profile.put("id", UUID.randomUUID().toString())
            StoreProfile(profile.getString("id"), profile.toString())
        }
        val res = w.putAll(entries)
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
                mapOf("old_selected" to null, "new_selected" to res.autoSelectedId.take(8)),
                result = "ok",
            )
        }
    }

    fun delete(ctx: Context, id: String) {
        val w = openIfNeeded(ctx)
        val res = w.delete(id)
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
    }

    fun find(ctx: Context, id: String?): JSONObject? {
        val raw = openIfNeeded(ctx).find(id) ?: return null
        return JSONObject(raw)
    }

    fun selectedId(ctx: Context): String? = openIfNeeded(ctx).selectedId()

    fun select(ctx: Context, id: String?) {
        val w = openIfNeeded(ctx)
        val old = w.select(id)
        if (old != id) {
            AppLog.d(
                LogComponent.CONFIG,
                LogEvents.CONFIG_SAVE_END,
                "selection stored",
                mapOf("old_selected" to old?.take(8), "new_selected" to id?.take(8)),
                result = "ok",
            )
        }
    }

    fun selected(ctx: Context): JSONObject? {
        val raw = openIfNeeded(ctx).selected() ?: return null
        return JSONObject(raw)
    }

    /** Package names of the apps that go through the tunnel. */
    fun apps(ctx: Context): Set<String> = openIfNeeded(ctx).apps()

    fun saveApps(ctx: Context, apps: Set<String>) {
        val w = openIfNeeded(ctx)
        val copy = apps.toSet()
        val oldCount = w.saveApps(copy)
        AppLog.d(
            LogComponent.CONFIG,
            LogEvents.CONFIG_SAVE_END,
            "apps stored",
            mapOf("apps_count" to copy.size, "old_count" to oldCount),
            result = "ok",
        )
    }
}
