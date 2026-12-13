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
    fun writeProfilesAndSelected(profiles: List<StoreProfile>, selectedId: String?): Boolean
    fun writeSelected(id: String?): Boolean
    fun writeApps(apps: Set<String>): Boolean
}

internal class StoreWriteException(
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

/**
 * In-memory snapshot + FIFO single-thread writer for encrypted preferences.
 *
 * [stateLock] protects only tiny in-memory copies and [ioExecutor] queue submission,
 * never crypto or disk I/O. Reads never wait on in-flight disk writes; UI writes
 * ([select], [saveApps]) return immediately after updating memory and enqueueing the
 * write in FIFO order. Failed writes revert only the failed operation from [snapshot]
 * by replaying still-pending operations on top of the last [committed] state.
 */
internal class StoreWriter(
    initial: StoreSnapshot,
    private val backend: StoreBackend,
    private val ioExecutor: ExecutorService,
    private val isMainThread: () -> Boolean = { false },
    private val onAsyncWriteError: (Throwable) -> Unit = {},
) {
    private val stateLock = Any()
    private var committed = initial
    private var snapshot = initial
    private val pending = ArrayDeque<(StoreSnapshot) -> StoreSnapshot>()

    fun confirmed(): StoreSnapshot = synchronized(stateLock) { committed }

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
    fun select(
        id: String?,
        onResult: ((ok: Boolean, oldSelected: String?, error: Throwable?) -> Unit)? = null,
    ): String? {
        return submitWrite(
            async = true,
            prepare = { base -> base.copy(selectedId = id) to base.selectedId },
            persist = { next, _ -> backend.writeSelected(next.selectedId) },
            onResult = onResult,
        )
    }

    /** Updates the in-memory app set immediately and enqueues persistence; returns the old count. */
    fun saveApps(
        apps: Set<String>,
        onResult: ((ok: Boolean, oldCount: Int, error: Throwable?) -> Unit)? = null,
    ): Int {
        val copy = apps.toSet()
        return submitWrite(
            async = true,
            prepare = { base -> base.copy(apps = copy) to base.apps.size },
            persist = { next, _ -> backend.writeApps(next.apps) },
            onResult = onResult,
        )
    }

    data class PutResult(
        val added: Int,
        val total: Int,
        val autoSelectedId: String?,
        val oldSelected: String? = null,
    )

    fun putAll(
        incoming: List<StoreProfile>,
        removeDuplicateId: String? = null,
        onSuccess: ((PutResult) -> Unit)? = null,
    ): PutResult {
        if (incoming.isEmpty()) {
            val total = synchronized(stateLock) { snapshot.profiles.size }
            val res = PutResult(added = 0, total = total, autoSelectedId = null)
            onSuccess?.invoke(res)
            return res
        }
        val entries = incoming.toList()
        return submitWrite(
            async = isMainThread(),
            prepare = { base -> applyPutAll(base, entries, removeDuplicateId) },
            persist = { next, res ->
                if (res.autoSelectedId != null) backend.writeProfilesAndSelected(next.profiles, next.selectedId)
                else backend.writeProfiles(next.profiles)
            },
            onResult = { ok, result, _ -> if (ok) onSuccess?.invoke(result) },
        )
    }

    data class DeleteResult(
        val total: Int,
        val oldSelected: String?,
        val newSelected: String?,
        val selectionChanged: Boolean,
    )

    fun delete(
        id: String,
        onSuccess: ((DeleteResult) -> Unit)? = null,
    ): DeleteResult {
        return submitWrite(
            async = isMainThread(),
            prepare = { base -> applyDelete(base, id) },
            persist = { next, res ->
                if (res.selectionChanged) backend.writeProfilesAndSelected(next.profiles, next.selectedId)
                else backend.writeProfiles(next.profiles)
            },
            onResult = { ok, result, _ -> if (ok) onSuccess?.invoke(result) },
        )
    }

    private fun applyPutAll(
        base: StoreSnapshot,
        incoming: List<StoreProfile>,
        removeDuplicateId: String?,
    ): Pair<StoreSnapshot, PutResult> {
        val list = base.profiles.toMutableList()
        val before = list.size
        for (profile in incoming) {
            val at = list.indexOfFirst { it.id == profile.id }
            if (at >= 0) list[at] = profile else list.add(profile)
        }
        val added = list.size - before
        // The first incoming profile keeps the edited id. A later row of a
        // multi-line import can still use the other copy, in which case it stays.
        val removed = removeDuplicateId != null && incoming.none { it.id == removeDuplicateId } &&
            list.removeAll { it.id == removeDuplicateId }
        val transfer = removed && base.selectedId == removeDuplicateId
        val autoSelectedId = if (base.selectedId == null || transfer) incoming.first().id else null
        val next = base.copy(profiles = list.toList(), selectedId = autoSelectedId ?: base.selectedId)
        return next to PutResult(added, list.size, autoSelectedId, base.selectedId)
    }

    private fun applyDelete(base: StoreSnapshot, id: String): Pair<StoreSnapshot, DeleteResult> {
        val oldSelected = base.selectedId
        val updated = base.profiles.filter { it.id != id }
        val total = updated.size
        val selectionChanged = oldSelected == id
        val newSelected = if (selectionChanged) updated.firstOrNull()?.id else oldSelected
        val next = base.copy(profiles = updated, selectedId = newSelected)
        return next to DeleteResult(
            total = total,
            oldSelected = oldSelected,
            newSelected = newSelected,
            selectionChanged = selectionChanged,
        )
    }

    // Each pending edit is evaluated once. Only a failed commit requires rebasing
    // later edits, in FIFO order, on the last successfully written snapshot.
    private fun <R> submitWrite(
        async: Boolean,
        prepare: (StoreSnapshot) -> Pair<StoreSnapshot, R>,
        persist: (StoreSnapshot, R) -> Boolean,
        onResult: ((Boolean, R, Throwable?) -> Unit)?,
    ): R {
        val optimistic: R
        val future: Future<R>
        synchronized(stateLock) {
            var change = prepare(snapshot)
            optimistic = change.second
            pending.addLast { base ->
                change = prepare(base)
                change.first
            }
            try {
                future = ioExecutor.submit<R> {
                    val (next, result) = change
                    val failure = try {
                        if (persist(next, result)) null else StoreWriteException("store commit returned false")
                    } catch (e: Exception) {
                        e
                    }
                    synchronized(stateLock) {
                        pending.removeFirst()
                        if (failure == null) committed = next
                        else snapshot = pending.fold(committed) { base, edit -> edit(base) }
                    }
                    if (failure != null) {
                        if (!async) throw failure
                        onAsyncWriteError(failure)
                    }
                    onResult?.invoke(failure == null, result, failure)
                    result
                }
            } catch (e: java.util.concurrent.RejectedExecutionException) {
                pending.removeLast()
                throw e
            }
            snapshot = change.first
        }
        return if (async) optimistic else await(future)
    }

    private fun <R> await(future: Future<R>): R {
        try {
            return future.get()
        } catch (e: ExecutionException) {
            val cause = e.cause
            when (cause) {
                is Error -> throw cause
                is Exception -> throw cause
                else -> throw e
            }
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

    private class SharedPreferencesBackend(
        private val prefs: SharedPreferences,
        private var saved: StoreSnapshot,
    ) : StoreBackend {
        // SharedPreferences can change its memory cache even if commit fails.
        // Overwrite all fields on the next attempt so a different edit cannot
        // accidentally flush that failed change to disk.
        private var repair = false

        private fun write(next: StoreSnapshot, profiles: Boolean = false, selection: Boolean = false, apps: Boolean = false): Boolean {
            val full = repair
            repair = true
            val editor = prefs.edit()
            if (profiles || full) {
                val json = next.profiles.joinToString(separator = ",", prefix = "[", postfix = "]") { it.json }
                editor.putString("profiles", json)
            }
            if (selection || full) editor.putString("selected", next.selectedId)
            if (apps || full) editor.putStringSet("apps", next.apps)
            if (!editor.commit()) return false
            saved = next
            repair = false
            return true
        }

        override fun writeProfiles(profiles: List<StoreProfile>): Boolean =
            write(saved.copy(profiles = profiles), profiles = true)

        override fun writeProfilesAndSelected(profiles: List<StoreProfile>, selectedId: String?): Boolean =
            write(saved.copy(profiles = profiles, selectedId = selectedId), profiles = true, selection = true)

        override fun writeSelected(id: String?): Boolean =
            write(saved.copy(selectedId = id), selection = true)

        override fun writeApps(apps: Set<String>): Boolean =
            write(saved.copy(apps = apps), apps = true)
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
        val raw = openIfNeeded(ctx).confirmed().profiles
        return MutableList(raw.size) { JSONObject(raw[it].json) }
    }

    /** Adds a profile, or replaces the one with the same id. */
    fun put(ctx: Context, profile: JSONObject) {
        putAll(ctx, listOf(profile))
    }

    /** Adds or replaces several profiles in one encrypted write. */
    fun putAll(ctx: Context, incoming: List<JSONObject>, removeDuplicateId: String? = null) {
        if (incoming.isEmpty()) return
        val w = openIfNeeded(ctx)
        val entries = incoming.map { profile ->
            if (!profile.has("id")) profile.put("id", UUID.randomUUID().toString())
            StoreProfile(profile.getString("id"), profile.toString())
        }
        try {
            w.putAll(entries, removeDuplicateId) { res ->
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

    fun delete(ctx: Context, id: String) {
        val w = openIfNeeded(ctx)
        try {
            w.delete(id) { res ->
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
