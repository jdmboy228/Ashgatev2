package io.ashgate.android

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyPermanentlyInvalidatedException
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKeys
import org.json.JSONArray
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Cipher
import javax.crypto.SecretKey

internal class SharedPreferencesBackend(
    private val prefs: SharedPreferences,
    private var saved: StoreSnapshot,
) : StoreBackend {
    // SharedPreferences can change its memory cache even if commit fails.
    // Overwrite all fields on the next attempt so a different edit cannot
    // accidentally flush that failed change to disk.
    private var repair = false

    private fun write(
        next: StoreSnapshot,
        profiles: Boolean = false,
        selection: Boolean = false,
        apps: Boolean = false,
    ): Boolean {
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

/**
 * Opens, retries, and (only on confirmed unrecoverable crypto loss) wipes the
 * `EncryptedSharedPreferences` backing [Store].
 */
internal object EncryptedStoreOpener {
    private const val FILE = "ashgate"

    /** The alias MasterKeys.getOrCreate(AES256_GCM_SPEC) uses. */
    private const val MASTER_KEY = "_androidx_security_master_key_"

    // Две попытки с короткой паузой: Android Keystore иногда отвечает отказом сразу после загрузки.
    fun openOrWipe(ctx: Context, wiped: AtomicBoolean): Pair<SharedPreferences, StoreSnapshot> {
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
            throw Store.Unavailable()
        }
        AppLog.e(
            LogComponent.CONFIG,
            LogEvents.CONFIG_STORE_WIPED,
            "encrypted store lost, wiping",
            throwable = lastError,
            rateLimitKey = "store_wipe",
        )
        // Ключ либо окончательно потерян, либо рабочий ключ не может расшифровать повреждённый файл.
        return tryOpen(ctx) { lastError = it } ?: wipeAndOpen(ctx, wiped)
    }

    /** Ищет в цепочке причин подтверждённую ошибку расшифровки или битого keyset Tink. */
    internal fun isCryptoFileFailure(err: Throwable?): Boolean {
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

    /**
     * Ключ в Keystore пропал или не подходит к файлу (например, перенос данных на другой телефон).
     * Прочитать старый файл невозможно, поэтому очищаем его и начинаем с чистого состояния.
     */
    private fun wipeAndOpen(ctx: Context, wiped: AtomicBoolean): Pair<SharedPreferences, StoreSnapshot> {
        ctx.applicationContext.deleteSharedPreferences(FILE)
        try {
            KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(MASTER_KEY)
        } catch (e: Exception) {
        }
        wiped.set(true)
        AppLog.e(LogComponent.CONFIG, LogEvents.CONFIG_STORE_WIPED, "encrypted store wiped")
        return tryOpen(ctx) ?: throw Store.Unavailable()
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
}
