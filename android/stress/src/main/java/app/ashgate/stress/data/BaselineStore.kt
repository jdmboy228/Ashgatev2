package app.ashgate.stress.data

import android.content.Context
import android.content.SharedPreferences
import android.util.Base64
import app.ashgate.stress.model.BaselineHash
import app.ashgate.stress.model.BaselineProfile
import app.ashgate.stress.model.BaselineSnapshot
import app.ashgate.stress.model.NetworkKind
import org.json.JSONArray
import org.json.JSONObject

/**
 * Persistent storage for per-network baseline profiles and the per-install random salt.
 * Only salted SHA-256 hashes, short tags, timestamps, and boolean flags are persisted;
 * raw IPv4, IPv6, and DNS resolver addresses are never written to SharedPreferences.
 */
class BaselineStore(context: Context) {

    private val prefs: SharedPreferences = context.applicationContext
        .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val lock = Any()

    fun salt(): ByteArray = synchronized(lock) {
        val existing = prefs.getString(KEY_SALT_B64, null)
        if (!existing.isNullOrBlank()) {
            val decoded = try {
                Base64.decode(existing, Base64.NO_WRAP)
            } catch (_: IllegalArgumentException) {
                null
            }
            if (decoded != null && decoded.size >= 16) {
                return@synchronized decoded
            }
        }
        val fresh = BaselineHash.generateSalt(32)
        val encoded = Base64.encodeToString(fresh, Base64.NO_WRAP)
        prefs.edit().putString(KEY_SALT_B64, encoded).apply()
        fresh
    }

    fun loadSnapshot(): BaselineSnapshot = synchronized(lock) {
        val raw = prefs.getString(KEY_PROFILES_JSON, null) ?: return@synchronized BaselineSnapshot()
        val root = try {
            JSONObject(raw)
        } catch (_: Exception) {
            return@synchronized BaselineSnapshot()
        }
        val profiles = linkedMapOf<NetworkKind, BaselineProfile>()
        for (kind in NetworkKind.entries) {
            val obj = root.optJSONObject(kind.name) ?: continue
            val profile = decodeProfile(kind, obj) ?: continue
            profiles[kind] = profile
        }
        BaselineSnapshot(profiles)
    }

    fun saveProfile(profile: BaselineProfile) = synchronized(lock) {
        val current = loadSnapshot().profiles.toMutableMap()
        current[profile.networkKind] = profile
        val root = JSONObject()
        for ((kind, p) in current) {
            root.put(kind.name, encodeProfile(p))
        }
        prefs.edit().putString(KEY_PROFILES_JSON, root.toString()).apply()
    }

    fun clearAll() = synchronized(lock) {
        prefs.edit().remove(KEY_PROFILES_JSON).apply()
    }

    private fun encodeProfile(p: BaselineProfile): JSONObject {
        val obj = JSONObject()
        obj.put("network_kind", p.networkKind.name)
        obj.put("captured_at_ms", p.capturedAtMs)
        if (p.homeV4Hash != null) obj.put("home_v4_hash", p.homeV4Hash)
        if (p.homeV4Tag != null) obj.put("home_v4_tag", p.homeV4Tag)
        if (p.homeV4AsnHash != null) obj.put("home_v4_asn_hash", p.homeV4AsnHash)
        if (p.homeV4AsnTag != null) obj.put("home_v4_asn_tag", p.homeV4AsnTag)
        obj.put("has_global_ipv6", p.hasGlobalIpv6)
        if (p.homeV6Prefix64Hash != null) obj.put("home_v6_prefix64_hash", p.homeV6Prefix64Hash)
        if (p.homeV6Prefix64Tag != null) obj.put("home_v6_prefix64_tag", p.homeV6Prefix64Tag)
        obj.put("isp_dns_ip_hashes", JSONArray(p.ispDnsIpHashes.toList()))
        obj.put("isp_dns_asn_hashes", JSONArray(p.ispDnsAsnHashes.toList()))
        obj.put("isp_dns_tags", JSONArray(p.ispDnsTags))
        obj.put("private_dns_active", p.privateDnsActive)
        obj.put("router_uses_public_dns_note", p.routerUsesPublicDnsNote)
        return obj
    }

    private fun decodeProfile(kind: NetworkKind, obj: JSONObject): BaselineProfile? {
        return try {
            BaselineProfile(
                networkKind = kind,
                capturedAtMs = obj.optLong("captured_at_ms", 0L),
                homeV4Hash = obj.optNullableString("home_v4_hash"),
                homeV4Tag = obj.optNullableString("home_v4_tag"),
                homeV4AsnHash = obj.optNullableString("home_v4_asn_hash"),
                homeV4AsnTag = obj.optNullableString("home_v4_asn_tag"),
                hasGlobalIpv6 = obj.optBoolean("has_global_ipv6", false),
                homeV6Prefix64Hash = obj.optNullableString("home_v6_prefix64_hash"),
                homeV6Prefix64Tag = obj.optNullableString("home_v6_prefix64_tag"),
                ispDnsIpHashes = obj.optStringSet("isp_dns_ip_hashes"),
                ispDnsAsnHashes = obj.optStringSet("isp_dns_asn_hashes"),
                ispDnsTags = obj.optStringList("isp_dns_tags"),
                privateDnsActive = obj.optBoolean("private_dns_active", false),
                routerUsesPublicDnsNote = obj.optBoolean("router_uses_public_dns_note", false)
            )
        } catch (_: Exception) {
            null
        }
    }

    private fun JSONObject.optNullableString(key: String): String? =
        if (has(key) && !isNull(key)) optString(key).takeIf { it.isNotEmpty() } else null

    private fun JSONObject.optStringSet(key: String): Set<String> {
        val arr = optJSONArray(key) ?: return emptySet()
        val out = linkedSetOf<String>()
        for (i in 0 until arr.length()) {
            val v = arr.optString(i)
            if (!v.isNullOrEmpty()) out.add(v)
        }
        return out
    }

    private fun JSONObject.optStringList(key: String): List<String> {
        val arr = optJSONArray(key) ?: return emptyList()
        val out = ArrayList<String>(arr.length())
        for (i in 0 until arr.length()) {
            val v = arr.optString(i)
            if (!v.isNullOrEmpty()) out.add(v)
        }
        return out
    }

    companion object {
        private const val PREFS_NAME = "ashgate_stress_baseline"
        private const val KEY_SALT_B64 = "salt_b64"
        private const val KEY_PROFILES_JSON = "profiles_json"
    }
}
