package io.ashgate.android

import java.net.URI
import java.net.URISyntaxException
import java.nio.charset.CharacterCodingException

/** Only VLESS and subscription links remain in the form after parsing. */
internal class ProfileLinkState(accepted: Boolean = false) {
    var accepted = accepted
        private set

    fun edited() {
        accepted = false
    }

    fun parse(value: String, fromVless: Boolean): ProfileInput.Input {
        val input = ProfileInput.formInput(value)
        if (input == ProfileInput.Kind.LINK || input == ProfileInput.Kind.SUBSCRIPTION) {
            accepted = true
        } else if (fromVless) {
            accepted = false
        }
        return input
    }

    fun needsParse(vless: Boolean, text: CharSequence) = text.isNotBlank() && (!vless || !accepted)
}

/**
 * What the profile form makes of pasted text, and how imported servers
 * find the profiles they replace. No Android types, so it is tested on the JVM.
 */
object ProfileInput {
    sealed interface Input
    enum class Kind : Input { LINK, SUBSCRIPTION, INSECURE_SUBSCRIPTION, INVALID_PROXY }

    class Proxy(
        val kind: String,
        val host: String,
        val port: Int,
        val user: String,
        val pass: String,
        val name: String,
        val confirmPlainHttp: Boolean,
    ) : Input

    /** kind() historically treats all unrecognised text as a link. The form only accepts VLESS. */
    fun formInput(text: String): Input {
        val input = kind(text)
        return if (input == Kind.LINK && !text.trim().startsWith("vless://", ignoreCase = true)) {
            Kind.INVALID_PROXY
        } else input
    }

    /**
     * A subscription is fetched outside the tunnel (Ashgate itself never goes
     * through it), so plain http:// would show the provider the panel's token
     * and every server with its UUID and keys. Only https:// is fetched.
     */
    fun kind(text: String): Input {
        val t = text.trim()
        val scheme = t.substringBefore("://", "").lowercase()
        if (scheme !in setOf("http", "https", "socks", "socks5", "socks5h", "tg")) return Kind.LINK
        return try {
            parse(scheme, t.substringAfter("://"))
        } catch (_: IllegalArgumentException) {
            Kind.INVALID_PROXY
        } catch (_: CharacterCodingException) {
            Kind.INVALID_PROXY
        } catch (_: URISyntaxException) {
            Kind.INVALID_PROXY
        }
    }

    private fun parse(scheme: String, raw: String): Input {
        require(raw.none { it.isISOControl() })
        val address = raw.substringBefore('#')
        val name = decode(raw.substringAfter('#', "")).trim()
        val target = address.substringBefore('?')
        val authority = target.substringBefore('/')
        require('\\' !in authority)
        val telegram = scheme == "https" && authority.substringBefore(':').equals("t.me", true) &&
            target.substringAfter('/', "").substringBefore('/').equals("socks", true)
        if (scheme == "tg" || telegram) {
            require(target.equals(if (scheme == "tg") "socks" else "t.me/socks", true))
            val params = mutableMapOf<String, String>()
            for (pair in address.substringAfter('?', "").split('&')) {
                val key = decode(pair.substringBefore('='), query = true)
                val value = decode(pair.substringAfter('=', ""), query = true)
                if (key in setOf("server", "port", "user", "pass")) {
                    require(params.put(key, value) == null)
                }
            }
            return proxy(
                "socks5", params["server"].orEmpty(), params["port"].orEmpty(),
                params["user"], params["pass"], name, allowBareIpv6 = true,
            )
        }

        val hasAuth = '@' in authority
        val endpoint = authority.substringAfter('@')
        require('@' !in endpoint)
        val hasPort = ':' in endpoint.substringAfterLast(']')
        val hasPathOrQuery = target.substringAfter('/', "").isNotEmpty() || '?' in address
        // Never retry a failed credential-bearing import as a subscription.
        if (!hasAuth && hasPathOrQuery && scheme == "http") return Kind.INSECURE_SUBSCRIPTION
        if (!hasAuth && (hasPathOrQuery || !hasPort) && scheme == "https") {
            // A raw /, ? or # in credentials can move @ out of the authority.
            require('@' !in address)
            require('@' !in raw || (!hasPort && ':' !in raw.substringAfter('@')))
            require(authority.isNotEmpty() && '%' !in authority)
            val host = requireNotNull(URI("https://$authority").host)
            // Never send a malformed Telegram proxy to the subscription endpoint.
            val isTelegram = host.removeSuffix(".").equals("t.me", ignoreCase = true)
            val path = decode(target.substring(authority.length))
            val query = decode(address.substring(target.length), query = true)
            require(!isTelegram || !path.trimStart('/').substringBefore('/').equals("socks", true))
            require(!credentialParam.containsMatchIn(query) || (!isTelegram && !serverParam.containsMatchIn(query)))
            return Kind.SUBSCRIPTION
        }
        require(hasPort && !hasPathOrQuery)
        val auth = authority.substringBefore('@').takeIf { hasAuth }
        return proxy(
            scheme, decode(endpoint.substringBeforeLast(':')), endpoint.substringAfterLast(':'),
            auth?.let { decode(it.substringBefore(':')) }, auth?.let { decode(it.substringAfter(':', "")) }, name,
        )
    }

    private fun proxy(
        scheme: String, server: String, portText: String, user: String?, pass: String?, name: String,
        allowBareIpv6: Boolean = false,
    ): Proxy {
        require(user == null || user.isNotBlank())
        require(pass == null || user != null)
        require(portText.all { it in '0'..'9' })
        val port = portText.toInt()
        require(port in 1..65535)
        val host = server.removeSurrounding("[", "]")
        val displayHost = if (':' in host) {
            require(allowBareIpv6 || server != host)
            require(host.all { it in "0123456789abcdefABCDEF:." })
            URI("http://[$host]/") // Validate IPv6 syntax without resolving a hostname.
            "[$host]"
        } else {
            require(server == host && host.removeSuffix(".").length in 1..253)
            val labels = host.removeSuffix(".").split('.')
            require(labels.all { dnsLabel.matches(it) })
            if (host.all { it in '0'..'9' || it == '.' }) {
                require(!host.endsWith('.') && labels.size == 4)
                require(labels.all { it.length <= 3 && (it == "0" || !it.startsWith('0')) && it.toInt() <= 255 })
            }
            host
        }
        val kind = if (scheme == "http" || scheme == "https") "http" else "socks5"
        return Proxy(
            kind, host, port, user.orEmpty(), pass.orEmpty(), name.ifEmpty { "$displayHost:$port" },
            confirmPlainHttp = scheme == "https",
        )
    }

    private val dnsLabel = Regex("[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")
    private val credentialParam = Regex("[?&](?:user|pass)=", RegexOption.IGNORE_CASE)
    private val serverParam = Regex("[?&]server=", RegexOption.IGNORE_CASE)

    private fun decode(raw: String, query: Boolean = false): String {
        val bytes = raw.encodeToByteArray(throwOnInvalidSequence = true)
        var read = 0
        var written = 0
        fun hex(): Int {
            require(read < bytes.size)
            val digit = bytes[read++].toInt().toChar().digitToIntOrNull(16)
            return requireNotNull(digit)
        }
        while (read < bytes.size) {
            val b = bytes[read++]
            bytes[written++] = when {
                b == '%'.code.toByte() -> (hex() * 16 + hex()).toByte()
                query && b == '+'.code.toByte() -> ' '.code.toByte()
                else -> b
            }
        }
        val value = bytes.decodeToString(endIndex = written, throwOnInvalidSequence = true)
        require(value.none { it.isISOControl() })
        return value
    }

    /**
     * The same server in a link: user (UUID), host and port, without the
     * name and parameters that a subscription may change between imports.
     * Null for anything that is not a vless:// link.
     */
    fun serverKey(link: String): String? {
        val t = link.trim()
        if (!t.startsWith("vless://", ignoreCase = true)) return null
        val key = t.substring("vless://".length).substringBefore('#').substringBefore('?').substringBefore('/')
        val at = key.indexOf('@')
        if (at <= 0 || at == key.lastIndex) return null
        val hostPort = key.substring(at + 1)
        val hasPort = if (hostPort.startsWith('[')) {
            val close = hostPort.indexOf(']')
            close >= 0 && close + 1 < hostPort.length && hostPort[close + 1] == ':'
        } else {
            hostPort.contains(':')
        }
        val normalized = if (hasPort) key else "$key:443"
        return normalized.lowercase()
    }

    /**
     * Ids for imported servers: a server that is already saved keeps its id
     * (so it is replaced, and stays selected), a new one gets null (a new id).
     * [existing] maps saved server keys to ids, several when a subscription
     * lists one server more than once: they are used in order. [edited] is
     * the id of the profile being edited, which the first imported server takes.
     */
    fun ids(existing: Map<String, List<String>>, incoming: List<String?>, edited: String?): List<String?> {
        val free = existing.mapValues { (_, ids) -> ArrayDeque(ids.filter { it != edited }) }
        return incoming.mapIndexed { i, key ->
            if (i == 0 && edited != null) edited else key?.let { free[it]?.removeFirstOrNull() }
        }
    }

    /**
     * When editing [edited] changes its server to one that was already saved
     * under another id, returns that redundant id so the server is not saved twice.
     */
    fun duplicateOnEdit(
        existing: Map<String, List<String>>,
        incoming: List<String?>,
        assignedIds: List<String?>,
        edited: String?,
    ): String? {
        if (edited == null) return null
        val firstKey = incoming.firstOrNull() ?: return null
        val savedForFirst = existing[firstKey] ?: return null
        if (edited in savedForFirst) return null
        val used = assignedIds.filterNotNull().toSet()
        return savedForFirst.firstOrNull { it !in used }
    }

    /** The fragment is a display label. Preserve query parameters and credential case exactly. */
    internal fun connection(
        kind: String, link: String, host: String, port: Int, user: String, pass: String,
    ): List<String> = listOf(
        kind.ifEmpty { "vless" }, link.trim().substringBefore('#'), host, port.toString(), user, pass,
    )

    internal fun changedIds(
        previous: Map<String, String>, incoming: Map<String, String>, connectionOf: (String) -> List<String>,
    ): Set<String> = buildSet {
        for ((id, json) in incoming) {
            val old = previous[id]
            if (old == null || (old != json && connectionOf(old) != connectionOf(json))) add(id)
        }
    }

    /** Persist the whole edit before deciding whether a running tunnel needs the new profile. */
    internal fun saveAndReconnect(
        existing: Map<String, List<String>>,
        incoming: List<String?>,
        edited: String?,
        persist: (assigned: List<String?>, duplicate: String?) -> Set<String>,
        activeSelection: () -> String?,
        reconnect: () -> Unit,
    ): Set<String> {
        val assigned = ids(existing, incoming, edited)
        val duplicate = duplicateOnEdit(existing, incoming, assigned, edited)
        val changed = persist(assigned, duplicate)
        if (activeSelection()?.let { it in changed } == true) reconnect()
        return changed
    }
}
