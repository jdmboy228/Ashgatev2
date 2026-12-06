package io.ashgate.android

/**
 * Pure helper for extracting and safely formatting incoming `vless://` intent links.
 * ZERO `android.*` and ZERO `org.json.*` imports so it runs in plain JVM unit tests.
 */
object VlessIntent {
    private const val ACTION_VIEW = "android.intent.action.VIEW"
    private const val SCHEME_PREFIX = "vless://"

    /**
     * Returns the trimmed `vless://` link when [action] is `Intent.ACTION_VIEW` and [dataString]
     * is non-blank and starts with `vless://` (case-insensitive); returns null otherwise.
     */
    fun extractLink(action: String?, dataString: String?): String? {
        if (action != ACTION_VIEW) return null
        val trimmed = dataString?.trim() ?: return null
        if (trimmed.isEmpty() || !trimmed.startsWith(SCHEME_PREFIX, ignoreCase = true)) return null
        return trimmed
    }

    /**
     * Safely extracts `host:port` (or bare `host` when no port is present) from [rawLink]
     * for display in the confirmation dialog, stripping userinfo/UUID, path, query params
     * (`pbk`, `sid`, etc.), and fragment. Returns `""` if no host can be safely isolated.
     */
    fun displayHost(rawLink: String): String {
        val trimmed = rawLink.trim()
        if (!trimmed.startsWith(SCHEME_PREFIX, ignoreCase = true)) return ""
        val afterScheme = trimmed.substring(SCHEME_PREFIX.length)
        val authorityEnd = afterScheme.indexOfAny(charArrayOf('/', '?', '#')).let {
            if (it < 0) afterScheme.length else it
        }
        val authority = afterScheme.substring(0, authorityEnd)
        val at = authority.lastIndexOf('@')
        if (at < 0) return ""
        val hostPort = authority.substring(at + 1).trim()
        if (hostPort.isEmpty()) return ""

        if (hostPort.startsWith('[')) {
            val close = hostPort.indexOf(']')
            if (close <= 1) return ""
            val host = hostPort.substring(0, close + 1)
            val rest = hostPort.substring(close + 1)
            if (rest.isEmpty()) return host
            if (!rest.startsWith(':')) return ""
            val port = rest.substring(1)
            if (port.isEmpty()) return host
            return if (port.all { it in '0'..'9' }) "$host:$port" else ""
        }

        val firstColon = hostPort.indexOf(':')
        if (firstColon < 0) return hostPort
        val lastColon = hostPort.lastIndexOf(':')
        if (firstColon == lastColon) {
            val host = hostPort.substring(0, firstColon)
            val port = hostPort.substring(firstColon + 1)
            if (host.isEmpty()) return ""
            if (port.isEmpty()) return host
            return if (port.all { it in '0'..'9' }) "$host:$port" else ""
        }
        return hostPort
    }
}
