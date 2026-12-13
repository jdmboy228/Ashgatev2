package app.ashgate.stress.security

import app.ashgate.stress.model.BaselineHash
import app.ashgate.stress.model.StressReport

/**
 * Sanitizes logs, error messages, and exported JSON/TXT reports so no raw IPv4,
 * raw IPv6, proxy link, subscription URL, UUID, credential, or token can ever
 * survive into exported artifacts.
 */
object ReportSanitizer {

    private val proxyUriRegex = Regex(
        """(?i)\b(?:vless|vmess|trojan|ss|ssr|socks5|socks|hysteria2|hy2|tuic)://[^\s"'<>\\]+"""
    )

    private val subUrlRegex = Regex(
        """(?i)https?://[^\s"'<>\\]*(?:/sub(?:$|[/?#\s"'<>])|/subscription(?:$|[/?#\s"'<>]))[^\s"'<>\\]*"""
    )

    private val credUrlRegex = Regex(
        """(?i)(?:https?://|socks5?://)?[^\s/:@"'<>\\]+:[^\s@"'<>\\]+@[A-Za-z0-9.\-_:\[\]]+(?:/[^\s"'<>\\]*)?"""
    )

    private val authHeaderRegex = Regex(
        """(?i)\b(authorization\s*:\s*(?:bearer|basic|token)\s+)[^\s\r\n"'<>]+"""
    )

    private val bearerRegex = Regex(
        """(?i)\b(bearer\s+)[A-Za-z0-9\-._~+/]+=*"""
    )

    private val secretParamRegex = Regex(
        """(?i)\b(pbk|sid|spx|publickey|public_key|shortid|short_id|password|passwd|pass|pwd|token|access_token|refresh_token|secret|apikey|api_key|privatekey|private_key|fp_key|auth)\s*([=:])\s*([^\s&"'<>\\,;}]+)"""
    )

    private val secretJsonRegex = Regex(
        """(?i)("(?:pbk|sid|spx|publickey|public_key|shortid|short_id|password|passwd|pass|pwd|token|access_token|refresh_token|secret|apikey|api_key|privatekey|private_key|fp_key|auth)"\s*:\s*)"([^"]*)""""
    )

    private val dashedUuidRegex = Regex(
        """\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"""
    )

    private val hex32UuidRegex = Regex(
        """\b[0-9a-fA-F]{32}\b"""
    )

    private val ipv6CandidateRegex = Regex(
        """(?<![0-9a-fA-F:])(?:\[[0-9a-fA-F:.]+(?:%[A-Za-z0-9_.\-]+)?\](?::\d{1,5})?|(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:\.\d{1,3}){0,3}(?:%[A-Za-z0-9_.\-]+)?)"""
    )

    private val ipv4Regex = Regex(
        """(?<![0-9.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![0-9.])"""
    )

    internal fun prepareExtraSecrets(extraSecrets: Collection<String>): List<String> {
        if (extraSecrets.isEmpty()) return emptyList()
        return extraSecrets
            .asSequence()
            .map { it.trim() }
            .filter { it.length >= 3 }
            .distinct()
            .sortedByDescending { it.length }
            .toList()
    }

    internal fun sanitizeTextPrepared(input: String, preparedSecrets: List<String>): String {
        if (input.isEmpty()) return input
        var out = input

        if (preparedSecrets.isNotEmpty()) {
            for (secret in preparedSecrets) {
                out = out.replace(secret, "[REDACTED_SECRET]")
            }
        }

        out = proxyUriRegex.replace(out, "[REDACTED_PROXY_URI]")
        out = subUrlRegex.replace(out, "[REDACTED_SUB_URL]")
        out = credUrlRegex.replace(out, "[REDACTED_CRED_URL]")
        out = authHeaderRegex.replace(out) { "${it.groupValues[1]}[REDACTED_SECRET]" }
        out = bearerRegex.replace(out) { "${it.groupValues[1]}[REDACTED_SECRET]" }
        out = secretJsonRegex.replace(out) { "${it.groupValues[1]}\"[REDACTED_SECRET]\"" }
        out = secretParamRegex.replace(out) { "${it.groupValues[1]}${it.groupValues[2]}[REDACTED_SECRET]" }
        out = dashedUuidRegex.replace(out, "[REDACTED_UUID]")
        out = hex32UuidRegex.replace(out, "[REDACTED_UUID]")

        out = ipv6CandidateRegex.replace(out) { match ->
            val candidate = match.value
            if (candidate != "::" && BaselineHash.isLikelyIpv6(candidate)) {
                "[REDACTED_IP6]"
            } else {
                candidate
            }
        }

        out = ipv4Regex.replace(out, "[REDACTED_IP4]")
        return out
    }

    fun sanitizeText(input: String, extraSecrets: Collection<String> = emptyList()): String {
        if (input.isEmpty()) return input
        return sanitizeTextPrepared(input, prepareExtraSecrets(extraSecrets))
    }

    /**
     * Checks [text] for any unsanitized IPv4, IPv6, proxy URI, subscription URL,
     * credentialed URL, UUID, or secret parameter. Returns violation category tags.
     */
    fun containsRawIpOrSecret(text: String): List<String> {
        if (text.isEmpty()) return emptyList()
        val violations = mutableListOf<String>()

        if (proxyUriRegex.containsMatchIn(text)) violations += "proxy_uri"
        if (subUrlRegex.containsMatchIn(text)) violations += "subscription_url"
        if (credUrlRegex.containsMatchIn(text)) violations += "credential_url"
        if (dashedUuidRegex.containsMatchIn(text) || hex32UuidRegex.containsMatchIn(text)) {
            violations += "uuid"
        }
        val hasSecretParam = authHeaderRegex.findAll(text).any {
            !it.value.endsWith("[REDACTED_SECRET]")
        } ||
            bearerRegex.findAll(text).any {
                !it.value.endsWith("[REDACTED_SECRET]")
            } ||
            secretJsonRegex.findAll(text).any { it.groupValues[2] != "[REDACTED_SECRET]" } ||
            secretParamRegex.findAll(text).any { it.groupValues[3] != "[REDACTED_SECRET]" }
        if (hasSecretParam) violations += "secret_param"

        val hasIpv6 = ipv6CandidateRegex.findAll(text).any { m ->
            m.value != "::" && BaselineHash.isLikelyIpv6(m.value)
        }
        if (hasIpv6) violations += "raw_ipv6"

        if (ipv4Regex.containsMatchIn(text)) violations += "raw_ipv4"
        return violations
    }

    fun formatReportJson(report: StressReport, extraSecrets: Collection<String> = emptyList()): String {
        val prepared = prepareExtraSecrets(extraSecrets)
        return ReportJsonFormatter.format(
            report = report,
            extraSecrets = prepared,
            sanitize = { raw -> sanitizeTextPrepared(raw, prepared) },
            barrier = { rendered -> enforceSanitizationBarrierPrepared(rendered, prepared) }
        )
    }

    fun formatReportText(report: StressReport, extraSecrets: Collection<String> = emptyList()): String {
        val prepared = prepareExtraSecrets(extraSecrets)
        return ReportTextFormatter.format(
            report = report,
            extraSecrets = prepared,
            sanitize = { raw -> sanitizeTextPrepared(raw, prepared) },
            barrier = { rendered -> enforceSanitizationBarrierPrepared(rendered, prepared) }
        )
    }

    internal fun enforceSanitizationBarrier(
        rendered: String,
        extraSecrets: Collection<String>
    ): String = enforceSanitizationBarrierPrepared(rendered, prepareExtraSecrets(extraSecrets))

    internal fun enforceSanitizationBarrierPrepared(
        rendered: String,
        preparedSecrets: List<String>
    ): String {
        val firstPassViolations = containsRawIpOrSecret(rendered)
        if (firstPassViolations.isEmpty()) return rendered
        val reSanitized = sanitizeTextPrepared(rendered, preparedSecrets)
        val remaining = containsRawIpOrSecret(reSanitized)
        if (remaining.isNotEmpty()) {
            throw IllegalStateException("Sanitization barrier rejected output: ${remaining.joinToString(",")}")
        }
        return reSanitized
    }
}
