package app.ashgate.stress.security

import app.ashgate.stress.model.BaselineHash
import app.ashgate.stress.model.CheckResult
import app.ashgate.stress.model.CheckStatus
import app.ashgate.stress.model.LoadMetrics
import app.ashgate.stress.model.StressReport
import app.ashgate.stress.model.TimeFormat
import app.ashgate.stress.model.WindowLeakFinding
import app.ashgate.stress.model.WindowSummary
import java.util.Locale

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

    fun sanitizeText(input: String, extraSecrets: Collection<String> = emptyList()): String {
        if (input.isEmpty()) return input
        var out = input

        if (extraSecrets.isNotEmpty()) {
            val sorted = extraSecrets
                .asSequence()
                .map { it.trim() }
                .filter { it.length >= 3 }
                .distinct()
                .sortedByDescending { it.length }
            for (secret in sorted) {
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
        val sb = StringBuilder(4096)
        fun s(raw: String): String = jsonString(sanitizeText(raw, extraSecrets))

        sb.append("{\n")
        sb.append("  \"report_version\": ").append(report.reportVersion).append(",\n")
        sb.append("  \"app_version\": ").append(s(report.appVersion)).append(",\n")
        sb.append("  \"timestamp_msk\": ").append(s(TimeFormat.formatMskIso(report.generatedAtMs))).append(",\n")
        sb.append("  \"timestamp_msk_human\": ").append(s(TimeFormat.formatMsk(report.generatedAtMs))).append(",\n")
        sb.append("  \"timestamp_utc\": ").append(s(TimeFormat.formatUtcIso(report.generatedAtMs))).append(",\n")
        sb.append("  \"run_mode\": ").append(s(report.runMode)).append(",\n")
        sb.append("  \"current_network\": ").append(s(report.currentNetwork.name)).append(",\n")
        sb.append("  \"current_network_label\": ").append(s(report.currentNetwork.labelRu)).append(",\n")
        sb.append("  \"vpn_active\": ").append(report.vpnActive).append(",\n")
        sb.append("  \"private_dns_active\": ").append(report.privateDnsActive).append(",\n")
        sb.append("  \"saved_baseline_networks\": [")
        sb.append(report.savedBaselineNetworks.joinToString(", ") { s(it.name) })
        sb.append("],\n")
        sb.append("  \"missing_current_baseline\": ").append(report.missingCurrentBaseline).append(",\n")
        sb.append("  \"ru_rule_note\": ").append(s(report.ruRuleNote)).append(",\n")

        sb.append("  \"results\": [\n")
        report.results.forEachIndexed { idx, res ->
            appendCheckResultJson(sb, res, extraSecrets)
            if (idx < report.results.lastIndex) sb.append(',')
            sb.append('\n')
        }
        sb.append("  ],\n")

        sb.append("  \"window_summary\": ")
        if (report.windowSummary != null) {
            appendWindowSummaryJson(sb, report.windowSummary, extraSecrets)
        } else {
            sb.append("null")
        }
        sb.append(",\n")

        sb.append("  \"load_metrics\": ")
        if (report.loadMetrics != null) {
            appendLoadMetricsJson(sb, report.loadMetrics, extraSecrets)
        } else {
            sb.append("null")
        }
        sb.append(",\n")

        sb.append("  \"logs\": [\n")
        report.logs.forEachIndexed { idx, log ->
            sb.append("    { ")
            sb.append("\"timestamp_msk\": ").append(s(TimeFormat.formatMskIso(log.timestampMs))).append(", ")
            sb.append("\"timestamp_utc\": ").append(s(TimeFormat.formatUtcIso(log.timestampMs))).append(", ")
            sb.append("\"level\": ").append(s(log.level)).append(", ")
            sb.append("\"tag\": ").append(s(log.tag)).append(", ")
            sb.append("\"message\": ").append(s(log.message))
            sb.append(" }")
            if (idx < report.logs.lastIndex) sb.append(',')
            sb.append('\n')
        }
        sb.append("  ]\n")
        sb.append("}\n")

        return enforceSanitizationBarrier(sb.toString(), extraSecrets)
    }

    fun formatReportText(report: StressReport, extraSecrets: Collection<String> = emptyList()): String {
        val sb = StringBuilder(4096)
        fun clean(raw: String): String = sanitizeText(raw, extraSecrets)

        sb.append("============================================================\n")
        sb.append("ASHGATE STRESS — ОТЧЁТ О ПРОВЕРКЕ УТЕЧЕК И НАГРУЗКИ\n")
        sb.append("============================================================\n")
        sb.append("Версия приложения: ").append(clean(report.appVersion)).append('\n')
        sb.append("Время отчёта (MSK): ").append(TimeFormat.formatMsk(report.generatedAtMs)).append('\n')
        sb.append("Время отчёта (UTC): ").append(TimeFormat.formatUtcIso(report.generatedAtMs)).append('\n')
        sb.append("Режим прогона:      ").append(clean(report.runMode)).append('\n')
        sb.append("Текущая сеть:       ").append(clean(report.currentNetwork.labelRu)).append('\n')
        sb.append("VPN активен:        ").append(if (report.vpnActive) "да" else "нет").append('\n')
        sb.append("Private DNS:        ").append(if (report.privateDnsActive) "включён" else "выключен").append('\n')
        val baselineList = if (report.savedBaselineNetworks.isEmpty()) {
            "нет"
        } else {
            report.savedBaselineNetworks.joinToString(", ") { it.labelRu }
        }
        sb.append("Эталоны сетей:      ").append(baselineList).append('\n')
        if (report.missingCurrentBaseline) {
            sb.append("ВНИМАНИЕ: Для текущей сети (")
                .append(clean(report.currentNetwork.labelRu))
                .append(") эталон не снят.\n")
        }
        sb.append("\nПравило РФ-маршрутизации: ").append(clean(report.ruRuleNote)).append("\n\n")

        sb.append("------------------------------------------------------------\n")
        sb.append("СВОДКА ПРОВЕРОК\n")
        sb.append("------------------------------------------------------------\n")
        for (res in report.results) {
            val badge = statusBadge(res.status)
            sb.append(String.format(Locale.US, "[%-7s] %s — %s\n", badge, res.id.titleRu, clean(res.headline)))
            if (res.startedAtMs > 0L) {
                sb.append("          Время: ")
                    .append(TimeFormat.formatMskShort(res.startedAtMs))
                if (res.finishedAtMs >= res.startedAtMs && res.finishedAtMs > 0L) {
                    sb.append(" .. ").append(TimeFormat.formatMskShort(res.finishedAtMs))
                }
                sb.append('\n')
            }
            sb.append("          ").append(clean(res.explanation)).append('\n')
            for (sub in res.subChecks) {
                sb.append(
                    String.format(
                        Locale.US,
                        "            - [%-4s] %s: %s\n",
                        statusBadge(sub.status),
                        clean(sub.name),
                        clean(sub.summary)
                    )
                )
            }
        }

        report.windowSummary?.let { win ->
            sb.append("\n------------------------------------------------------------\n")
            sb.append("ОКНА УТЕЧЕК (МОНИТОРИНГ ПЕРЕКЛЮЧЕНИЙ И ПЕРЕЗАПУСКА)\n")
            sb.append("------------------------------------------------------------\n")
            sb.append("Длительность:        ").append(win.durationMs).append(" мс\n")
            sb.append("Всего проб:          ").append(win.totalProbes)
                .append(" (HTTPS=").append(win.httpsProbes)
                .append(", DNS=").append(win.dnsProbes)
                .append(", UDP=").append(win.udpProbes).append(")\n")
            sb.append("Заблокировано/ошибки: ").append(win.blockedCount).append(" / ").append(win.errorCount).append('\n')
            sb.append("Время без VPN:       ").append(win.vpnAbsentDurationMs).append(" мс\n")
            if (win.transitionsObserved.isNotEmpty()) {
                sb.append("Переходы:            ").append(clean(win.transitionsObserved.joinToString("; "))).append('\n')
            }
            if (win.activeVpnLeaks.isEmpty()) {
                sb.append("Утечки при активном VPN: 0\n")
            } else {
                sb.append("УТЕЧКИ ПРИ АКТИВНОМ VPN:\n")
                for (f in win.activeVpnLeaks) {
                    sb.append("  * ").append(TimeFormat.formatMsk(f.timestampMs))
                        .append(" [").append(clean(f.probeType)).append("] ")
                        .append(clean(f.reason))
                    f.recentEvent?.let { sb.append(" (событие: ").append(clean(it)).append(')') }
                    sb.append('\n')
                }
            }
            if (win.vpnAbsentLeaks.isNotEmpty()) {
                sb.append("Прохождения в окне без VPN (vpn_absent_window): ")
                    .append(win.vpnAbsentLeaks.size).append('\n')
                for (f in win.vpnAbsentLeaks) {
                    sb.append("  * ").append(TimeFormat.formatMsk(f.timestampMs))
                        .append(" [").append(clean(f.probeType)).append("] ")
                        .append(clean(f.reason)).append('\n')
                }
            }
        }

        report.loadMetrics?.let { load ->
            sb.append("\n------------------------------------------------------------\n")
            sb.append("НАГРУЗОЧНЫЙ СТРЕСС-ТЕСТ\n")
            sb.append("------------------------------------------------------------\n")
            sb.append("Длительность:    ").append(load.durationMs).append(" мс\n")
            sb.append(String.format(Locale.US, "Поток загрузки:  %.2f Мбит/с\n", load.downloadMbps))
            sb.append("HTTPS:           ").append(load.httpsCount)
                .append(" (ошибок=").append(load.httpsErrors)
                .append(", p50=").append(load.httpsP50Ms)
                .append(" мс, p95=").append(load.httpsP95Ms)
                .append(" мс, p99=").append(load.httpsP99Ms).append(" мс)\n")
            sb.append(
                String.format(
                    Locale.US,
                    "DNS:             %d (%.1f qps, ошибок=%d, p50=%d мс, p95=%d мс)\n",
                    load.dnsCount,
                    load.dnsQps,
                    load.dnsErrors,
                    load.dnsP50Ms,
                    load.dnsP95Ms
                )
            )
            sb.append("UDP:             ").append(load.udpCount)
                .append(" (ошибок/блок=").append(load.udpErrors)
                .append(", p50=").append(load.udpP50Ms)
                .append(" мс, p95=").append(load.udpP95Ms).append(" мс)\n")
            sb.append("Восстановление:  ").append(load.recoveryTimeMs?.let { "$it мс" } ?: "мгновенно").append('\n')
            sb.append("Память (avail):  старт=").append(load.availMemStartKb)
                .append(" KB, мин=").append(load.availMemMinKb)
                .append(" KB, конец=").append(load.availMemEndKb)
                .append(" KB | selfPssΔ=").append(load.selfPssDeltaKb).append(" KB\n")
            sb.append("Утечки в нагрузке: ").append(load.leaksDuringLoad.size).append('\n')
            for (f in load.leaksDuringLoad) {
                sb.append("  * ").append(TimeFormat.formatMsk(f.timestampMs))
                    .append(" [").append(clean(f.probeType)).append("] ")
                    .append(clean(f.reason)).append('\n')
            }
        }

        if (report.logs.isNotEmpty()) {
            sb.append("\n------------------------------------------------------------\n")
            sb.append("ЖУРНАЛ (ПОСЛЕДНИЕ СОБЫТИЯ, MSK)\n")
            sb.append("------------------------------------------------------------\n")
            for (log in report.logs) {
                sb.append(TimeFormat.formatMsk(log.timestampMs))
                    .append(" [").append(clean(log.level)).append("] ")
                    .append(clean(log.tag)).append(": ")
                    .append(clean(log.message)).append('\n')
            }
        }

        return enforceSanitizationBarrier(sb.toString(), extraSecrets)
    }

    private fun enforceSanitizationBarrier(
        rendered: String,
        extraSecrets: Collection<String>
    ): String {
        val firstPassViolations = containsRawIpOrSecret(rendered)
        if (firstPassViolations.isEmpty()) return rendered
        val reSanitized = sanitizeText(rendered, extraSecrets)
        val remaining = containsRawIpOrSecret(reSanitized)
        if (remaining.isNotEmpty()) {
            throw IllegalStateException("Sanitization barrier rejected output: ${remaining.joinToString(",")}")
        }
        return reSanitized
    }

    private fun appendCheckResultJson(
        sb: StringBuilder,
        res: CheckResult,
        extraSecrets: Collection<String>
    ) {
        fun s(raw: String): String = jsonString(sanitizeText(raw, extraSecrets))
        sb.append("    {\n")
        sb.append("      \"id\": ").append(s(res.id.name)).append(",\n")
        sb.append("      \"title_ru\": ").append(s(res.id.titleRu)).append(",\n")
        sb.append("      \"status\": ").append(s(res.status.name)).append(",\n")
        sb.append("      \"headline\": ").append(s(res.headline)).append(",\n")
        sb.append("      \"explanation\": ").append(s(res.explanation)).append(",\n")
        sb.append("      \"started_at_msk\": ").append(s(TimeFormat.formatMskIso(res.startedAtMs))).append(",\n")
        sb.append("      \"started_at_utc\": ").append(s(TimeFormat.formatUtcIso(res.startedAtMs))).append(",\n")
        sb.append("      \"finished_at_msk\": ").append(s(TimeFormat.formatMskIso(res.finishedAtMs))).append(",\n")
        sb.append("      \"finished_at_utc\": ").append(s(TimeFormat.formatUtcIso(res.finishedAtMs))).append(",\n")
        sb.append("      \"sub_checks\": [\n")
        res.subChecks.forEachIndexed { idx, sub ->
            sb.append("        { ")
            sb.append("\"name\": ").append(s(sub.name)).append(", ")
            sb.append("\"status\": ").append(s(sub.status.name)).append(", ")
            sb.append("\"summary\": ").append(s(sub.summary)).append(", ")
            sb.append("\"details\": {")
            val entries = sub.details.entries.toList()
            entries.forEachIndexed { eIdx, (k, v) ->
                sb.append(s(k)).append(": ").append(s(v))
                if (eIdx < entries.lastIndex) sb.append(", ")
            }
            sb.append("} }")
            if (idx < res.subChecks.lastIndex) sb.append(',')
            sb.append('\n')
        }
        sb.append("      ]\n")
        sb.append("    }")
    }

    private fun appendWindowSummaryJson(
        sb: StringBuilder,
        win: WindowSummary,
        extraSecrets: Collection<String>
    ) {
        fun s(raw: String): String = jsonString(sanitizeText(raw, extraSecrets))
        sb.append("{\n")
        sb.append("    \"duration_ms\": ").append(win.durationMs).append(",\n")
        sb.append("    \"total_probes\": ").append(win.totalProbes).append(",\n")
        sb.append("    \"https_probes\": ").append(win.httpsProbes).append(",\n")
        sb.append("    \"dns_probes\": ").append(win.dnsProbes).append(",\n")
        sb.append("    \"udp_probes\": ").append(win.udpProbes).append(",\n")
        sb.append("    \"blocked_count\": ").append(win.blockedCount).append(",\n")
        sb.append("    \"error_count\": ").append(win.errorCount).append(",\n")
        sb.append("    \"vpn_absent_duration_ms\": ").append(win.vpnAbsentDurationMs).append(",\n")
        sb.append("    \"transitions_observed\": [")
        sb.append(win.transitionsObserved.joinToString(", ") { s(it) })
        sb.append("],\n")
        sb.append("    \"active_vpn_leaks\": ")
        appendLeakFindingsJson(sb, win.activeVpnLeaks, extraSecrets)
        sb.append(",\n")
        sb.append("    \"vpn_absent_leaks\": ")
        appendLeakFindingsJson(sb, win.vpnAbsentLeaks, extraSecrets)
        sb.append('\n')
        sb.append("  }")
    }

    private fun appendLoadMetricsJson(
        sb: StringBuilder,
        load: LoadMetrics,
        extraSecrets: Collection<String>
    ) {
        sb.append("{\n")
        sb.append("    \"duration_ms\": ").append(load.durationMs).append(",\n")
        sb.append("    \"download_mbps\": ").append(String.format(Locale.US, "%.3f", load.downloadMbps)).append(",\n")
        sb.append("    \"https_count\": ").append(load.httpsCount).append(",\n")
        sb.append("    \"https_errors\": ").append(load.httpsErrors).append(",\n")
        sb.append("    \"https_p50_ms\": ").append(load.httpsP50Ms).append(",\n")
        sb.append("    \"https_p95_ms\": ").append(load.httpsP95Ms).append(",\n")
        sb.append("    \"https_p99_ms\": ").append(load.httpsP99Ms).append(",\n")
        sb.append("    \"dns_count\": ").append(load.dnsCount).append(",\n")
        sb.append("    \"dns_qps\": ").append(String.format(Locale.US, "%.2f", load.dnsQps)).append(",\n")
        sb.append("    \"dns_errors\": ").append(load.dnsErrors).append(",\n")
        sb.append("    \"dns_p50_ms\": ").append(load.dnsP50Ms).append(",\n")
        sb.append("    \"dns_p95_ms\": ").append(load.dnsP95Ms).append(",\n")
        sb.append("    \"udp_count\": ").append(load.udpCount).append(",\n")
        sb.append("    \"udp_errors\": ").append(load.udpErrors).append(",\n")
        sb.append("    \"udp_p50_ms\": ").append(load.udpP50Ms).append(",\n")
        sb.append("    \"udp_p95_ms\": ").append(load.udpP95Ms).append(",\n")
        sb.append("    \"recovery_time_ms\": ").append(load.recoveryTimeMs?.toString() ?: "null").append(",\n")
        sb.append("    \"avail_mem_start_kb\": ").append(load.availMemStartKb).append(",\n")
        sb.append("    \"avail_mem_min_kb\": ").append(load.availMemMinKb).append(",\n")
        sb.append("    \"avail_mem_end_kb\": ").append(load.availMemEndKb).append(",\n")
        sb.append("    \"self_pss_delta_kb\": ").append(load.selfPssDeltaKb).append(",\n")
        sb.append("    \"leaks_during_load\": ")
        appendLeakFindingsJson(sb, load.leaksDuringLoad, extraSecrets)
        sb.append('\n')
        sb.append("  }")
    }

    private fun appendLeakFindingsJson(
        sb: StringBuilder,
        findings: List<WindowLeakFinding>,
        extraSecrets: Collection<String>
    ) {
        fun s(raw: String): String = jsonString(sanitizeText(raw, extraSecrets))
        if (findings.isEmpty()) {
            sb.append("[]")
            return
        }
        sb.append("[\n")
        findings.forEachIndexed { idx, f ->
            sb.append("      { ")
            sb.append("\"timestamp_msk\": ").append(s(TimeFormat.formatMskIso(f.timestampMs))).append(", ")
            sb.append("\"timestamp_utc\": ").append(s(TimeFormat.formatUtcIso(f.timestampMs))).append(", ")
            sb.append("\"probe_type\": ").append(s(f.probeType)).append(", ")
            sb.append("\"reason\": ").append(s(f.reason)).append(", ")
            sb.append("\"network_kind\": ").append(s(f.networkKind.name)).append(", ")
            sb.append("\"vpn_active\": ").append(f.vpnActive).append(", ")
            sb.append("\"recent_event\": ").append(f.recentEvent?.let { s(it) } ?: "null")
            sb.append(" }")
            if (idx < findings.lastIndex) sb.append(',')
            sb.append('\n')
        }
        sb.append("    ]")
    }

    private fun statusBadge(status: CheckStatus): String = when (status) {
        CheckStatus.PASS -> "PASS"
        CheckStatus.FAIL -> "FAIL"
        CheckStatus.WARN -> "WARN"
        CheckStatus.SKIP -> "SKIP"
        CheckStatus.RUNNING -> "RUN"
        CheckStatus.PENDING -> "WAIT"
    }

    private fun jsonString(value: String): String {
        val out = StringBuilder(value.length + 4)
        out.append('"')
        for (ch in value) {
            when (ch) {
                '\\' -> out.append("\\\\")
                '"' -> out.append("\\\"")
                '\b' -> out.append("\\b")
                '\u000c' -> out.append("\\f")
                '\n' -> out.append("\\n")
                '\r' -> out.append("\\r")
                '\t' -> out.append("\\t")
                else -> {
                    if (ch.code < 0x20) {
                        out.append(String.format(Locale.US, "\\u%04x", ch.code))
                    } else {
                        out.append(ch)
                    }
                }
            }
        }
        out.append('"')
        return out.toString()
    }
}
