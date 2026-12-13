package app.ashgate.stress.security

import app.ashgate.stress.model.CheckResult
import app.ashgate.stress.model.LoadMetrics
import app.ashgate.stress.model.StressReport
import app.ashgate.stress.model.TimeFormat
import app.ashgate.stress.model.WindowLeakFinding
import app.ashgate.stress.model.WindowSummary
import java.util.Locale

/**
 * Renders a [StressReport] into sanitized, human-readable JSON and applies
 * [ReportSanitizer.enforceSanitizationBarrier] before returning.
 */
internal object ReportJsonFormatter {

    fun format(
        report: StressReport,
        extraSecrets: Collection<String> = emptyList(),
        sanitize: (String) -> String = { raw -> ReportSanitizer.sanitizeText(raw, extraSecrets) },
        barrier: (String) -> String = { rendered -> ReportSanitizer.enforceSanitizationBarrier(rendered, extraSecrets) }
    ): String {
        val sb = StringBuilder(4096)
        fun s(raw: String): String = jsonString(sanitize(raw))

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
            appendCheckResultJson(sb, res, sanitize)
            if (idx < report.results.lastIndex) sb.append(',')
            sb.append('\n')
        }
        sb.append("  ],\n")

        sb.append("  \"window_summary\": ")
        if (report.windowSummary != null) {
            appendWindowSummaryJson(sb, report.windowSummary, sanitize)
        } else {
            sb.append("null")
        }
        sb.append(",\n")

        sb.append("  \"load_metrics\": ")
        if (report.loadMetrics != null) {
            appendLoadMetricsJson(sb, report.loadMetrics, sanitize)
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

        return barrier(sb.toString())
    }

    private fun appendCheckResultJson(
        sb: StringBuilder,
        res: CheckResult,
        sanitize: (String) -> String
    ) {
        fun s(raw: String): String = jsonString(sanitize(raw))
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
        sanitize: (String) -> String
    ) {
        fun s(raw: String): String = jsonString(sanitize(raw))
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
        appendLeakFindingsJson(sb, win.activeVpnLeaks, sanitize)
        sb.append(",\n")
        sb.append("    \"vpn_absent_leaks\": ")
        appendLeakFindingsJson(sb, win.vpnAbsentLeaks, sanitize)
        sb.append('\n')
        sb.append("  }")
    }

    private fun appendLoadMetricsJson(
        sb: StringBuilder,
        load: LoadMetrics,
        sanitize: (String) -> String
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
        appendLeakFindingsJson(sb, load.leaksDuringLoad, sanitize)
        sb.append('\n')
        sb.append("  }")
    }

    private fun appendLeakFindingsJson(
        sb: StringBuilder,
        findings: List<WindowLeakFinding>,
        sanitize: (String) -> String
    ) {
        fun s(raw: String): String = jsonString(sanitize(raw))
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
