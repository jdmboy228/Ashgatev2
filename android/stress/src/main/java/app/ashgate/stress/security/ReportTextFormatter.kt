package app.ashgate.stress.security

import app.ashgate.stress.model.CheckResult
import app.ashgate.stress.model.CheckStatus
import app.ashgate.stress.model.LoadMetrics
import app.ashgate.stress.model.LogEntry
import app.ashgate.stress.model.StressReport
import app.ashgate.stress.model.TimeFormat
import app.ashgate.stress.model.WindowSummary
import java.util.Locale

/**
 * Renders a [StressReport] into sanitized Russian plain text and applies
 * [ReportSanitizer.enforceSanitizationBarrier] before returning.
 */
internal object ReportTextFormatter {

    fun format(
        report: StressReport,
        extraSecrets: Collection<String> = emptyList(),
        sanitize: (String) -> String = { raw -> ReportSanitizer.sanitizeText(raw, extraSecrets) },
        barrier: (String) -> String = { rendered -> ReportSanitizer.enforceSanitizationBarrier(rendered, extraSecrets) }
    ): String {
        val sb = StringBuilder(4096)
        appendHeader(sb, report, sanitize)
        appendResults(sb, report.results, sanitize)
        report.windowSummary?.let { appendWindowSummary(sb, it, sanitize) }
        report.loadMetrics?.let { appendLoadMetrics(sb, it, sanitize) }
        if (report.logs.isNotEmpty()) {
            appendLogs(sb, report.logs, sanitize)
        }
        return barrier(sb.toString())
    }

    private fun appendHeader(sb: StringBuilder, report: StressReport, clean: (String) -> String) {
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
    }

    private fun appendResults(sb: StringBuilder, results: List<CheckResult>, clean: (String) -> String) {
        sb.append("------------------------------------------------------------\n")
        sb.append("СВОДКА ПРОВЕРОК\n")
        sb.append("------------------------------------------------------------\n")
        for (res in results) {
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
    }

    private fun appendWindowSummary(sb: StringBuilder, win: WindowSummary, clean: (String) -> String) {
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

    private fun appendLoadMetrics(sb: StringBuilder, load: LoadMetrics, clean: (String) -> String) {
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

    private fun appendLogs(sb: StringBuilder, logs: List<LogEntry>, clean: (String) -> String) {
        sb.append("\n------------------------------------------------------------\n")
        sb.append("ЖУРНАЛ (ПОСЛЕДНИЕ СОБЫТИЯ, MSK)\n")
        sb.append("------------------------------------------------------------\n")
        for (log in logs) {
            sb.append(TimeFormat.formatMsk(log.timestampMs))
                .append(" [").append(clean(log.level)).append("] ")
                .append(clean(log.tag)).append(": ")
                .append(clean(log.message)).append('\n')
        }
    }

    private fun statusBadge(status: CheckStatus): String = when (status) {
        CheckStatus.PASS -> "PASS"
        CheckStatus.FAIL -> "FAIL"
        CheckStatus.WARN -> "WARN"
        CheckStatus.SKIP -> "SKIP"
        CheckStatus.RUNNING -> "RUN"
        CheckStatus.PENDING -> "WAIT"
    }
}
