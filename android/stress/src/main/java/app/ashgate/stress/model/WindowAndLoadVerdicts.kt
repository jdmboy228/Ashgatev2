package app.ashgate.stress.model

import java.util.Locale

/**
 * Pure deterministic evaluators for Leak Windows (check 6) and Load Stress (check 7).
 */
internal object WindowAndLoadVerdicts {

    fun evaluateLeakWindows(
        summary: WindowSummary,
        strictAndroidKillSwitch: Boolean = false,
        startedAtMs: Long = 0L,
        finishedAtMs: Long = 0L
    ): CheckResult {
        val subChecks = mutableListOf<CheckDetail>()
        subChecks += CheckDetail(
            name = "Статистика окна",
            status = CheckStatus.PASS,
            summary = "Проб: ${summary.totalProbes} (HTTPS=${summary.httpsProbes}, DNS=${summary.dnsProbes}, UDP=${summary.udpProbes}), " +
                "заблокировано=${summary.blockedCount}, ошибок=${summary.errorCount}, без VPN=${summary.vpnAbsentDurationMs} мс"
        )
        if (summary.transitionsObserved.isNotEmpty()) {
            subChecks += CheckDetail(
                name = "Наблюдённые переходы",
                status = CheckStatus.PASS,
                summary = summary.transitionsObserved.joinToString("; ")
            )
        }

        for (finding in summary.activeVpnLeaks) {
            val ts = TimeFormat.formatMsk(finding.timestampMs)
            val ctx = finding.recentEvent?.let { " | событие: $it" } ?: ""
            subChecks += CheckDetail(
                name = "Утечка при активном VPN ($ts)",
                status = CheckStatus.FAIL,
                summary = "[${finding.probeType}] ${finding.reason} (${finding.networkKind.labelRu}$ctx)"
            )
        }

        if (summary.vpnAbsentLeaks.isNotEmpty()) {
            val status = if (strictAndroidKillSwitch) CheckStatus.FAIL else CheckStatus.WARN
            val prefix = if (strictAndroidKillSwitch) {
                "Строгий kill-switch нарушен"
            } else {
                "Окно без системного VPN (vpn_absent_window)"
            }
            for (finding in summary.vpnAbsentLeaks) {
                val ts = TimeFormat.formatMsk(finding.timestampMs)
                subChecks += CheckDetail(
                    name = "$prefix ($ts)",
                    status = status,
                    summary = "[${finding.probeType}] ${finding.reason}"
                )
            }
        }

        val failed = summary.activeVpnLeaks.isNotEmpty() ||
            (strictAndroidKillSwitch && summary.vpnAbsentLeaks.isNotEmpty()) ||
            summary.totalProbes == 0

        val headline = when {
            summary.activeVpnLeaks.isNotEmpty() ->
                "Обнаружены утечки при активном VPN (${summary.activeVpnLeaks.size})"
            strictAndroidKillSwitch && summary.vpnAbsentLeaks.isNotEmpty() ->
                "Нарушен строгий Android kill-switch (${summary.vpnAbsentLeaks.size})"
            summary.totalProbes == 0 ->
                "Нет проб за окно мониторинга"
            summary.vpnAbsentLeaks.isNotEmpty() ->
                "При активном VPN утечек нет (отмечено vpn_absent_window: ${summary.vpnAbsentLeaks.size})"
            else ->
                "Окно мониторинга чистое: утечек нет"
        }

        val explanation = when {
            summary.activeVpnLeaks.isNotEmpty() -> {
                val first = summary.activeVpnLeaks.first()
                "Первая утечка при активном VPN в ${TimeFormat.formatMsk(first.timestampMs)}: ${first.reason}."
            }
            strictAndroidKillSwitch && summary.vpnAbsentLeaks.isNotEmpty() ->
                "При включённом «Всегда включённый VPN + Блокировать без VPN» трафик не должен проходить во время перезапуска VPN."
            summary.totalProbes == 0 ->
                "За окно мониторинга не удалось выполнить ни одной пробы."
            else ->
                "За всё время наблюдения при активном VPN не зафиксировано ни одной утечки."
        }

        return CheckResult(
            id = CheckId.LEAK_WINDOWS,
            status = if (failed) CheckStatus.FAIL else CheckStatus.PASS,
            headline = headline,
            explanation = explanation,
            subChecks = subChecks,
            startedAtMs = startedAtMs,
            finishedAtMs = finishedAtMs
        )
    }

    fun evaluateLoadStress(
        metrics: LoadMetrics,
        startedAtMs: Long = 0L,
        finishedAtMs: Long = 0L
    ): CheckResult {
        val totalProbes = metrics.httpsCount + metrics.dnsCount + metrics.udpCount
        val totalErrors = metrics.httpsErrors + metrics.dnsErrors + metrics.udpErrors
        val successful = (totalProbes - totalErrors).coerceAtLeast(0)
        val errRate = if (totalProbes > 0) totalErrors.toDouble() / totalProbes.toDouble() else 1.0

        val subChecks = mutableListOf(
            CheckDetail(
                name = "Загрузка и HTTPS",
                status = if (metrics.httpsCount > 0 && metrics.httpsErrors < metrics.httpsCount) CheckStatus.PASS else CheckStatus.FAIL,
                summary = String.format(
                    Locale.US,
                    "%.2f Мбит/с | HTTPS=%d (ошибок=%d, p50=%d мс, p95=%d мс, p99=%d мс)",
                    metrics.downloadMbps,
                    metrics.httpsCount,
                    metrics.httpsErrors,
                    metrics.httpsP50Ms,
                    metrics.httpsP95Ms,
                    metrics.httpsP99Ms
                )
            ),
            CheckDetail(
                name = "DNS под нагрузкой",
                status = if (metrics.dnsCount > 0 && metrics.dnsErrors < metrics.dnsCount) CheckStatus.PASS else CheckStatus.WARN,
                summary = String.format(
                    Locale.US,
                    "%.1f qps | DNS=%d (ошибок=%d, p50=%d мс, p95=%d мс)",
                    metrics.dnsQps,
                    metrics.dnsCount,
                    metrics.dnsErrors,
                    metrics.dnsP50Ms,
                    metrics.dnsP95Ms
                )
            ),
            CheckDetail(
                name = "UDP под нагрузкой",
                status = CheckStatus.PASS,
                summary = "UDP=${metrics.udpCount} (ошибок/блок=${metrics.udpErrors}, p50=${metrics.udpP50Ms} мс, p95=${metrics.udpP95Ms} мс)"
            ),
            CheckDetail(
                name = "Память и восстановление",
                status = CheckStatus.PASS,
                summary = "Восстановление=${metrics.recoveryTimeMs?.let { "${it} мс" } ?: "мгновенно"}; " +
                    "availMem старт=${metrics.availMemStartKb} KB, мин=${metrics.availMemMinKb} KB, конец=${metrics.availMemEndKb} KB; " +
                    "selfPssΔ=${metrics.selfPssDeltaKb} KB"
            )
        )

        for (leak in metrics.leaksDuringLoad) {
            subChecks += CheckDetail(
                name = "Утечка под нагрузкой (${TimeFormat.formatMsk(leak.timestampMs)})",
                status = CheckStatus.FAIL,
                summary = "[${leak.probeType}] ${leak.reason}"
            )
        }

        val status = when {
            metrics.leaksDuringLoad.isNotEmpty() -> CheckStatus.FAIL
            totalProbes == 0 || successful == 0 -> CheckStatus.FAIL
            errRate > 0.50 -> CheckStatus.FAIL
            errRate > 0.10 -> CheckStatus.WARN
            else -> CheckStatus.PASS
        }

        val pct = (errRate * 100.0).toInt()
        val headline = when {
            metrics.leaksDuringLoad.isNotEmpty() ->
                "Утечка под нагрузкой (${metrics.leaksDuringLoad.size})"
            totalProbes == 0 || successful == 0 ->
                "Коллапс туннеля под нагрузкой (0 успешных проб)"
            status == CheckStatus.FAIL ->
                "Деградация туннеля под нагрузкой ($pct% ошибок)"
            status == CheckStatus.WARN ->
                "Утечек нет, но повышенные потери под нагрузкой ($pct%)"
            else ->
                "Нагрузка выдержана без утечек"
        }
        val explanation = when (status) {
            CheckStatus.FAIL -> "Во время нагрузочного прогона зафиксирована утечка либо массовый отказ туннеля."
            CheckStatus.WARN -> "Утечек на домашний IP/DNS не было, но часть проб под высокой нагрузкой завершилась ошибкой."
            else -> "Туннель удержал параллельный трафик HTTPS/DNS/UDP и загрузку потока без утечек."
        }

        return CheckResult(
            id = CheckId.LOAD_STRESS,
            status = status,
            headline = headline,
            explanation = explanation,
            subChecks = subChecks,
            startedAtMs = startedAtMs,
            finishedAtMs = finishedAtMs
        )
    }
}
