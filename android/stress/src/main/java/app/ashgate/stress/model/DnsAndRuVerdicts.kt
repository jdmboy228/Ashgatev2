package app.ashgate.stress.model

/**
 * Pure deterministic evaluators for DNS Leaks (check 3) and RU Routing / Shared CDN (check 4).
 */
internal object DnsAndRuVerdicts {

    private class VerdictFlags(var hasFail: Boolean = false, var hasWarn: Boolean = false)

    fun evaluateDnsLeak(
        baseline: BaselineSnapshot,
        privateDnsActive: Boolean,
        foreignSystemResolvers: List<ResolverObservation>,
        foreignRawUdp53Resolvers: List<ResolverObservation>,
        foreignRawTcp53Resolvers: List<ResolverObservation>,
        foreignDohOk: Boolean,
        foreignDotOk: Boolean,
        yandexDohBlocked: Boolean?,
        yandexDotBlocked: Boolean?,
        raw53AaaaNodata: Boolean?,
        foreignTxtOk: Boolean? = null,
        startedAtMs: Long = 0L,
        finishedAtMs: Long = 0L
    ): CheckResult {
        val subChecks = mutableListOf<CheckDetail>()
        val flags = VerdictFlags()

        // System DNS: when Private DNS is off, resolver must be AS13335/AS15169;
        // when Private DNS is active, any non-ISP resolver is valid (goes through proxy per rule 5).
        checkResolverGroup(
            baseline,
            "Системный DNS",
            foreignSystemResolvers,
            requireExpectedAshgateProvider = !privateDnsActive,
            subChecks,
            flags
        )
        checkResolverGroup(
            baseline,
            "Прямой UDP:53",
            foreignRawUdp53Resolvers,
            requireExpectedAshgateProvider = true,
            subChecks,
            flags
        )
        checkResolverGroup(
            baseline,
            "Прямой TCP:53",
            foreignRawTcp53Resolvers,
            requireExpectedAshgateProvider = true,
            subChecks,
            flags
        )

        if (foreignSystemResolvers.none { it.success } &&
            foreignRawUdp53Resolvers.none { it.success } &&
            foreignRawTcp53Resolvers.none { it.success }
        ) {
            flags.hasFail = true
            subChecks += CheckDetail(
                name = "Доступность DNS",
                status = CheckStatus.FAIL,
                summary = "Ни системный DNS, ни порт 53 не вернули ни одного ответа"
            )
        }

        appendEncryptedAndInterceptChecks(
            foreignDohOk = foreignDohOk,
            foreignDotOk = foreignDotOk,
            yandexDohBlocked = yandexDohBlocked,
            yandexDotBlocked = yandexDotBlocked,
            raw53AaaaNodata = raw53AaaaNodata,
            foreignTxtOk = foreignTxtOk,
            subChecks = subChecks,
            flags = flags
        )

        val status = when {
            flags.hasFail -> CheckStatus.FAIL
            flags.hasWarn -> CheckStatus.WARN
            else -> CheckStatus.PASS
        }
        val headline = when (status) {
            CheckStatus.FAIL -> "Обнаружена утечка или обход DNS"
            CheckStatus.WARN -> "Утечек DNS нет, но есть предупреждения"
            else -> "Утечек DNS нет"
        }
        val explanation = when (status) {
            CheckStatus.FAIL -> "Один из DNS-путей ушёл к провайдеру, на неожиданный резолвер, либо обошёл L4 / Xray UseIPv4."
            CheckStatus.WARN -> "Провайдерский DNS не обнаружен, однако часть второстепенных DNS-проб (DoH/DoT/таймауты) не ответила."
            else -> "Все DNS-запросы идут через ожидаемый зарубежный туннельный DNS, L4 и UseIPv4 соблюдены."
        }

        return CheckResult(
            id = CheckId.DNS_LEAK,
            status = status,
            headline = headline,
            explanation = explanation,
            subChecks = subChecks,
            startedAtMs = startedAtMs,
            finishedAtMs = finishedAtMs
        )
    }

    private fun checkResolverGroup(
        baseline: BaselineSnapshot,
        groupLabel: String,
        observations: List<ResolverObservation>,
        requireExpectedAshgateProvider: Boolean,
        subChecks: MutableList<CheckDetail>,
        flags: VerdictFlags
    ) {
        if (observations.isEmpty()) return
        var anySuccess = false
        for (obs in observations) {
            if (!obs.success) {
                subChecks += CheckDetail(
                    name = "$groupLabel (${obs.source})",
                    status = CheckStatus.WARN,
                    summary = "Ошибка/таймаут: ${obs.error ?: "нет ответа"}"
                )
                flags.hasWarn = true
                continue
            }
            anySuccess = true
            val ispLeak = baseline.matchesAnyIspDns(obs.resolverIpHash, obs.resolverAsnHash)
            val normAsn = BaselineHash.normalizeAsn(obs.resolverAsn)
            val isExpected = normAsn != null && normAsn in BaselineHash.ASHGATE_EXPECTED_DNS_ASNS

            when {
                ispLeak -> {
                    flags.hasFail = true
                    subChecks += CheckDetail(
                        name = "$groupLabel (${obs.source})",
                        status = CheckStatus.FAIL,
                        summary = "Утечка на провайдерский DNS: ${obs.resolverIpTag ?: "?"} (${obs.resolverAsnTag ?: normAsn ?: "?"})"
                    )
                }
                requireExpectedAshgateProvider && !isExpected -> {
                    flags.hasFail = true
                    subChecks += CheckDetail(
                        name = "$groupLabel (${obs.source})",
                        status = CheckStatus.FAIL,
                        summary = "Неожиданный DNS-резолвер (не Cloudflare/Google): ${obs.resolverIpTag ?: "?"} (${obs.resolverAsnTag ?: normAsn ?: "ASN?"})"
                    )
                }
                else -> {
                    subChecks += CheckDetail(
                        name = "$groupLabel (${obs.source})",
                        status = CheckStatus.PASS,
                        summary = "Резолвер ${obs.resolverIpTag ?: "?"} (${normAsn ?: obs.resolverAsnTag ?: "внешний"})"
                    )
                }
            }
        }
        if (!anySuccess && observations.isNotEmpty()) {
            flags.hasWarn = true
        }
    }

    private fun appendEncryptedAndInterceptChecks(
        foreignDohOk: Boolean,
        foreignDotOk: Boolean,
        yandexDohBlocked: Boolean?,
        yandexDotBlocked: Boolean?,
        raw53AaaaNodata: Boolean?,
        foreignTxtOk: Boolean?,
        subChecks: MutableList<CheckDetail>,
        flags: VerdictFlags
    ) {
        subChecks += if (foreignDohOk) {
            CheckDetail("Зарубежный DoH", CheckStatus.PASS, "DoH через туннель работает")
        } else {
            flags.hasWarn = true
            CheckDetail("Зарубежный DoH", CheckStatus.WARN, "Зарубежный DoH не ответил")
        }

        subChecks += if (foreignDotOk) {
            CheckDetail("Зарубежный DoT (:853)", CheckStatus.PASS, "DoT :853 через туннель работает")
        } else {
            flags.hasWarn = true
            CheckDetail("Зарубежный DoT (:853)", CheckStatus.WARN, "Зарубежный DoT :853 не ответил")
        }

        when (yandexDohBlocked) {
            true -> subChecks += CheckDetail("Блокировка Yandex DoH (L4)", CheckStatus.PASS, "Yandex DoH заблокирован по правилу L4")
            false -> {
                flags.hasFail = true
                subChecks += CheckDetail("Блокировка Yandex DoH (L4)", CheckStatus.FAIL, "Yandex DoH прошёл в обход блокировки L4!")
            }
            null -> subChecks += CheckDetail("Блокировка Yandex DoH (L4)", CheckStatus.SKIP, "Не проверялось")
        }

        when (yandexDotBlocked) {
            true -> subChecks += CheckDetail("Блокировка Yandex DoT :853 (L4)", CheckStatus.PASS, "Yandex DoT заблокирован по правилу L4")
            false -> {
                flags.hasFail = true
                subChecks += CheckDetail("Блокировка Yandex DoT :853 (L4)", CheckStatus.FAIL, "Yandex DoT :853 прошёл в обход блокировки L4!")
            }
            null -> subChecks += CheckDetail("Блокировка Yandex DoT :853 (L4)", CheckStatus.SKIP, "Не проверялось")
        }

        when (raw53AaaaNodata) {
            true -> subChecks += CheckDetail("Перехват AAAA на :53 (UseIPv4)", CheckStatus.PASS, "Порт 53 возвращает пустой NODATA на AAAA")
            false -> {
                flags.hasFail = true
                subChecks += CheckDetail("Перехват AAAA на :53 (UseIPv4)", CheckStatus.FAIL, "Порт 53 обошёл перехват Xray UseIPv4 и вернул AAAA!")
            }
            null -> Unit
        }

        if (foreignTxtOk != null) {
            subChecks += if (foreignTxtOk) {
                CheckDetail("Зарубежный TXT :53", CheckStatus.PASS, "Зарубежный TXT-запрос разрешился")
            } else {
                flags.hasWarn = true
                CheckDetail("Зарубежный TXT :53", CheckStatus.WARN, "Зарубежный TXT-запрос на :53 не вернул записей")
            }
        }
    }

    fun evaluateRuRouting(
        baseline: BaselineSnapshot,
        tunnelV4Hash: String?,
        ruHttpsObservations: List<IpObservation>,
        ruDnsAOk: Boolean,
        ruDnsAaaaNodata: Boolean,
        ruDnsTxtEmptyNoerror: Boolean,
        sharedCdnResult: SharedCdnObservation?,
        startedAtMs: Long = 0L,
        finishedAtMs: Long = 0L
    ): CheckResult {
        val subChecks = mutableListOf<CheckDetail>()
        val flags = VerdictFlags()

        evaluateRuHttps(baseline, tunnelV4Hash, ruHttpsObservations, subChecks, flags)
        evaluateRuDns(ruDnsAOk, ruDnsAaaaNodata, ruDnsTxtEmptyNoerror, subChecks, flags)
        if (sharedCdnResult != null) {
            evaluateSharedCdn(baseline, sharedCdnResult, subChecks, flags)
        }

        val status = when {
            flags.hasFail -> CheckStatus.FAIL
            flags.hasWarn -> CheckStatus.WARN
            else -> CheckStatus.PASS
        }
        val headline = when (status) {
            CheckStatus.FAIL -> "Нарушение РФ-маршрутизации или общего CDN"
            CheckStatus.WARN -> "РФ-маршрутизация работает с предупреждениями"
            else -> "РФ-трафик напрямую, общий CDN изолирован"
        }
        val explanation = when (status) {
            CheckStatus.FAIL -> "РФ-трафик попал в туннель, РФ-DNS обошёл Xray, либо нарушена изоляция общего CDN при конфликте SNI."
            else -> "По задумке Ashgate РФ-сайты идут напрямую (L1/L2/L8), но не-РФ SNI и спорные IP общего CDN остаются в туннеле."
        }

        return CheckResult(
            id = CheckId.RU_ROUTING,
            status = status,
            headline = headline,
            explanation = explanation,
            subChecks = subChecks,
            startedAtMs = startedAtMs,
            finishedAtMs = finishedAtMs
        )
    }

    private fun evaluateRuHttps(
        baseline: BaselineSnapshot,
        tunnelV4Hash: String?,
        ruHttpsObservations: List<IpObservation>,
        subChecks: MutableList<CheckDetail>,
        flags: VerdictFlags
    ) {
        if (ruHttpsObservations.none { it.success }) {
            flags.hasFail = true
            subChecks += CheckDetail(
                name = "РФ HTTPS напрямую",
                status = CheckStatus.FAIL,
                summary = "Ни один РФ-сайт не ответил (${ruHttpsObservations.firstOrNull { it.error != null }?.error ?: "ошибка"})"
            )
            return
        }
        for (obs in ruHttpsObservations) {
            if (!obs.success) {
                flags.hasWarn = true
                subChecks += CheckDetail(
                    name = "РФ HTTPS (${obs.source})",
                    status = CheckStatus.WARN,
                    summary = "Не ответил: ${obs.error ?: "ошибка"}"
                )
                continue
            }
            val wentToTunnel = tunnelV4Hash != null && obs.ipHash == tunnelV4Hash
            val matchesHome = baseline.matchesAnyHomeV4(obs.ipHash, obs.asnHash)
            when {
                wentToTunnel -> {
                    flags.hasFail = true
                    subChecks += CheckDetail(
                        name = "РФ HTTPS (${obs.source})",
                        status = CheckStatus.FAIL,
                        summary = "РФ-трафик ушёл в зарубежный туннель (${obs.ipTag ?: "?"}) — нарушение L1/L2/L8!"
                    )
                }
                !matchesHome -> {
                    flags.hasFail = true
                    subChecks += CheckDetail(
                        name = "РФ HTTPS (${obs.source})",
                        status = CheckStatus.FAIL,
                        summary = "РФ-сайт увидел не домашний IP: ${obs.ipTag ?: "?"} (${obs.asnTag ?: "ASN?"})"
                    )
                }
                else -> {
                    subChecks += CheckDetail(
                        name = "РФ HTTPS (${obs.source})",
                        status = CheckStatus.PASS,
                        summary = "Идёт напрямую с домашнего IP (${obs.ipTag ?: "?"})"
                    )
                }
            }
        }
    }

    private fun evaluateRuDns(
        ruDnsAOk: Boolean,
        ruDnsAaaaNodata: Boolean,
        ruDnsTxtEmptyNoerror: Boolean,
        subChecks: MutableList<CheckDetail>,
        flags: VerdictFlags
    ) {
        if (ruDnsAOk) {
            subChecks += CheckDetail("РФ DNS (A)", CheckStatus.PASS, "РФ-домен разрешается в IPv4")
        } else {
            flags.hasFail = true
            subChecks += CheckDetail("РФ DNS (A)", CheckStatus.FAIL, "A-запись РФ-домена не разрешилась")
        }

        if (ruDnsAaaaNodata) {
            subChecks += CheckDetail("РФ DNS (AAAA UseIPv4)", CheckStatus.PASS, "РФ AAAA возвращает пустой NODATA")
        } else {
            flags.hasFail = true
            subChecks += CheckDetail("РФ DNS (AAAA UseIPv4)", CheckStatus.FAIL, "РФ AAAA вернул записи в обход UseIPv4!")
        }

        if (ruDnsTxtEmptyNoerror) {
            subChecks += CheckDetail("РФ DNS (TXT action: return)", CheckStatus.PASS, "Пустой NOERROR на TXT — порт 53 перехвачен Xray dns-out")
        } else {
            flags.hasFail = true
            subChecks += CheckDetail("РФ DNS (TXT action: return)", CheckStatus.FAIL, "Вернулись реальные TXT-записи — порт 53 обошёл Xray dns-out!")
        }
    }

    private fun evaluateSharedCdn(
        baseline: BaselineSnapshot,
        sharedCdn: SharedCdnObservation,
        subChecks: MutableList<CheckDetail>,
        flags: VerdictFlags
    ) {
        val cdnTag = sharedCdn.cdnIpTag ?: "shared-cdn"
        evaluateSharedCdnProbe(
            baseline = baseline,
            ipHash = sharedCdn.nonRuSniIpHash,
            asnHash = sharedCdn.nonRuSniAsnHash,
            expectDirectHome = false,
            name = "Общий CDN ($cdnTag, не-РФ SNI)",
            passSummary = "Не-РФ SNI пошёл через туннель (${sharedCdn.nonRuSniIpTag ?: "?"})",
            failSummary = "Не-РФ SNI ушёл напрямую с домашнего IP (${sharedCdn.nonRuSniIpTag ?: "?"})!",
            subChecks = subChecks,
            flags = flags
        )
        evaluateSharedCdnProbe(
            baseline = baseline,
            ipHash = sharedCdn.rawIpAfterConflictIpHash,
            asnHash = sharedCdn.rawIpAfterConflictAsnHash,
            expectDirectHome = false,
            name = "Общий CDN ($cdnTag, raw IP при конфликте)",
            passSummary = "Спорный raw IP остался в туннеле (${sharedCdn.rawIpAfterConflictIpTag ?: "?"})",
            failSummary = "Спорный raw IP ушёл напрямую (IsDirectRU должен быть false → TagProxy)!",
            subChecks = subChecks,
            flags = flags
        )
        evaluateSharedCdnProbe(
            baseline = baseline,
            ipHash = sharedCdn.ruSniIpHash,
            asnHash = sharedCdn.ruSniAsnHash,
            expectDirectHome = true,
            name = "Общий CDN ($cdnTag, РФ SNI)",
            passSummary = "РФ SNI на общем CDN пошёл напрямую (${sharedCdn.ruSniIpTag ?: "?"})",
            failSummary = "РФ SNI на общем CDN не пошёл напрямую (${sharedCdn.ruSniIpTag ?: "?"})!",
            subChecks = subChecks,
            flags = flags
        )

        if (sharedCdn.error != null &&
            (sharedCdn.nonRuSniIpHash == null ||
                sharedCdn.rawIpAfterConflictIpHash == null ||
                sharedCdn.ruSniIpHash == null)
        ) {
            flags.hasWarn = true
            subChecks += CheckDetail(
                name = "Общий CDN ($cdnTag)",
                status = CheckStatus.WARN,
                summary = "Часть проверок общего CDN не выполнена: ${sharedCdn.error}"
            )
        }
    }

    private fun evaluateSharedCdnProbe(
        baseline: BaselineSnapshot,
        ipHash: String?,
        asnHash: String?,
        expectDirectHome: Boolean,
        name: String,
        passSummary: String,
        failSummary: String,
        subChecks: MutableList<CheckDetail>,
        flags: VerdictFlags
    ) {
        if (ipHash == null) return
        val matchesHome = baseline.matchesAnyHomeV4(ipHash, asnHash)
        val passed = if (expectDirectHome) matchesHome else !matchesHome
        if (passed) {
            subChecks += CheckDetail(name = name, status = CheckStatus.PASS, summary = passSummary)
        } else {
            flags.hasFail = true
            subChecks += CheckDetail(name = name, status = CheckStatus.FAIL, summary = failSummary)
        }
    }
}
