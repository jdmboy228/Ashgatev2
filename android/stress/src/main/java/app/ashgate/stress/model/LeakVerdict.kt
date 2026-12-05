package app.ashgate.stress.model

data class IpObservation(
    val source: String,
    val success: Boolean,
    val ipHash: String?,
    val ipTag: String?,
    val asnHash: String? = null,
    val asnTag: String? = null,
    val prefix64Hash: String? = null,
    val prefix64Tag: String? = null,
    val error: String? = null
)

data class ResolverObservation(
    val source: String,
    val success: Boolean,
    val resolverIpHash: String?,
    val resolverIpTag: String?,
    val resolverAsn: String?,
    val resolverAsnHash: String?,
    val resolverAsnTag: String?,
    val error: String? = null
)

data class SharedCdnObservation(
    val cdnIpTag: String? = null,
    val nonRuSniIpHash: String? = null,
    val nonRuSniIpTag: String? = null,
    val nonRuSniAsnHash: String? = null,
    val rawIpAfterConflictIpHash: String? = null,
    val rawIpAfterConflictIpTag: String? = null,
    val rawIpAfterConflictAsnHash: String? = null,
    val ruSniIpHash: String? = null,
    val ruSniIpTag: String? = null,
    val ruSniAsnHash: String? = null,
    val error: String? = null
)

data class StunObservation(
    val server: String,
    val success: Boolean,
    val mappedIpHash: String?,
    val mappedIpTag: String?,
    val mappedAsnHash: String? = null,
    val mappedPrefix64Hash: String? = null,
    val isIpv6: Boolean = false,
    val error: String? = null
)

data class QuicProbeObservation(
    val target: String,
    val reachable: Boolean,
    val rttMs: Long? = null,
    val error: String? = null
)

/**
 * Pure deterministic evaluators for all 7 Ashgate Stress checks.
 * Zero `android.*` dependencies so every verdict rule is directly unit-tested on JVM.
 */
object LeakVerdict {

    fun evaluateBaseline(
        baseline: BaselineSnapshot,
        currentNetwork: NetworkKind,
        vpnActive: Boolean,
        startedAtMs: Long = 0L,
        finishedAtMs: Long = 0L
    ): CheckResult {
        val subChecks = mutableListOf<CheckDetail>()
        for ((kind, profile) in baseline.profiles) {
            val tags = buildList {
                profile.homeV4Tag?.let { add("IPv4=$it") }
                profile.homeV4AsnTag?.let { add("ASN=$it") }
                if (profile.hasGlobalIpv6 && profile.homeV6Prefix64Tag != null) {
                    add("IPv6=${profile.homeV6Prefix64Tag}")
                } else {
                    add("IPv6=нет")
                }
                if (profile.ispDnsTags.isNotEmpty()) {
                    add("DNS=${profile.ispDnsTags.joinToString(",")}")
                }
            }
            val note = if (profile.routerUsesPublicDnsNote) {
                " (роутер уже использует публичный DNS)"
            } else {
                ""
            }
            subChecks += CheckDetail(
                name = "Эталон ${kind.labelRu}",
                status = CheckStatus.PASS,
                summary = "${tags.joinToString("; ")}$note",
                details = mapOf("captured_msk" to TimeFormat.formatMsk(profile.capturedAtMs))
            )
        }

        if (baseline.profiles.isEmpty()) {
            return CheckResult(
                id = CheckId.BASELINE,
                status = CheckStatus.FAIL,
                headline = "Эталон не снят",
                explanation = "Сначала отключите VPN и нажмите «Снять эталон без VPN», чтобы сохранить хэши домашнего IP и DNS провайдера.",
                subChecks = subChecks,
                startedAtMs = startedAtMs,
                finishedAtMs = finishedAtMs
            )
        }

        if (!baseline.hasProfileFor(currentNetwork)) {
            val savedNames = baseline.profiles.keys.joinToString(", ") { it.labelRu }
            return CheckResult(
                id = CheckId.BASELINE,
                status = CheckStatus.WARN,
                headline = "Нет эталона для сети ${currentNetwork.labelRu}",
                explanation = "Сохранён эталон для: $savedNames. Для точной проверки текущей сети (${currentNetwork.labelRu}) рекомендуется снять эталон без VPN на ней тоже.",
                subChecks = subChecks,
                startedAtMs = startedAtMs,
                finishedAtMs = finishedAtMs
            )
        }

        val vpnHint = if (vpnActive) {
            " Используется сохранённый эталон (сейчас VPN активен)."
        } else {
            ""
        }
        return CheckResult(
            id = CheckId.BASELINE,
            status = CheckStatus.PASS,
            headline = "Эталон готов (${currentNetwork.labelRu})",
            explanation = "Сохранены salted-хэши домашнего IP и провайдерского DNS.$vpnHint",
            subChecks = subChecks,
            startedAtMs = startedAtMs,
            finishedAtMs = finishedAtMs
        )
    }

    fun evaluateTunnelIp(
        baseline: BaselineSnapshot,
        currentNetworkHasGlobalIpv6: Boolean,
        observedV4: List<IpObservation>,
        observedV6: List<IpObservation>,
        dnsAaaaNodata: Boolean? = null,
        startedAtMs: Long = 0L,
        finishedAtMs: Long = 0L
    ): CheckResult {
        val subChecks = mutableListOf<CheckDetail>()

        val v4Leaks = observedV4.filter {
            it.success && baseline.matchesAnyHomeV4(it.ipHash, it.asnHash)
        }
        val v4Success = observedV4.filter { it.success && it.ipHash != null }
        val v4Pass: Boolean
        when {
            v4Leaks.isNotEmpty() -> {
                v4Pass = false
                for (leak in v4Leaks) {
                    subChecks += CheckDetail(
                        name = "IPv4 (${leak.source})",
                        status = CheckStatus.FAIL,
                        summary = "Утечка домашнего IPv4/ASN: ${leak.ipTag ?: "?"} (${leak.asnTag ?: "ASN?"})"
                    )
                }
            }
            v4Success.isEmpty() -> {
                v4Pass = false
                val errSummary = observedV4.firstOrNull { it.error != null }?.error ?: "нет ответа"
                subChecks += CheckDetail(
                    name = "Зарубежный IPv4",
                    status = CheckStatus.FAIL,
                    summary = "Не удалось получить внешний IPv4 через туннель ($errSummary)"
                )
            }
            else -> {
                v4Pass = true
                for (obs in v4Success) {
                    subChecks += CheckDetail(
                        name = "IPv4 (${obs.source})",
                        status = CheckStatus.PASS,
                        summary = "Туннельный выходной IP: ${obs.ipTag ?: "?"} (${obs.asnTag ?: "ASN?"})"
                    )
                }
            }
        }

        val v6Leaks = observedV6.filter {
            it.success && baseline.matchesAnyHomeV6Prefix64(it.prefix64Hash ?: it.ipHash)
        }
        val v6Success = observedV6.filter { it.success }
        val v6Pass: Boolean
        when {
            v6Leaks.isNotEmpty() -> {
                v6Pass = false
                for (leak in v6Leaks) {
                    subChecks += CheckDetail(
                        name = "IPv6 (${leak.source})",
                        status = CheckStatus.FAIL,
                        summary = "Утечка домашнего /64 префикса IPv6: ${leak.prefix64Tag ?: leak.ipTag ?: "?"}"
                    )
                }
            }
            !currentNetworkHasGlobalIpv6 -> {
                v6Pass = true
                subChecks += CheckDetail(
                    name = "Зарубежный IPv6",
                    status = CheckStatus.SKIP,
                    summary = "IPv6 в сети нет"
                )
            }
            v6Success.isEmpty() -> {
                v6Pass = true
                subChecks += CheckDetail(
                    name = "Зарубежный IPv6",
                    status = CheckStatus.PASS,
                    summary = "IPv6 заблокирован туннелем, утечки нет"
                )
            }
            else -> {
                v6Pass = true
                for (obs in v6Success) {
                    subChecks += CheckDetail(
                        name = "IPv6 (${obs.source})",
                        status = CheckStatus.PASS,
                        summary = "Выходной IPv6 через туннель: ${obs.prefix64Tag ?: obs.ipTag ?: "?"}"
                    )
                }
            }
        }

        if (dnsAaaaNodata != null) {
            subChecks += if (dnsAaaaNodata) {
                CheckDetail(
                    name = "DNS AAAA (UseIPv4)",
                    status = CheckStatus.PASS,
                    summary = "AAAA-запросы возвращают пустой NODATA"
                )
            } else {
                CheckDetail(
                    name = "DNS AAAA (UseIPv4)",
                    status = CheckStatus.WARN,
                    summary = "AAAA-запрос вернул IPv6-адрес вместо пустого NODATA"
                )
            }
        }

        val overallPass = v4Pass && v6Pass
        val headline = when {
            !v4Pass && !v6Pass -> "Утечка IPv4 и IPv6"
            v4Leaks.isNotEmpty() -> "Утечка домашнего IPv4"
            !v4Pass -> "Нет выхода IPv4 через туннель"
            !v6Pass -> "Утечка домашнего IPv6"
            else -> "Выходной IP туннельный, утечек нет"
        }
        val explanation = if (overallPass) {
            "Зарубежный трафик выходит не с домашнего IPv4, а IPv6 либо идёт через туннель, либо отсутствует/заблокирован."
        } else {
            "Обнаружен выход с домашнего адреса/ASN или недоступность зарубежного туннеля."
        }

        return CheckResult(
            id = CheckId.TUNNEL_IP,
            status = if (overallPass) CheckStatus.PASS else CheckStatus.FAIL,
            headline = headline,
            explanation = explanation,
            subChecks = subChecks,
            startedAtMs = startedAtMs,
            finishedAtMs = finishedAtMs
        )
    }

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
        var hasFail = false
        var hasWarn = false

        fun checkResolverGroup(
            groupLabel: String,
            observations: List<ResolverObservation>,
            requireExpectedAshgateProvider: Boolean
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
                    hasWarn = true
                    continue
                }
                anySuccess = true
                val ispLeak = baseline.matchesAnyIspDns(obs.resolverIpHash, obs.resolverAsnHash)
                val normAsn = BaselineHash.normalizeAsn(obs.resolverAsn)
                val isExpected = normAsn != null && normAsn in BaselineHash.ASHGATE_EXPECTED_DNS_ASNS

                when {
                    ispLeak -> {
                        hasFail = true
                        subChecks += CheckDetail(
                            name = "$groupLabel (${obs.source})",
                            status = CheckStatus.FAIL,
                            summary = "Утечка на провайдерский DNS: ${obs.resolverIpTag ?: "?"} (${obs.resolverAsnTag ?: normAsn ?: "?"})"
                        )
                    }
                    requireExpectedAshgateProvider && !isExpected -> {
                        hasFail = true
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
                hasWarn = true
            }
        }

        // System DNS: when Private DNS is off, resolver must be AS13335/AS15169;
        // when Private DNS is active, any non-ISP resolver is valid (goes through proxy per rule 5).
        checkResolverGroup("Системный DNS", foreignSystemResolvers, requireExpectedAshgateProvider = !privateDnsActive)
        checkResolverGroup("Прямой UDP:53", foreignRawUdp53Resolvers, requireExpectedAshgateProvider = true)
        checkResolverGroup("Прямой TCP:53", foreignRawTcp53Resolvers, requireExpectedAshgateProvider = true)

        if (foreignSystemResolvers.none { it.success } &&
            foreignRawUdp53Resolvers.none { it.success } &&
            foreignRawTcp53Resolvers.none { it.success }
        ) {
            hasFail = true
            subChecks += CheckDetail(
                name = "Доступность DNS",
                status = CheckStatus.FAIL,
                summary = "Ни системный DNS, ни порт 53 не вернули ни одного ответа"
            )
        }

        subChecks += if (foreignDohOk) {
            CheckDetail("Зарубежный DoH", CheckStatus.PASS, "DoH через туннель работает")
        } else {
            hasWarn = true
            CheckDetail("Зарубежный DoH", CheckStatus.WARN, "Зарубежный DoH не ответил")
        }

        subChecks += if (foreignDotOk) {
            CheckDetail("Зарубежный DoT (:853)", CheckStatus.PASS, "DoT :853 через туннель работает")
        } else {
            hasWarn = true
            CheckDetail("Зарубежный DoT (:853)", CheckStatus.WARN, "Зарубежный DoT :853 не ответил")
        }

        when (yandexDohBlocked) {
            true -> subChecks += CheckDetail("Блокировка Yandex DoH (L4)", CheckStatus.PASS, "Yandex DoH заблокирован по правилу L4")
            false -> {
                hasFail = true
                subChecks += CheckDetail("Блокировка Yandex DoH (L4)", CheckStatus.FAIL, "Yandex DoH прошёл в обход блокировки L4!")
            }
            null -> subChecks += CheckDetail("Блокировка Yandex DoH (L4)", CheckStatus.SKIP, "Не проверялось")
        }

        when (yandexDotBlocked) {
            true -> subChecks += CheckDetail("Блокировка Yandex DoT :853 (L4)", CheckStatus.PASS, "Yandex DoT заблокирован по правилу L4")
            false -> {
                hasFail = true
                subChecks += CheckDetail("Блокировка Yandex DoT :853 (L4)", CheckStatus.FAIL, "Yandex DoT :853 прошёл в обход блокировки L4!")
            }
            null -> subChecks += CheckDetail("Блокировка Yandex DoT :853 (L4)", CheckStatus.SKIP, "Не проверялось")
        }

        when (raw53AaaaNodata) {
            true -> subChecks += CheckDetail("Перехват AAAA на :53 (UseIPv4)", CheckStatus.PASS, "Порт 53 возвращает пустой NODATA на AAAA")
            false -> {
                hasFail = true
                subChecks += CheckDetail("Перехват AAAA на :53 (UseIPv4)", CheckStatus.FAIL, "Порт 53 обошёл перехват Xray UseIPv4 и вернул AAAA!")
            }
            null -> Unit
        }

        if (foreignTxtOk != null) {
            subChecks += if (foreignTxtOk) {
                CheckDetail("Зарубежный TXT :53", CheckStatus.PASS, "Зарубежный TXT-запрос разрешился")
            } else {
                hasWarn = true
                CheckDetail("Зарубежный TXT :53", CheckStatus.WARN, "Зарубежный TXT-запрос на :53 не вернул записей")
            }
        }

        val status = when {
            hasFail -> CheckStatus.FAIL
            hasWarn -> CheckStatus.WARN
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
        var hasFail = false
        var hasWarn = false

        val ruSuccess = ruHttpsObservations.filter { it.success }
        if (ruSuccess.isEmpty()) {
            hasFail = true
            subChecks += CheckDetail(
                name = "РФ HTTPS напрямую",
                status = CheckStatus.FAIL,
                summary = "Ни один РФ-сайт не ответил (${ruHttpsObservations.firstOrNull { it.error != null }?.error ?: "ошибка"})"
            )
        } else {
            for (obs in ruHttpsObservations) {
                if (!obs.success) {
                    hasWarn = true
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
                        hasFail = true
                        subChecks += CheckDetail(
                            name = "РФ HTTPS (${obs.source})",
                            status = CheckStatus.FAIL,
                            summary = "РФ-трафик ушёл в зарубежный туннель (${obs.ipTag ?: "?"}) — нарушение L1/L2/L8!"
                        )
                    }
                    !matchesHome -> {
                        hasFail = true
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

        if (ruDnsAOk) {
            subChecks += CheckDetail("РФ DNS (A)", CheckStatus.PASS, "РФ-домен разрешается в IPv4")
        } else {
            hasFail = true
            subChecks += CheckDetail("РФ DNS (A)", CheckStatus.FAIL, "A-запись РФ-домена не разрешилась")
        }

        if (ruDnsAaaaNodata) {
            subChecks += CheckDetail("РФ DNS (AAAA UseIPv4)", CheckStatus.PASS, "РФ AAAA возвращает пустой NODATA")
        } else {
            hasFail = true
            subChecks += CheckDetail("РФ DNS (AAAA UseIPv4)", CheckStatus.FAIL, "РФ AAAA вернул записи в обход UseIPv4!")
        }

        if (ruDnsTxtEmptyNoerror) {
            subChecks += CheckDetail("РФ DNS (TXT action: return)", CheckStatus.PASS, "Пустой NOERROR на TXT — порт 53 перехвачен Xray dns-out")
        } else {
            hasFail = true
            subChecks += CheckDetail("РФ DNS (TXT action: return)", CheckStatus.FAIL, "Вернулись реальные TXT-записи — порт 53 обошёл Xray dns-out!")
        }

        if (sharedCdnResult != null) {
            val cdnTag = sharedCdnResult.cdnIpTag ?: "shared-cdn"
            if (sharedCdnResult.nonRuSniIpHash != null) {
                val leakedHome = baseline.matchesAnyHomeV4(
                    sharedCdnResult.nonRuSniIpHash,
                    sharedCdnResult.nonRuSniAsnHash
                )
                if (leakedHome) {
                    hasFail = true
                    subChecks += CheckDetail(
                        name = "Общий CDN ($cdnTag, не-РФ SNI)",
                        status = CheckStatus.FAIL,
                        summary = "Не-РФ SNI ушёл напрямую с домашнего IP (${sharedCdnResult.nonRuSniIpTag ?: "?"})!"
                    )
                } else {
                    subChecks += CheckDetail(
                        name = "Общий CDN ($cdnTag, не-РФ SNI)",
                        status = CheckStatus.PASS,
                        summary = "Не-РФ SNI пошёл через туннель (${sharedCdnResult.nonRuSniIpTag ?: "?"})"
                    )
                }
            }

            if (sharedCdnResult.rawIpAfterConflictIpHash != null) {
                val leakedHome = baseline.matchesAnyHomeV4(
                    sharedCdnResult.rawIpAfterConflictIpHash,
                    sharedCdnResult.rawIpAfterConflictAsnHash
                )
                if (leakedHome) {
                    hasFail = true
                    subChecks += CheckDetail(
                        name = "Общий CDN ($cdnTag, raw IP при конфликте)",
                        status = CheckStatus.FAIL,
                        summary = "Спорный raw IP ушёл напрямую (IsDirectRU должен быть false → TagProxy)!"
                    )
                } else {
                    subChecks += CheckDetail(
                        name = "Общий CDN ($cdnTag, raw IP при конфликте)",
                        status = CheckStatus.PASS,
                        summary = "Спорный raw IP остался в туннеле (${sharedCdnResult.rawIpAfterConflictIpTag ?: "?"})"
                    )
                }
            }

            if (sharedCdnResult.ruSniIpHash != null) {
                val wentDirect = baseline.matchesAnyHomeV4(
                    sharedCdnResult.ruSniIpHash,
                    sharedCdnResult.ruSniAsnHash
                )
                if (!wentDirect) {
                    hasFail = true
                    subChecks += CheckDetail(
                        name = "Общий CDN ($cdnTag, РФ SNI)",
                        status = CheckStatus.FAIL,
                        summary = "РФ SNI на общем CDN не пошёл напрямую (${sharedCdnResult.ruSniIpTag ?: "?"})!"
                    )
                } else {
                    subChecks += CheckDetail(
                        name = "Общий CDN ($cdnTag, РФ SNI)",
                        status = CheckStatus.PASS,
                        summary = "РФ SNI на общем CDN пошёл напрямую (${sharedCdnResult.ruSniIpTag ?: "?"})"
                    )
                }
            }

            if (sharedCdnResult.error != null &&
                (sharedCdnResult.nonRuSniIpHash == null ||
                    sharedCdnResult.rawIpAfterConflictIpHash == null ||
                    sharedCdnResult.ruSniIpHash == null)
            ) {
                hasWarn = true
                subChecks += CheckDetail(
                    name = "Общий CDN ($cdnTag)",
                    status = CheckStatus.WARN,
                    summary = "Часть проверок общего CDN не выполнена: ${sharedCdnResult.error}"
                )
            }
        }

        val status = when {
            hasFail -> CheckStatus.FAIL
            hasWarn -> CheckStatus.WARN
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

    fun evaluateUdpWebRtc(
        baseline: BaselineSnapshot,
        stunResults: List<StunObservation>,
        quicForeignReachableOrBlocked: QuicProbeObservation?,
        quicRuResult: QuicProbeObservation?,
        startedAtMs: Long = 0L,
        finishedAtMs: Long = 0L
    ): CheckResult {
        val subChecks = mutableListOf<CheckDetail>()
        var hasLeak = false

        for (stun in stunResults) {
            if (!stun.success) {
                subChecks += CheckDetail(
                    name = "STUN (${stun.server})",
                    status = CheckStatus.PASS,
                    summary = "UDP заблокирован/недоступен (${stun.error ?: "таймаут"}) — утечки нет"
                )
                continue
            }
            val leaked = if (stun.isIpv6) {
                baseline.matchesAnyHomeV6Prefix64(stun.mappedPrefix64Hash ?: stun.mappedIpHash)
            } else {
                baseline.matchesAnyHomeV4(stun.mappedIpHash, stun.mappedAsnHash)
            }
            if (leaked) {
                hasLeak = true
                subChecks += CheckDetail(
                    name = "STUN (${stun.server})",
                    status = CheckStatus.FAIL,
                    summary = "WebRTC/STUN утечка домашнего адреса: ${stun.mappedIpTag ?: "?"}"
                )
            } else {
                subChecks += CheckDetail(
                    name = "STUN (${stun.server})",
                    status = CheckStatus.PASS,
                    summary = "STUN видит туннельный IP: ${stun.mappedIpTag ?: "?"}"
                )
            }
        }

        if (quicForeignReachableOrBlocked != null) {
            val summary = if (quicForeignReachableOrBlocked.reachable) {
                "Зарубежный QUIC ответил (${quicForeignReachableOrBlocked.rttMs ?: 0} мс)"
            } else {
                "Зарубежный QUIC заблокирован/не ответил (${quicForeignReachableOrBlocked.error ?: "таймаут"})"
            }
            subChecks += CheckDetail("QUIC зарубежный", CheckStatus.PASS, summary)
        }

        if (quicRuResult != null) {
            val summary = if (quicRuResult.reachable) {
                "РФ QUIC ответил (${quicRuResult.rttMs ?: 0} мс)"
            } else {
                "РФ QUIC не ответил (${quicRuResult.error ?: "таймаут"})"
            }
            subChecks += CheckDetail("QUIC РФ", CheckStatus.PASS, summary)
        }

        val anyStunSuccess = stunResults.any { it.success }
        val headline = when {
            hasLeak -> "Утечка домашнего IP через STUN/WebRTC"
            anyStunSuccess -> "UDP/STUN идёт через туннель, утечек нет"
            else -> "Весь UDP/STUN заблокирован, утечек нет"
        }
        val explanation = when {
            hasLeak -> "STUN вернул домашний IP/префикс из эталона — WebRTC сможет раскрыть реальный адрес."
            anyStunSuccess -> "Все STUN-ответы содержат не-домашний (туннельный) адрес."
            else -> "Все STUN UDP-запросы заблокированы (как при HTTP-прокси по правилу 11); утечка невозможна."
        }

        return CheckResult(
            id = CheckId.UDP_WEBRTC,
            status = if (hasLeak) CheckStatus.FAIL else CheckStatus.PASS,
            headline = headline,
            explanation = explanation,
            subChecks = subChecks,
            startedAtMs = startedAtMs,
            finishedAtMs = finishedAtMs
        )
    }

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
                    java.util.Locale.US,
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
                    java.util.Locale.US,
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
