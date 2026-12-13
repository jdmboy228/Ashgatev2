package app.ashgate.stress.model

/**
 * Pure deterministic evaluators for Baseline (check 1), Tunnel IP/IPv6 (check 2),
 * and UDP/WebRTC/QUIC (check 5).
 */
internal object NetworkVerdicts {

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
        val v4Pass = evaluateTunnelV4(observedV4, v4Leaks, v4Success, subChecks)
        val v6Pass = evaluateTunnelV6(baseline, currentNetworkHasGlobalIpv6, observedV6, subChecks)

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

    private fun evaluateTunnelV4(
        observedV4: List<IpObservation>,
        v4Leaks: List<IpObservation>,
        v4Success: List<IpObservation>,
        subChecks: MutableList<CheckDetail>
    ): Boolean = when {
        v4Leaks.isNotEmpty() -> {
            for (leak in v4Leaks) {
                subChecks += CheckDetail(
                    name = "IPv4 (${leak.source})",
                    status = CheckStatus.FAIL,
                    summary = "Утечка домашнего IPv4/ASN: ${leak.ipTag ?: "?"} (${leak.asnTag ?: "ASN?"})"
                )
            }
            false
        }
        v4Success.isEmpty() -> {
            val errSummary = observedV4.firstOrNull { it.error != null }?.error ?: "нет ответа"
            subChecks += CheckDetail(
                name = "Зарубежный IPv4",
                status = CheckStatus.FAIL,
                summary = "Не удалось получить внешний IPv4 через туннель ($errSummary)"
            )
            false
        }
        else -> {
            for (obs in v4Success) {
                subChecks += CheckDetail(
                    name = "IPv4 (${obs.source})",
                    status = CheckStatus.PASS,
                    summary = "Туннельный выходной IP: ${obs.ipTag ?: "?"} (${obs.asnTag ?: "ASN?"})"
                )
            }
            true
        }
    }

    private fun evaluateTunnelV6(
        baseline: BaselineSnapshot,
        currentNetworkHasGlobalIpv6: Boolean,
        observedV6: List<IpObservation>,
        subChecks: MutableList<CheckDetail>
    ): Boolean {
        val v6Leaks = observedV6.filter {
            it.success && baseline.matchesAnyHomeV6Prefix64(it.prefix64Hash ?: it.ipHash)
        }
        val v6Success = observedV6.filter { it.success }
        return when {
            v6Leaks.isNotEmpty() -> {
                for (leak in v6Leaks) {
                    subChecks += CheckDetail(
                        name = "IPv6 (${leak.source})",
                        status = CheckStatus.FAIL,
                        summary = "Утечка домашнего /64 префикса IPv6: ${leak.prefix64Tag ?: leak.ipTag ?: "?"}"
                    )
                }
                false
            }
            !currentNetworkHasGlobalIpv6 -> {
                subChecks += CheckDetail(
                    name = "Зарубежный IPv6",
                    status = CheckStatus.SKIP,
                    summary = "IPv6 в сети нет"
                )
                true
            }
            v6Success.isEmpty() -> {
                subChecks += CheckDetail(
                    name = "Зарубежный IPv6",
                    status = CheckStatus.PASS,
                    summary = "IPv6 заблокирован туннелем, утечки нет"
                )
                true
            }
            else -> {
                for (obs in v6Success) {
                    subChecks += CheckDetail(
                        name = "IPv6 (${obs.source})",
                        status = CheckStatus.PASS,
                        summary = "Выходной IPv6 через туннель: ${obs.prefix64Tag ?: obs.ipTag ?: "?"}"
                    )
                }
                true
            }
        }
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
}
