package app.ashgate.stress

import app.ashgate.stress.model.CheckDetail
import app.ashgate.stress.model.CheckId
import app.ashgate.stress.model.CheckResult
import app.ashgate.stress.model.CheckStatus
import app.ashgate.stress.model.LoadMetrics
import app.ashgate.stress.model.LogEntry
import app.ashgate.stress.model.NetworkKind
import app.ashgate.stress.model.StressReport
import app.ashgate.stress.model.WindowLeakFinding
import app.ashgate.stress.model.WindowSummary
import app.ashgate.stress.security.ReportSanitizer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Characterization tests, 7-category violation matrix, corpus equivalence
 * check, and JVM microbenchmark for [ReportSanitizer] prior to S1 split and P16.
 */
class ReportSanitizerCharacterizationTest {

    @Test
    fun containsRawIpOrSecretMatrixCoversAllSevenCategories() {
        assertTrue(ReportSanitizer.containsRawIpOrSecret("").isEmpty())
        assertTrue(ReportSanitizer.containsRawIpOrSecret("Clean status: ip4#abcd1234 [REDACTED_SECRET] ::").isEmpty())

        assertTrue("proxy_uri" in ReportSanitizer.containsRawIpOrSecret("link vless://node.example:443"))
        assertTrue("subscription_url" in ReportSanitizer.containsRawIpOrSecret("url https://panel.example/sub/abc123"))
        assertTrue("credential_url" in ReportSanitizer.containsRawIpOrSecret("proxy https://alice:pass123@proxy.example:8080"))
        assertTrue("uuid" in ReportSanitizer.containsRawIpOrSecret("id 11111111-2222-4333-8444-555555555555"))
        assertTrue("uuid" in ReportSanitizer.containsRawIpOrSecret("id abcdef0123456789abcdef0123456789"))
        assertTrue("secret_param" in ReportSanitizer.containsRawIpOrSecret("Authorization: Bearer tok123"))
        assertTrue("secret_param" in ReportSanitizer.containsRawIpOrSecret("""{"token": "rawval"}"""))
        assertTrue("secret_param" in ReportSanitizer.containsRawIpOrSecret("pbk=RawPublicKey"))
        assertTrue("raw_ipv6" in ReportSanitizer.containsRawIpOrSecret("addr 2001:db8:abcd::1"))
        assertTrue("raw_ipv4" in ReportSanitizer.containsRawIpOrSecret("addr 198.51.100.42"))

        // Already redacted secret parameters must not trigger false positives.
        assertFalse("secret_param" in ReportSanitizer.containsRawIpOrSecret("Authorization: Bearer [REDACTED_SECRET]"))
        assertFalse("secret_param" in ReportSanitizer.containsRawIpOrSecret("""{"token": "[REDACTED_SECRET]"}"""))
        assertFalse("secret_param" in ReportSanitizer.containsRawIpOrSecret("pbk=[REDACTED_SECRET]"))
    }

    @Test
    fun sanitizeTextCorpusEquivalenceAndExtraSecretOrdering() {
        val extraSecrets = listOf(
            "  ",
            "ab", // < 3 chars, must be ignored
            "secret",
            "secret-longer-token", // longer secret must be replaced before shorter prefix
            "secret-longer-token", // duplicate
            "vpn-edge.example.org"
        )

        val corpus = listOf(
            "",
            "Plain ASCII text without sensitive data",
            "Кириллица и теги ip4#12ab34cd asn#99ff0011 ::",
            "Using secret-longer-token and secret and ab",
            "Server vpn-edge.example.org at 198.51.100.77:443",
            "IPv6 2001:db8::1, [2001:db8:1::2]:8443, fe80::1%wlan0, ::ffff:203.0.113.5",
            "vless://11111111-2222-4333-8444-555555555555@edge.example:443?pbk=Key123&sid=beef",
            "vmess://abc trojan://pass@h.example:443 ss://abc ssr://abc socks5://u:p@h.example:1080",
            "hysteria2://p@h.example:443 hy2://p@h.example:443 tuic://u:p@h.example:443",
            "https://panel.example/subscription/tok999?x=1",
            "https://user:hunter2@proxy.example:3128/path",
            "Authorization: Basic dXNlcjpwYXNz and Bearer eyJhbGciOi.payload.sig",
            """{"password":"p1","api_key":"k1","sid":"abcd"}""",
            "token=abc123&passwd=xyz&short_id=beef&spx=/path",
            "UUIDs 11111111-2222-4333-8444-555555555555 and 0123456789abcdef0123456789abcdef"
        )

        val sanitizedPrefixCase = ReportSanitizer.sanitizeText(corpus[3], extraSecrets)
        assertEquals("Using [REDACTED_SECRET] and [REDACTED_SECRET] and ab", sanitizedPrefixCase)

        val preparedSecrets = ReportSanitizer.prepareExtraSecrets(extraSecrets)
        for (sample in corpus) {
            val cleaned = ReportSanitizer.sanitizeText(sample, extraSecrets)
            val cleanedPrepared = ReportSanitizer.sanitizeTextPrepared(sample, preparedSecrets)
            assertEquals("Prepared secrets path diverged for '$sample'", cleaned, cleanedPrepared)
            val violations = ReportSanitizer.containsRawIpOrSecret(cleaned)
            assertTrue("Violations $violations for input '$sample' -> '$cleaned'", violations.isEmpty())
            assertFalse("Leaked vpn-edge.example.org in '$cleaned'", cleaned.contains("vpn-edge.example.org"))
            assertFalse("Leaked secret-longer-token in '$cleaned'", cleaned.contains("secret-longer-token"))
        }
    }

    @Test
    fun benchmarkReportSanitizerWithExtraSecrets() {
        val ts = 1_765_000_000_000L
        val extraSecrets = (1..30).map { "synthetic-secret-token-$it-value-${it * 17}" }
        val results = CheckId.entries.map { id ->
            CheckResult(
                id = id,
                status = CheckStatus.PASS,
                headline = "Check ${id.name} completed on ip4#11223344",
                explanation = "No leaks observed for ${id.titleRu} synthetic-secret-token-7-value-119",
                subChecks = (1..4).map { j ->
                    CheckDetail(
                        name = "Sub $j",
                        status = CheckStatus.PASS,
                        summary = "Observed tunnel tag ip4#aabbccdd (asn#11223344) sample $j",
                        details = mapOf("k" to "v$j")
                    )
                },
                startedAtMs = ts,
                finishedAtMs = ts + 500L
            )
        }
        val logs = (1..200).map { i ->
            LogEntry(
                timestampMs = ts + i * 100L,
                level = if (i % 20 == 0) "W" else "I",
                tag = "StressService",
                message = "Step $i ok via ip4#aabbccdd synthetic-secret-token-12-value-204"
            )
        }
        val report = StressReport(
            appVersion = "0.1.2",
            generatedAtMs = ts,
            runMode = "full_stress",
            currentNetwork = NetworkKind.WIFI,
            vpnActive = true,
            privateDnsActive = false,
            savedBaselineNetworks = listOf(NetworkKind.WIFI, NetworkKind.CELLULAR),
            missingCurrentBaseline = false,
            ruRuleNote = "RU direct rule",
            results = results,
            windowSummary = WindowSummary(
                durationMs = 45_000L,
                totalProbes = 200,
                httpsProbes = 80,
                dnsProbes = 60,
                udpProbes = 60,
                blockedCount = 2,
                errorCount = 0,
                activeVpnLeaks = emptyList(),
                vpnAbsentLeaks = listOf(WindowLeakFinding(ts, "HTTPS-IPv4", "direct window", NetworkKind.WIFI, false)),
                vpnAbsentDurationMs = 200L,
                transitionsObserved = listOf("WIFI->CELL", "CELL->WIFI")
            ),
            loadMetrics = LoadMetrics(
                durationMs = 22_000L,
                downloadMbps = 42.3,
                httpsCount = 300,
                httpsErrors = 1,
                httpsP50Ms = 45,
                httpsP95Ms = 110,
                httpsP99Ms = 180,
                dnsCount = 400,
                dnsQps = 18.2,
                dnsErrors = 0,
                dnsP50Ms = 12,
                dnsP95Ms = 35,
                udpCount = 120,
                udpErrors = 0,
                udpP50Ms = 18,
                udpP95Ms = 40,
                recoveryTimeMs = null,
                availMemStartKb = 300_000,
                availMemMinKb = 280_000,
                availMemEndKb = 295_000,
                selfPssDeltaKb = 256,
                leaksDuringLoad = emptyList()
            ),
            logs = logs
        )

        // Warmup both legacy (per-field extraSecrets sort) and P16 (presorted once per report) paths.
        val legacyJson = {
            app.ashgate.stress.security.ReportJsonFormatter.format(
                report = report,
                extraSecrets = extraSecrets,
                sanitize = { raw -> ReportSanitizer.sanitizeText(raw, extraSecrets) },
                barrier = { rendered -> ReportSanitizer.enforceSanitizationBarrier(rendered, extraSecrets) }
            )
        }
        val legacyText = {
            app.ashgate.stress.security.ReportTextFormatter.format(
                report = report,
                extraSecrets = extraSecrets,
                sanitize = { raw -> ReportSanitizer.sanitizeText(raw, extraSecrets) },
                barrier = { rendered -> ReportSanitizer.enforceSanitizationBarrier(rendered, extraSecrets) }
            )
        }

        // Verify byte-for-byte equivalence between legacy and P16 outputs.
        assertEquals(legacyJson(), ReportSanitizer.formatReportJson(report, extraSecrets))
        assertEquals(legacyText(), ReportSanitizer.formatReportText(report, extraSecrets))

        repeat(5) {
            legacyJson()
            ReportSanitizer.formatReportJson(report, extraSecrets)
            legacyText()
            ReportSanitizer.formatReportText(report, extraSecrets)
        }

        val iters = 20
        var beforeJsonNs = 0L
        var afterJsonNs = 0L
        var beforeTextNs = 0L
        var afterTextNs = 0L
        var sink = 0
        // Interleave rounds on the same JVM to eliminate runner/JIT drift.
        repeat(iters) {
            val t0 = System.nanoTime()
            sink += legacyJson().length
            beforeJsonNs += System.nanoTime() - t0

            val t1 = System.nanoTime()
            sink += ReportSanitizer.formatReportJson(report, extraSecrets).length
            afterJsonNs += System.nanoTime() - t1

            val t2 = System.nanoTime()
            sink += legacyText().length
            beforeTextNs += System.nanoTime() - t2

            val t3 = System.nanoTime()
            sink += ReportSanitizer.formatReportText(report, extraSecrets).length
            afterTextNs += System.nanoTime() - t3
        }

        assertTrue(sink > 0)
        println(
            "[BENCH] ReportSanitizer.json before=${beforeJsonNs / iters / 1_000}us/op after=${afterJsonNs / iters / 1_000}us/op | " +
                "text before=${beforeTextNs / iters / 1_000}us/op after=${afterTextNs / iters / 1_000}us/op " +
                "($iters interleaved iters, ${extraSecrets.size} extraSecrets, ${logs.size} logs)"
        )
    }
}
