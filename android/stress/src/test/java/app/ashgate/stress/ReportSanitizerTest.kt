package app.ashgate.stress

import app.ashgate.stress.model.CheckDetail
import app.ashgate.stress.model.CheckId
import app.ashgate.stress.model.CheckResult
import app.ashgate.stress.model.CheckStatus
import app.ashgate.stress.model.LoadMetrics
import app.ashgate.stress.model.LogEntry
import app.ashgate.stress.model.NetworkKind
import app.ashgate.stress.model.StressReport
import app.ashgate.stress.model.TimeFormat
import app.ashgate.stress.model.WindowLeakFinding
import app.ashgate.stress.model.WindowSummary
import app.ashgate.stress.security.ReportSanitizer
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Calendar
import java.util.TimeZone

class ReportSanitizerTest {

    @Test
    fun exportedJsonAndTextNeverContainRawIpsOrSecrets() {
        val rawIpv4s = listOf(
            "198.51.100.42",
            "87.250.250.242",
            "10.0.0.5",
            "192.168.1.1",
            "1.1.1.1",
            "203.0.113.7"
        )
        val rawIpv6s = listOf(
            "2001:db8:abcd:12::42",
            "2a02:6b8::feed:0ff",
            "fe80::1%wlan0",
            "::ffff:203.0.113.9"
        )
        val dashedUuid = "11111111-2222-4333-8444-555555555555"
        val dashlessUuid = "abcdef0123456789abcdef0123456789"
        val vlessUri = "vless://$dashedUuid@vpn.example.org:8443?pbk=SECRET_PBK_KEY&sid=ab12#MyServer"
        val subUrl = "https://panel.example.org/sub/supersecret999"
        val socksUri = "socks5://alice:hunter2@203.0.113.7:1080"
        val bearer = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        val tokenParam = "token=mysecrettoken"
        val passwordParam = "password=superpass"

        val extraSecrets = listOf(
            "vpn.example.org",
            "SECRET_PBK_KEY",
            "supersecret999",
            "hunter2",
            "mysecrettoken",
            "superpass"
        )

        val tsMs = 1_764_965_742_123L // 2025-12-05T20:15:42.123Z -> 2025-12-05T23:15:42.123+03:00

        val results = listOf(
            CheckResult(
                id = CheckId.BASELINE,
                status = CheckStatus.PASS,
                headline = "Baseline IP 198.51.100.42 and 2001:db8:abcd:12::42",
                explanation = "Router 192.168.1.1:8080 dns 87.250.250.242 sub $subUrl",
                subChecks = listOf(
                    CheckDetail(
                        name = "Probe [2a02:6b8::feed:0ff]:443",
                        status = CheckStatus.PASS,
                        summary = "Local 10.0.0.5 link fe80::1%wlan0 mapped ::ffff:203.0.113.9",
                        details = mapOf("captured_msk" to TimeFormat.formatMsk(tsMs), "sid" to "ab12")
                    )
                ),
                startedAtMs = tsMs - 500L,
                finishedAtMs = tsMs
            ),
            CheckResult(
                id = CheckId.TUNNEL_IP,
                status = CheckStatus.FAIL,
                headline = "Config $vlessUri",
                explanation = "Proxy $socksUri uuid $dashedUuid and $dashlessUuid",
                subChecks = listOf(
                    CheckDetail(
                        name = "Auth $bearer",
                        status = CheckStatus.FAIL,
                        summary = "Params $tokenParam & $passwordParam via 1.1.1.1"
                    )
                ),
                startedAtMs = tsMs,
                finishedAtMs = tsMs + 200L
            )
        )

        val leakFinding = WindowLeakFinding(
            timestampMs = tsMs + 1000L,
            probeType = "HTTPS-IPv4",
            reason = "Leaked 198.51.100.42 and $vlessUri and $tokenParam",
            networkKind = NetworkKind.WIFI,
            vpnActive = true,
            recentEvent = "Peer 2001:db8:abcd:12::42 auth $bearer"
        )

        val report = StressReport(
            appVersion = "0.1.0",
            generatedAtMs = tsMs,
            runMode = "full_stress",
            currentNetwork = NetworkKind.WIFI,
            vpnActive = true,
            privateDnsActive = false,
            savedBaselineNetworks = listOf(NetworkKind.WIFI),
            missingCurrentBaseline = false,
            ruRuleNote = "RU direct note",
            results = results,
            windowSummary = WindowSummary(
                durationMs = 45_000L,
                totalProbes = 100,
                httpsProbes = 40,
                dnsProbes = 30,
                udpProbes = 30,
                blockedCount = 5,
                errorCount = 1,
                activeVpnLeaks = listOf(leakFinding),
                vpnAbsentLeaks = emptyList(),
                vpnAbsentDurationMs = 0L,
                transitionsObserved = listOf("Switch via 10.0.0.5 $subUrl")
            ),
            loadMetrics = LoadMetrics(
                durationMs = 22_000L,
                downloadMbps = 25.5,
                httpsCount = 50,
                httpsErrors = 0,
                httpsP50Ms = 80,
                httpsP95Ms = 150,
                httpsP99Ms = 200,
                dnsCount = 100,
                dnsQps = 4.5,
                dnsErrors = 0,
                dnsP50Ms = 15,
                dnsP95Ms = 40,
                udpCount = 30,
                udpErrors = 0,
                udpP50Ms = 20,
                udpP95Ms = 50,
                recoveryTimeMs = null,
                availMemStartKb = 1000,
                availMemMinKb = 900,
                availMemEndKb = 950,
                selfPssDeltaKb = 128,
                leaksDuringLoad = listOf(leakFinding)
            ),
            logs = listOf(
                LogEntry(tsMs, "E", "Test", "raw 198.51.100.42 / 192.168.1.1:8080 / [2a02:6b8::feed:0ff]:443"),
                LogEntry(tsMs, "W", "Test", "$vlessUri $socksUri $subUrl"),
                LogEntry(tsMs, "I", "Test", "$dashedUuid $dashlessUuid $bearer $tokenParam $passwordParam")
            )
        )

        val json = ReportSanitizer.formatReportJson(report, extraSecrets)
        val txt = ReportSanitizer.formatReportText(report, extraSecrets)

        assertTrue(
            "JSON sanitizer found violations: ${ReportSanitizer.containsRawIpOrSecret(json)}",
            ReportSanitizer.containsRawIpOrSecret(json).isEmpty()
        )
        assertTrue(
            "TXT sanitizer found violations: ${ReportSanitizer.containsRawIpOrSecret(txt)}",
            ReportSanitizer.containsRawIpOrSecret(txt).isEmpty()
        )

        val forbiddenSubstrings = rawIpv4s + rawIpv6s + listOf(
            "192.168.1.1:8080",
            "[2a02:6b8::feed:0ff]:443",
            "203.0.113.9",
            dashedUuid,
            dashlessUuid,
            "SECRET_PBK_KEY",
            "ab12",
            "supersecret999",
            "panel.example.org",
            "vpn.example.org",
            "hunter2",
            "alice",
            "eyJhbGciOi",
            "mysecrettoken",
            "superpass"
        )

        for (secret in forbiddenSubstrings) {
            assertFalse("JSON leaked forbidden substring: $secret", json.contains(secret))
            assertFalse("TXT leaked forbidden substring: $secret", txt.contains(secret))
        }

        // Assert valid JSON and presence of MSK (+03:00) and UTC (Z) timestamps
        val parsed = JSONObject(json)
        assertEquals(1, parsed.getInt("report_version"))
        assertTrue(parsed.getString("timestamp_msk").endsWith("+03:00"))
        assertTrue(parsed.getString("timestamp_utc").endsWith("Z"))
        assertEquals(2, parsed.getJSONArray("results").length())
        assertEquals(3, parsed.getJSONArray("logs").length())

        assertTrue(txt.contains("MSK"))
        assertTrue(txt.contains("UTC"))
    }

    @Test
    fun timeFormatRendersExactUtcPlus3Offset() {
        val cal = Calendar.getInstance(TimeZone.getTimeZone("UTC")).apply {
            clear()
            set(2026, Calendar.DECEMBER, 5, 22, 30, 15)
            set(Calendar.MILLISECOND, 456)
        }
        val epochMs = cal.timeInMillis

        assertEquals("2026-12-05T22:30:15.456Z", TimeFormat.formatUtcIso(epochMs))
        assertEquals("2026-12-06T01:30:15.456+03:00", TimeFormat.formatMskIso(epochMs))
        assertEquals("2026-12-06 01:30:15.456 MSK", TimeFormat.formatMsk(epochMs))
        assertEquals("01:30:15.456 MSK", TimeFormat.formatMskShort(epochMs))
    }
}
