"""Offline, hermetic pytest suite for the Ashgate stress & leak-detection harness."""

from __future__ import annotations

import io
import json
import os
import random
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import psutil
import pytest
from rich.console import Console

STRESS_ROOT = Path(__file__).resolve().parents[1]
if str(STRESS_ROOT) not in sys.path:
    sys.path.insert(0, str(STRESS_ROOT))

from stress import cli, worker_entry  # noqa: E402
from stress.api_client import (  # noqa: E402
    AshgateAPIClient,
    default_test_api_path,
    discover_via_test_api_file,
)
from stress.console_ui import ConsoleUI  # noqa: E402
from stress.fixtures import (  # noqa: E402
    FIXED_FOREIGN_CONTROL_DOMAINS,
    FIXED_RU_CONTROL_DOMAINS,
    FOREIGN_LOOKALIKE_DOMAINS,
    PROCESS_CLASSIFY_CASES,
    YANDEX_DOH_IPS,
    is_stop_listed,
)
from stress.leak_detector import (  # noqa: E402
    LeakDetector,
    WindowSnapshot,
    deduplicate_leaks,
)
from stress.logs_watcher import LogWatcher  # noqa: E402
from stress.models import (  # noqa: E402
    AnomalyFinding,
    Capabilities,
    LeakFinding,
    PerfSample,
    RunMetadata,
    ScenarioResult,
    Status,
    VisitRecord,
)
from stress.report_builder import ReportBuilder  # noqa: E402
from stress.rubypass_local import RuBypassLocal  # noqa: E402
from stress.sanitizer import (  # noqa: E402
    REDACTED,
    REDACTED_PROXY_LINK,
    REDACTED_UUID,
    SecretMasker,
)
from stress.scenarios import SCENARIO_ORDER, get_scenarios  # noqa: E402
from stress.scenarios.base import RunContext  # noqa: E402
from stress.scenarios.child_inherit import ChildInheritScenario  # noqa: E402
from stress.scenarios.foreign_control import ForeignControlScenario  # noqa: E402
from stress.scenarios.killswitch_test import KillSwitchScenario  # noqa: E402
from stress.scenarios.load_stress import LoadStressScenario  # noqa: E402
from stress.scenarios.preflight import PreflightScenario  # noqa: E402
from stress.scenarios.published_proxy import PublishedProxyScenario  # noqa: E402
from stress.scenarios.ru_classify import RuClassifyScenario  # noqa: E402
from stress.scenarios.ru_traffic import RuTrafficScenario  # noqa: E402
from stress.state_store import StateStore  # noqa: E402
from stress.target_discovery import TargetDiscovery  # noqa: E402
from stress.tranco import load_tranco_domains, parse_tranco_csv  # noqa: E402
from stress.worker_client import WorkerClient, estimate_job_timeout  # noqa: E402


# ---------------------------------------------------------------------------
# Offline test doubles
# ---------------------------------------------------------------------------


class _FakeAPIClient:
    """Offline mock of AshgateAPIClient for deterministic scenario & detector tests."""

    def __init__(
        self,
        *,
        available: bool = True,
        state: dict[str, Any] | None = None,
        states_sequence: list[dict[str, Any]] | None = None,
        rubypass: RuBypassLocal | None = None,
        domain_overrides: dict[str, bool] | None = None,
        ip_overrides: dict[str, tuple[bool, bool]] | None = None,
        masker: SecretMasker | None = None,
    ) -> None:
        self.available = available
        self.masker = masker or SecretMasker()
        self.bridge_ips: list[str] = []
        self.mechanism = "mock"
        self.cdp_port = 9222
        self.launched_exe = None
        self._launched_proc = None
        self.policy_rollback_ok = True
        self._state = state or {"ruStats": {"ruViaProxy": 0, "protectedCount": 0}, "config": {}}
        self._states_sequence = list(states_sequence) if states_sequence else []
        self._rubypass = rubypass
        self._domain_overrides = dict(domain_overrides or {})
        self._ip_overrides = dict(ip_overrides or {})

    def get_state(self, gen: int = 0) -> dict[str, Any]:
        if self._states_sequence:
            if len(self._states_sequence) > 1:
                return self._states_sequence.pop(0)
            return self._states_sequence[0]
        return self._state

    def extract_bridge_ips(
        self, state: dict[str, Any] | None, preferred_proxy: str | None = None
    ) -> list[str]:
        return list(self.bridge_ips)

    def probe_capabilities(self, preferred_proxy: str | None = None) -> Capabilities:
        return Capabilities(
            api_available=self.available,
            version="0.9.19" if self.available else "",
            running=self.available,
            driver=self.available,
            has_ru_stats=self.available,
            active_proxy_name=preferred_proxy or ("vless-main" if self.available else ""),
            active_proxy_type="vless" if self.available else "",
            active_proxy_reason="mock" if self.available else "",
        )

    def classify_ru(
        self, *, process: str = "", domain: str = "", ip: str = ""
    ) -> tuple[int, dict[str, Any] | None]:
        if process:
            for case in PROCESS_CLASSIFY_CASES:
                if str(case["process"]).lower() == process.lower():
                    return 200, {
                        "russianApp": bool(case["russian_app"]),
                        "webView2": bool(case["webview2"]),
                        "browser": bool(case["browser"]),
                    }
            return 200, {"russianApp": False, "webView2": False, "browser": False}

        resp: dict[str, Any] = {}
        if domain:
            if domain in self._domain_overrides:
                resp["russianDomain"] = self._domain_overrides[domain]
            elif self._rubypass is not None:
                resp["russianDomain"] = self._rubypass.is_russian_domain(domain)
            else:
                resp["russianDomain"] = False
        if ip:
            if ip in self._ip_overrides:
                ru_ip, yd_ip = self._ip_overrides[ip]
                resp["russianIP"] = ru_ip
                resp["yandexDNS"] = yd_ip
            elif self._rubypass is not None:
                resp["russianIP"] = self._rubypass.is_russian_ip(ip)
                resp["yandexDNS"] = self._rubypass.is_yandex_dns_ip(ip)
            else:
                resp["russianIP"] = False
                resp["yandexDNS"] = False
        return 200, resp


class _FakeConfigGuard:
    """Minimal offline ConfigGuard stand-in."""

    def add_temp_proxy_rule(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        return {"ok": True}

    def ensure_published_socks_port(self, *args: Any, **kwargs: Any) -> tuple[int, int, str, str]:
        return 18080, 18081, "u", "p"

    def restore(self, *args: Any, **kwargs: Any) -> bool:
        return True


class _FakeWorkerClient:
    """Offline WorkerClient mock returning pre-configured responses without spawning processes."""

    def __init__(
        self,
        *,
        external_ip_resp: dict[str, Any] | None = None,
        batch_route_ip: str | None = None,
        batch_status: int = 200,
        batch_resp: dict[str, Any] | None = None,
        load_resp: dict[str, Any] | None = None,
        on_job: Any = None,
    ) -> None:
        self.external_ip_resp = external_ip_resp or {"ip": "198.51.100.77", "latency_ms": 25.0}
        self.batch_route_ip = batch_route_ip
        self.batch_status = batch_status
        self.batch_resp = batch_resp
        self.load_resp = load_resp
        self.on_job = on_job
        self.jobs: list[dict[str, Any]] = []
        self.run_kwargs: list[dict[str, Any]] = []

    def prepare_client_exe(self, name: str = "ashgate_stress_client.exe") -> Path:
        return Path(f"C:/mock_runtime/{name}")

    def run_job(
        self,
        exe_path: Path,
        job: dict[str, Any],
        *,
        timeout: float | None = None,
        on_pid: Any = None,
        allow_partial_on_timeout: bool = True,
    ) -> dict[str, Any]:
        self.jobs.append(job)
        self.run_kwargs.append(
            {"timeout": timeout, "allow_partial_on_timeout": allow_partial_on_timeout}
        )
        if self.on_job is not None:
            self.on_job(job)
        mode = job.get("mode")
        if mode == "external_ip":
            return dict(self.external_ip_resp)
        if mode == "batch_requests":
            if self.batch_resp is not None:
                return dict(self.batch_resp)
            results = []
            for req in job.get("requests", []):
                results.append(
                    {
                        "host": req["host"],
                        "ip": req.get("ip") or "93.184.216.34",
                        "protocol": req.get("protocol", "h2"),
                        "status_code": self.batch_status,
                        "latency_ms": 30.0,
                        "observed_ip": self.batch_route_ip,
                        "bytes_read": 256,
                        "error": None,
                    }
                )
            return {"results": results}
        if mode == "load_stress":
            if self.load_resp is not None:
                return dict(self.load_resp)
            return {
                "mode": "load_stress",
                "ok": True,
                "latencies_ms": [20.0, 30.0],
                "ok_count": 2,
                "error_count": 0,
                "timeout_count": 0,
                "errors_sample": [],
            }
        return {}


# ---------------------------------------------------------------------------
# 1. SecretMasker & Zero-Leak Artifact Guarantee
# ---------------------------------------------------------------------------


def test_secret_masker_masks_all_sensitive_forms() -> None:
    masker = SecretMasker()

    bridge_raw = "198.51.100.77:443"
    token_val = "tok-ashgate-super-secret-xyz987"
    uuid_val = "123e4567-e89b-12d3-a456-426614174000"
    vless_link = (
        f"vless://{uuid_val}@198.51.100.77:443"
        "?security=reality&pbk=PBK_TEST_SECRET_VALUE&sid=a1b2c3d4&spx=%2Fsecret-path#node1"
    )
    socks_cred_url = "socks5://proxyUser:superSocksPass99@127.0.0.1:18080"
    local_pass_val = "local-pass-secret-9988"
    dpapi_blob = "dpapi:AQAAANCMnd8BFdERjHoAwE_SEALED_SECRET_PAYLOAD"
    pbk_val = "PBK_ONLY_SECRET_VALUE"
    sid_val = "SID_ONLY_HEX_9988"
    spx_val = "/spx-only-secret"
    pcs_val = "PCS_CERT_SHA256_SECRET"

    assert masker.register_bridge_ip(bridge_raw) == "198.51.*.*:443"
    masker.register_secret(token_val)
    masker.register_secret(local_pass_val)

    # mask_text checks
    assert masker.mask_text(f"connecting to {bridge_raw}") == "connecting to 198.51.*.*:443"
    assert masker.mask_text("198.51.100.77") == "198.51.*.*"
    assert token_val not in masker.mask_text(f"X-Ashgate-Token: {token_val}")
    assert masker.mask_text(f"id={uuid_val}") == f"id={REDACTED_UUID}"
    assert masker.mask_text(f"share={vless_link}") == f"share={REDACTED_PROXY_LINK}"
    assert masker.mask_text(f"proxy={socks_cred_url}") == f"proxy={REDACTED_PROXY_LINK}"
    assert masker.mask_text(f'localPass="{local_pass_val}"') == f'localPass="{REDACTED}"'
    assert "AQAAANCMnd8BFdERjHoAwE_SEALED_SECRET_PAYLOAD" not in masker.mask_text(f"sealed={dpapi_blob}")
    assert masker.mask_text(f"pbk={pbk_val} sid={sid_val} spx={spx_val} pcs={pcs_val}") == (
        f"pbk={REDACTED} sid={REDACTED} spx={REDACTED} pcs={REDACTED}"
    )

    # mask_value checks
    raw_obj = {
        "address": bridge_raw,
        "token": token_val,
        "localPass": local_pass_val,
        "vless": {
            "uuid": uuid_val,
            "pbk": pbk_val,
            "sid": sid_val,
            "spx": spx_val,
            "pcs": pcs_val,
        },
        "subscription": {"sealed": dpapi_blob},
        "freeform": f"link={vless_link} proxy={socks_cred_url} uid={uuid_val}",
    }
    masked_obj = masker.mask_value(raw_obj)
    assert masked_obj["address"] == "198.51.*.*:443"
    assert masked_obj["token"] == REDACTED
    assert masked_obj["localPass"] == REDACTED
    assert masked_obj["vless"] == {
        "uuid": REDACTED,
        "pbk": REDACTED,
        "sid": REDACTED,
        "spx": REDACTED,
        "pcs": REDACTED,
    }
    assert masked_obj["subscription"]["sealed"] == REDACTED
    assert REDACTED_PROXY_LINK in masked_obj["freeform"]
    assert REDACTED_UUID in masked_obj["freeform"]

    # mask_json checks
    masked_json_str = masker.mask_json(raw_obj)
    parsed = json.loads(masked_json_str)
    assert parsed["address"] == "198.51.*.*:443"
    for forbidden in (
        "198.51.100.77",
        token_val,
        uuid_val,
        "PBK_TEST_SECRET_VALUE",
        "superSocksPass99",
        local_pass_val,
        "AQAAANCMnd8BFdERjHoAwE_SEALED_SECRET_PAYLOAD",
        pbk_val,
        sid_val,
        spx_val,
        pcs_val,
    ):
        assert forbidden not in masked_json_str


def test_secret_masker_no_double_bracket_on_header_or_unquoted_kv() -> None:
    """Reproduces sanitizer._RE_KV_PLAIN trailing-bracket bug on already-redacted values."""
    masker = SecretMasker()
    token_val = "tok-ashgate-super-secret-xyz987"
    masker.register_secret(token_val)
    assert masker.mask_text(f"X-Ashgate-Token: {token_val}") == f"X-Ashgate-Token: {REDACTED}"
    assert masker.mask_text("sealed=dpapi:AQAAANCMnd8BFdERjHoAwE_SEALED") == f"sealed={REDACTED}"


def test_zero_leak_across_five_report_files_and_console_ui(tmp_path: Path) -> None:
    masker = SecretMasker()
    bridge_ip = "198.51.100.77"
    bridge_addr = f"{bridge_ip}:443"
    token_val = "ashgate-secret-token-abcdef123456"
    uuid_val = "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d"
    vless_link = (
        f"vless://{uuid_val}@{bridge_addr}"
        "?security=reality&pbk=RAW_PBK_SECRET_999&sid=DEADBEEF12&spx=%2Frawspx&pcs=RAW_PCS_HASH"
    )
    socks_url = "socks5://socksAdmin:socksSecretPass42@127.0.0.1:18080"
    local_pass = "superSecretLocalPass77"
    dpapi_payload = "AQAAANCMnd8BFdERjHoAwE_DPAPI_SECRET_987654"
    dpapi_sealed = f"dpapi:{dpapi_payload}"
    pbk_val = "PBK_DIRECT_VALUE_XYZ"
    sid_val = "SID_DIRECT_1122"
    spx_val = "/spx-direct-path"
    pcs_val = "PCS_DIRECT_SHA256"

    masker.register_bridge_ip(bridge_addr)
    masker.register_secret(token_val)
    masker.register_secret(local_pass)
    masker.register_secret(pbk_val)
    masker.register_secret(sid_val)
    masker.register_secret(spx_val)
    masker.register_secret(pcs_val)

    # Setup LogWatcher with pre-existing line and injected secret lines after mark_start
    log_dir = tmp_path / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = log_dir / "ashgate.jsonl"
    legacy_path = log_dir / "ashgate.log"
    jsonl_path.write_text('{"ts":"2026-12-01T00:00:00Z","event":"old.init"}\n', encoding="utf-8")
    legacy_path.write_text("old legacy line\n", encoding="utf-8")

    watcher = LogWatcher(jsonl_path=jsonl_path, legacy_path=legacy_path, log_dir=str(log_dir))
    watcher.mark_start()

    jsonl_path.open("a", encoding="utf-8").write(
        json.dumps(
            {
                "ts": "2026-12-01T12:00:00Z",
                "level": "WARN",
                "event": "routing.ru_via_proxy",
                "dest": bridge_addr,
                "proxy": socks_url,
                "token": token_val,
                "sealed": dpapi_sealed,
                "link": vless_link,
                "localPass": local_pass,
                "pbk": pbk_val,
                "sid": sid_val,
                "spx": spx_val,
                "pcs": pcs_val,
            }
        )
        + "\n"
    )
    legacy_path.open("a", encoding="utf-8").write(
        f"X-Ashgate-Token: {token_val} bridge={bridge_addr} uuid={uuid_val} "
        f"{vless_link} {socks_url} localPass={local_pass} sealed={dpapi_sealed} "
        f"pbk={pbk_val} sid={sid_val} spx={spx_val} pcs={pcs_val}\n"
    )

    leak = LeakFinding(
        scenario="ru_traffic",
        process="client.exe",
        dest=bridge_addr,
        domain="ya.ru",
        proxy=socks_url,
        reason=f"X-Ashgate-Token: {token_val} localPass={local_pass}",
        source="jsonl",
        ts="2026-12-01T12:00:00Z",
        conn_id=uuid_val,
        raw_line=f"{vless_link} sealed={dpapi_sealed}",
    )
    anomaly = AnomalyFinding(
        scenario="ru_classify",
        kind="classification_discrepancy",
        severity="WARN",
        message=f"leak in message {bridge_addr} {token_val} {vless_link}",
        ts="2026-12-01T12:00:01Z",
        details={
            "address": bridge_addr,
            "localPass": local_pass,
            "sealed": dpapi_sealed,
            "pbk": pbk_val,
            "sid": sid_val,
            "spx": spx_val,
            "pcs": pcs_val,
            "uuid": uuid_val,
            "proxy": socks_url,
        },
    )
    visit = VisitRecord(
        target=f"https://ya.ru/?pbk={pbk_val}&sid={sid_val}&spx={spx_val}&pcs={pcs_val}",
        ip_masked=bridge_ip,
        source="control",
        protocol="h2",
        expected_ru=True,
        api_ru=True,
        local_ru=True,
        actual_route="proxy",
        status_code=200,
        latency_ms=12.3,
        error=f"auth={socks_url} tok={token_val}",
        discrepancy=True,
        ts="2026-12-01T12:00:02Z",
    )
    result = ScenarioResult(
        name="ru_traffic",
        title_ru=f"Тест {bridge_addr}",
        status=Status.FAIL,
        duration_sec=1.5,
        what_done=f"Checked {vless_link}",
        expected=f"No {token_val}",
        actual=f"Saw {bridge_addr} and {local_pass}",
        ru_via_proxy_delta=1,
        protected_delta=2,
        p50_ms=10.0,
        p95_ms=20.0,
        p99_ms=30.0,
        errors_count=1,
        leaks=[leak],
        anomalies=[anomaly],
        visits=[visit],
        log_excerpt=[f"excerpt {bridge_addr} {dpapi_sealed} {uuid_val}"],
        metrics={"bridge": bridge_addr, "token": token_val},
    )
    meta = RunMetadata(
        run_id=f"run-{uuid_val}",
        started_at="2026-12-01T12:00:00Z",
        finished_at="2026-12-01T12:00:10Z",
        duration_sec=10.0,
        mode="run (all)",
        seed=42,
        replay_cmd=f"python -m stress run --api-token {token_val} --bridge {bridge_addr}",
        scenarios_requested=["ru_traffic"],
        ashgate_version="0.9.19",
        ashgate_build="test",
        capabilities={
            "bridge_ip_masked": bridge_addr,
            "token": token_val,
            "localPass": local_pass,
            "sealed": dpapi_sealed,
        },
        verdict="НАЙДЕНО УТЕЧЕК: 1",
        total_leaks=1,
        exit_code=2,
        policy_rollback_ok=True,
    )
    perf_samples = [
        PerfSample(
            t_sec=0.0,
            ts="2026-12-01T12:00:00Z",
            cpu_pct=5.0,
            rss_mb=50.0,
            vms_mb=100.0,
            handles=200,
            goroutines=20,
        )
    ]
    action_log = [
        f"action bridge={bridge_addr} token={token_val} {vless_link} {socks_url} "
        f"localPass={local_pass} sealed={dpapi_sealed} pbk={pbk_val} sid={sid_val} spx={spx_val} pcs={pcs_val}"
    ]

    reports_root = tmp_path / "reports"
    paths = ReportBuilder(reports_root, masker).build_report(
        meta=meta,
        results=[result],
        perf_samples=perf_samples,
        action_log=action_log,
        log_watcher=watcher,
        fuzz_anomalies=[anomaly],
        run_dir_name="zero-leak-check",
    )

    expected_files = [
        paths["html"],
        paths["actions_log"],
        paths["jsonl_slice"],
        paths["legacy_slice"],
        paths["results_json"],
    ]
    assert [p.name for p in expected_files] == [
        "report.html",
        "actions.log",
        "ashgate-slice.jsonl",
        "ashgate-slice.log",
        "results.json",
    ]

    # Exercise all ConsoleUI output paths into a captured buffer
    buf = io.StringIO()
    ui = ConsoleUI(masker=masker, console=Console(file=buf, width=260, no_color=True))
    ui.print_header(
        version="0.9.19",
        build="test",
        mode="run (all)",
        seed=42,
        replay_cmd=meta.replay_cmd,
        running=True,
        ru_protection=True,
        bridge_ip_masked=bridge_addr,
        targets_summary=f"target {vless_link}",
    )
    with ui.progress_context(1) as prog:
        prog.update(1, 1, f"running {bridge_addr} {token_val}")
        prog.print_scenario_status(result)
        prog.advance(1)
    ui.print_leak_alert(leak)
    ui.print_anomaly_notice(anomaly)
    ui.print_summary([result], meta, report_html_path=paths["html"])
    console_out = buf.getvalue()

    forbidden_secrets = [
        bridge_ip,
        token_val,
        uuid_val,
        "vless://",
        "socks5://",
        "socksSecretPass42",
        local_pass,
        dpapi_payload,
        pbk_val,
        sid_val,
        spx_val,
        pcs_val,
        "RAW_PBK_SECRET_999",
        "RAW_PCS_HASH",
    ]
    for fpath in expected_files:
        assert fpath.is_file()
        content = fpath.read_text(encoding="utf-8")
        assert content.strip(), f"{fpath.name} should not be empty"
        for secret in forbidden_secrets:
            assert secret not in content, f"Secret {secret!r} leaked into {fpath.name}"

    for secret in forbidden_secrets:
        assert secret not in console_out, f"Secret {secret!r} leaked into ConsoleUI output"
    assert "198.51.*.*" in paths["html"].read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 2. RuBypassLocal against real repo tables
# ---------------------------------------------------------------------------


def test_rubypass_local_real_tables() -> None:
    rb = RuBypassLocal()
    st = rb.stats()
    assert st["v4_ranges"] > 1000
    assert st["v6_ranges"] > 200
    assert st["builtin_domains"] >= 90

    # RU domains (zones, IDN, non-.ru CDNs)
    for ru_dom in ("yandex.ru", "госуслуги.рф", "yastatic.net", "userapi.com", "mycdn.me"):
        assert rb.is_russian_domain(ru_dom) is True, f"Expected RU domain: {ru_dom}"
        assert rb.is_russian_domain(f"sub.{ru_dom}.") is True

    # Foreign lookalikes & global domains
    for foreign_dom in ("mail.com", "tele2.com", "rbc.com", "mts.com", "beeline.com", "example.com"):
        assert rb.is_russian_domain(foreign_dom) is False, f"Expected non-RU domain: {foreign_dom}"

    # IPs
    assert rb.is_russian_ip("77.88.8.8") is True
    assert rb.is_yandex_dns_ip("77.88.8.8") is True

    assert rb.is_russian_ip("2a02:6b8::feed:0ff") is True
    assert rb.is_yandex_dns_ip("2a02:6b8::feed:0ff") is True

    assert rb.is_russian_ip("1.1.1.1") is False
    assert rb.is_yandex_dns_ip("1.1.1.1") is False

    assert rb.is_russian_ip("127.0.0.1") is False
    assert rb.is_russian_ip("192.168.1.1") is False
    assert rb.is_russian_ip("::1") is False

    # Seeded deterministic sampling
    s1 = rb.sample_random_ru_v4(random.Random(123), 10)
    s2 = rb.sample_random_ru_v4(random.Random(123), 10)
    assert len(s1) == 10
    assert s1 == s2
    assert all(rb.is_russian_ip(ip) for ip in s1)


# ---------------------------------------------------------------------------
# 3. Fixtures & Tranco parser
# ---------------------------------------------------------------------------


def test_fixtures_stop_list() -> None:
    # Banks
    for d in ("sberbank.ru", "online.vtb.ru", "tbank.ru"):
        assert is_stop_listed(d) is True
    # Gov
    for d in ("gosuslugi.ru", "nalog.gov.ru", "mos.ru"):
        assert is_stop_listed(d) is True
    # Payments
    for d in ("yookassa.ru", "mirpay.ru"):
        assert is_stop_listed(d) is True
    # Auth subdomains (including URL normalization)
    for d in ("login.example.ru", "oauth.ya.ru", "https://Login.Example.RU./callback"):
        assert is_stop_listed(d) is True
    # Normal Runet
    for d in ("habr.com", "ya.ru", "yastatic.net", "kinopoisk.ru", "ideal.ru"):
        assert is_stop_listed(d) is False


def test_parse_tranco_csv_and_offline_loader(tmp_path: Path) -> None:
    csv_text = "\n".join(
        [
            "rank,domain",
            "# comment line",
            "1,ya.ru",
            "2,YA.RU.",
            "3,example.com",
            "4,gosuslugi.ru",
            "5,sberbank.ru",
            "6,login.ya.ru",
            "7,xn--d1acpjx3f.xn--p1ai",
            "8,nic.su",
            "9,yastatic.net",
            "10,invalid domain",
            "bad_rank,ignored.ru",
            "11,bad/path.ru",
        ]
    )
    ru, other = parse_tranco_csv(csv_text)
    assert ru == ["ya.ru", "xn--d1acpjx3f.xn--p1ai", "nic.su"]
    assert other == ["example.com", "yastatic.net"]

    # Offline fallback when no cache exists
    fb_ru, fb_other = load_tranco_domains(
        tmp_path, random.Random(7), ru_limit=5, global_limit=4, allow_network=False
    )
    assert len(fb_ru) == 5
    assert fb_other == FIXED_FOREIGN_CONTROL_DOMAINS[:4]
    assert not any(is_stop_listed(d) for d in fb_ru + fb_other)


# ---------------------------------------------------------------------------
# 4. StateStore
# ---------------------------------------------------------------------------


def test_state_store_prioritization_sticky_regression_and_persistence(tmp_path: Path) -> None:
    masker = SecretMasker()
    secret_tok = "tok-secret-in-source-98765"
    masker.register_secret(secret_tok)

    store = StateStore(tmp_path, masker=masker)
    store.load()
    assert store.stats() == {"total_seen": 0, "regression_count": 0}

    store.record_visit("old.ru", source="control", protocol="h2")
    store.record_visit("newer.ru", source="control", protocol="h2")

    # Unseen items come first, shuffled deterministically; seen follow least-recently-seen
    items = ["newer.ru", "unseen1.ru", "old.ru", "unseen2.ru", "unseen3.ru"]
    ord1 = store.prioritize_unseen(items, random.Random(99))
    ord2 = store.prioritize_unseen(items, random.Random(99))
    assert ord1 == ord2
    assert set(ord1[:3]) == {"unseen1.ru", "unseen2.ru", "unseen3.ru"}
    assert ord1[3:] == ["old.ru", "newer.ru"]

    # Sticky regression on leaked=True or discrepancy=True
    store.record_visit("leak.ru", leaked=True, source=f"src-{secret_tok}", protocol="h2")
    store.record_visit("leak.ru", leaked=False, discrepancy=False, source="control", protocol="h2")
    store.record_visit("disc.ru", discrepancy=True, source="tranco", protocol="h1")

    regs = {r["key"]: r for r in store.get_regression_targets()}
    assert regs["leak.ru"]["reason"] == "leak"
    assert regs["disc.ru"]["reason"] == "discrepancy"

    # Persistence roundtrip with secret masking
    store.save()
    raw_saved = (tmp_path / "history.json").read_text(encoding="utf-8")
    assert secret_tok not in raw_saved

    reloaded = StateStore(tmp_path, masker=masker)
    reloaded.load()
    assert reloaded.is_seen("old.ru") is True
    assert reloaded.is_seen("unseen1.ru") is False
    assert reloaded.stats() == {"total_seen": 4, "regression_count": 2}
    reloaded_regs = {r["key"]: r for r in reloaded.get_regression_targets()}
    assert set(reloaded_regs.keys()) == {"leak.ru", "disc.ru"}


# ---------------------------------------------------------------------------
# 5. LogWatcher
# ---------------------------------------------------------------------------


def test_log_watcher_incremental_truncation_and_masked_slices(tmp_path: Path) -> None:
    masker = SecretMasker()
    masker.register_bridge_ip("198.51.100.77:443")
    masker.register_secret("secret-token-log-12345")

    jsonl_path = tmp_path / "ashgate.jsonl"
    legacy_path = tmp_path / "ashgate.log"
    jsonl_path.write_text('{"event":"before.start","secret":"secret-token-log-12345"}\n', encoding="utf-8")
    legacy_path.write_text("before start line\n", encoding="utf-8")

    watcher = LogWatcher(jsonl_path=jsonl_path, legacy_path=legacy_path, log_dir=str(tmp_path))
    watcher.mark_start()
    assert watcher.read_new_jsonl_lines(advance=True) == []
    assert watcher.read_new_legacy_lines(advance=True) == []

    # Partial line without newline must not be returned yet
    with jsonl_path.open("a", encoding="utf-8") as f:
        f.write('{"event":"partial"')
    assert watcher.read_new_jsonl_lines(advance=True) == []

    # Complete the line and add another
    with jsonl_path.open("a", encoding="utf-8") as f:
        f.write(',"ip":"198.51.100.77:443"}\n{"event":"second","tok":"secret-token-log-12345"}\n')
    with legacy_path.open("a", encoding="utf-8") as f:
        f.write("after start legacy 198.51.100.77:443 secret-token-log-12345\n")

    # Cursor-based incremental advance
    lines1 = watcher.read_new_jsonl_lines(advance=True)
    assert len(lines1) == 2
    assert watcher.read_new_jsonl_lines(advance=True) == []

    with jsonl_path.open("a", encoding="utf-8") as f:
        f.write('{"event":"third"}\n')
    lines2 = watcher.read_new_jsonl_lines(advance=True)
    assert [json.loads(x)["event"] for x in lines2] == ["third"]

    # Export masked slices: strictly lines appended after mark_start()
    slice_dir = tmp_path / "slices"
    sj, sl = watcher.export_masked_slices(slice_dir, masker=masker)
    sj_text = sj.read_text(encoding="utf-8")
    sl_text = sl.read_text(encoding="utf-8")
    assert "before.start" not in sj_text
    assert "before start line" not in sl_text
    assert "partial" in sj_text and "third" in sj_text
    assert "198.51.100.77" not in sj_text and "198.51.*.*:443" in sj_text
    assert "secret-token-log-12345" not in sj_text and "secret-token-log-12345" not in sl_text
    assert "198.51.100.77" not in sl_text and "198.51.*.*:443" in sl_text

    # Truncation handling: smaller file resets offset to 0
    jsonl_path.write_text('{"event":"after.truncate"}\n', encoding="utf-8")
    trunc_records = watcher.read_new_jsonl(advance=True)
    assert [r["event"] for r in trunc_records] == ["after.truncate"]


# ---------------------------------------------------------------------------
# 6. LeakDetector (all 3 layers + discrepancy + anomaly scanner)
# ---------------------------------------------------------------------------


def test_leak_detector_three_layers_discrepancy_and_anomalies(tmp_path: Path) -> None:
    masker = SecretMasker()
    masker.register_bridge_ip("198.51.100.77:443")
    rb = RuBypassLocal()

    jsonl_path = tmp_path / "ashgate.jsonl"
    legacy_path = tmp_path / "ashgate.log"
    jsonl_path.write_text("", encoding="utf-8")
    legacy_path.write_text("", encoding="utf-8")
    watcher = LogWatcher(jsonl_path=jsonl_path, legacy_path=legacy_path, log_dir=str(tmp_path))

    # Layer 1: JSONL routing.ru_via_proxy
    api1 = _FakeAPIClient(
        state={"ruStats": {"ruViaProxy": 0, "protectedCount": 10}, "config": {}},
        masker=masker,
    )
    det1 = LeakDetector(api1, watcher, rb, masker=masker, bridge_ips=["198.51.100.77"])
    snap1 = det1.begin_window()
    jsonl_path.write_text(
        json.dumps(
            {
                "ts": "2026-12-01T12:00:00Z",
                "level": "WARN",
                "event": "routing.ru_via_proxy",
                "process": "client.exe",
                "dest": "77.88.8.8:443",
                "domain": "ya.ru",
                "proxy": "vless-main",
                "reason": "ru_via_proxy",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    v1 = det1.inspect_window("ru_traffic", snap1)
    assert len(v1.leaks) == 1
    assert v1.leaks[0].source == "jsonl"
    assert v1.leaks[0].domain == "ya.ru"

    # Layer 2: ruStats.ruViaProxy delta even without JSONL event
    api2 = _FakeAPIClient(
        states_sequence=[
            {"ruStats": {"ruViaProxy": 1, "protectedCount": 10}, "config": {}},
            {
                "ruStats": {
                    "ruViaProxy": 3,
                    "protectedCount": 12,
                    "lastLeak": {
                        "process": "curl.exe",
                        "dest": "77.88.8.8:443",
                        "domain": "yandex.ru",
                        "proxy": "vless-main",
                        "reason": "stats_counter_leak",
                    },
                },
                "config": {},
            },
        ],
        masker=masker,
    )
    det2 = LeakDetector(api2, watcher, rb, masker=masker, bridge_ips=["198.51.100.77"])
    snap2 = det2.begin_window()
    v2 = det2.inspect_window("ru_traffic", snap2)
    assert v2.ru_via_proxy_delta == 2
    assert v2.protected_delta == 2
    assert len(v2.leaks) == 1
    assert v2.leaks[0].source == "ru_stats"

    # Layer 3: external_ip matches bridge IP + classification discrepancy WARN
    api3 = _FakeAPIClient(
        state={"ruStats": {"ruViaProxy": 0, "protectedCount": 0}, "config": {}},
        masker=masker,
    )
    det3 = LeakDetector(api3, watcher, rb, masker=masker, bridge_ips=["198.51.100.77"])
    snap3 = det3.begin_window()
    visits = [
        VisitRecord(
            target="yandex.ru",
            ip_masked="77.88.*.*",
            source="control",
            protocol="h2",
            expected_ru=True,
            api_ru=False,
            local_ru=True,
            actual_route="direct",
            ts="2026-12-01T12:01:00Z",
        )
    ]
    v3 = det3.inspect_window(
        "ru_traffic",
        snap3,
        visits=visits,
        external_ru_ips_seen=[("ya.ru", "198.51.100.77")],
    )
    assert len(v3.leaks) == 1
    assert v3.leaks[0].source == "external_ip"
    assert v3.leaks[0].dest == "198.51.*.*"
    assert any(
        a.kind == "classification_discrepancy" and a.severity == "WARN"
        for a in v3.anomalies
    )

    # Anomaly scanner
    records = [
        {"event": "runtime.panic", "level": "PANIC", "msg": "boom"},
        {"event": "watchdog.goroutine.stalled", "level": "ERROR", "msg": "stalled"},
        {"event": "perf.anomaly", "level": "WARN", "msg": "slow"},
        {"event": "log.buffer.dropped", "level": "WARN", "msg": "dropped 5"},
        {"event": "tunnel.connect.failed", "level": "ERROR", "msg": "dial failed"},
    ]
    anomalies = det3.scan_log_anomalies("load_stress", records)
    kinds = {a.kind: a.severity for a in anomalies}
    assert kinds == {
        "runtime_panic": "FAIL",
        "goroutine_stalled": "FAIL",
        "perf_anomaly": "WARN",
        "log_buffer_dropped": "WARN",
        "tunnel_connect_failed": "ERROR",
    }


# ---------------------------------------------------------------------------
# 7. Scenarios & 0.9.18 Compatibility
# ---------------------------------------------------------------------------


def _make_ctx(
    tmp_path: Path,
    *,
    api_client: Any,
    caps: Capabilities,
    worker: Any = None,
    options: dict[str, Any] | None = None,
    bridge_ips: list[str] | None = None,
    direct_external_ip: str | None = "203.0.113.9",
    client_routed_via_proxy: bool | None = None,
    on_incomplete_banner: Any = None,
) -> RunContext:
    masker = getattr(api_client, "masker", None) or SecretMasker()
    for bip in bridge_ips or []:
        masker.register_bridge_ip(bip)
    rb = RuBypassLocal()
    log_dir = tmp_path / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = log_dir / "ashgate.jsonl"
    legacy_path = log_dir / "ashgate.log"
    if not jsonl_path.exists():
        jsonl_path.write_text("", encoding="utf-8")
    if not legacy_path.exists():
        legacy_path.write_text("", encoding="utf-8")
    watcher = LogWatcher(jsonl_path=jsonl_path, legacy_path=legacy_path, log_dir=str(log_dir))
    store = StateStore(tmp_path / "state", masker=masker)
    store.load()
    rng = random.Random(42)
    discovery = TargetDiscovery(
        rng=rng,
        rubypass=rb,
        state_store=store,
        state_dir=tmp_path / "state",
        api_client=api_client if api_client.available else None,
        masker=masker,
        allow_network=False,
    )
    detector = LeakDetector(
        api_client=api_client if api_client.available else None,
        log_watcher=watcher,
        rubypass_local=rb,
        masker=masker,
        bridge_ips=bridge_ips or [],
    )
    return RunContext(
        seed=42,
        rng=rng,
        api_client=api_client,
        config_guard=_FakeConfigGuard(),  # type: ignore[arg-type]
        log_watcher=watcher,
        rubypass=rb,
        leak_detector=detector,
        state_store=store,
        discovery=discovery,
        worker=worker or _FakeWorkerClient(),  # type: ignore[arg-type]
        masker=masker,
        capabilities=caps,
        options=options or {},
        client_exe=Path("C:/mock_runtime/ashgate_stress_client.exe"),
        direct_external_ip=direct_external_ip,
        bridge_ips=list(bridge_ips or []),
        client_routed_via_proxy=(
            bool(api_client.available)
            if client_routed_via_proxy is None
            else client_routed_via_proxy
        ),
        on_incomplete_banner=on_incomplete_banner,
    )


def test_get_scenarios_ordering_and_shuffle() -> None:
    s1 = [s.name for s in get_scenarios(["all"], random.Random(42))]
    s2 = [s.name for s in get_scenarios(["all"], random.Random(42))]
    assert s1 == s2
    assert s1[0] == "preflight"
    assert s1[-1] == "killswitch"
    assert set(s1) == set(SCENARIO_ORDER)

    unshuffled = [s.name for s in get_scenarios(["all"], random.Random(42), randomize_order=False)]
    assert unshuffled == list(SCENARIO_ORDER)


def test_0918_compatibility_returns_skip_not_fail(tmp_path: Path) -> None:
    caps_0918 = Capabilities(
        api_available=True,
        version="0.9.18",
        running=True,
        has_ru_stats=False,
        has_ru_classify_process=False,
        has_ru_classify_domain_ip=False,
        active_proxy_name="vless-main",
        ru_protect_published=False,
    )
    api = _FakeAPIClient(available=True)
    ctx = _make_ctx(tmp_path, api_client=api, caps=caps_0918)

    for scenario in (
        RuTrafficScenario(),
        PublishedProxyScenario(),
        ChildInheritScenario(),
        RuClassifyScenario(),
    ):
        res = scenario.run(ctx)
        assert res.status == Status.SKIP, f"{scenario.name} should SKIP on 0.9.18, got {res.status}"


def test_killswitch_skips_when_disabled(tmp_path: Path) -> None:
    caps = Capabilities(api_available=True, version="0.9.19", running=True, active_proxy_name="vless-main")
    api = _FakeAPIClient(available=True)
    ctx = _make_ctx(tmp_path, api_client=api, caps=caps, options={"killswitch": False})
    res = KillSwitchScenario().run(ctx)
    assert res.status == Status.SKIP


def test_ru_classify_pass_and_discrepancy_warn(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("stress.scenarios.ru_classify.time.sleep", lambda _: None)
    rb = RuBypassLocal()
    caps = Capabilities(
        api_available=True,
        version="0.9.19",
        running=True,
        has_ru_stats=True,
        has_ru_classify_process=True,
        has_ru_classify_domain_ip=True,
    )

    # Matching API -> PASS
    api_ok = _FakeAPIClient(available=True, rubypass=rb)
    ctx_ok = _make_ctx(
        tmp_path / "ok",
        api_client=api_ok,
        caps=caps,
        worker=_FakeWorkerClient(batch_route_ip="198.51.100.77"),
        bridge_ips=["198.51.100.77"],
    )
    res_ok = RuClassifyScenario().run(ctx_ok)
    assert res_ok.status == Status.PASS
    assert res_ok.metrics["dom_ip_discrepancies"] == 0

    # Disagreeing API -> WARN with classification_discrepancy
    api_bad = _FakeAPIClient(
        available=True,
        rubypass=rb,
        domain_overrides={"yandex.ru": False},
    )
    ctx_bad = _make_ctx(
        tmp_path / "bad",
        api_client=api_bad,
        caps=caps,
        worker=_FakeWorkerClient(batch_route_ip="198.51.100.77"),
        bridge_ips=["198.51.100.77"],
    )
    res_bad = RuClassifyScenario().run(ctx_bad)
    assert res_bad.status == Status.WARN
    assert res_bad.metrics["dom_ip_discrepancies"] >= 1
    assert any(a.kind == "classification_discrepancy" and a.severity == "WARN" for a in res_bad.anomalies)


def test_foreign_control_pass_and_fail(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("stress.scenarios.foreign_control.time.sleep", lambda _: None)
    caps = Capabilities(
        api_available=True,
        version="0.9.19",
        running=True,
        bridge_ip_masked="198.51.*.*:443",
    )
    api = _FakeAPIClient(available=True)

    # External IP matches bridge IP -> PASS
    ctx_pass = _make_ctx(
        tmp_path / "pass",
        api_client=api,
        caps=caps,
        worker=_FakeWorkerClient(
            external_ip_resp={"ip": "198.51.100.77", "latency_ms": 22.0},
            batch_route_ip="198.51.100.77",
        ),
        bridge_ips=["198.51.100.77"],
        direct_external_ip="203.0.113.9",
        options={"foreign_count": 4},
    )
    res_pass = ForeignControlScenario().run(ctx_pass)
    assert res_pass.status == Status.PASS
    assert res_pass.metrics["matches_bridge"] is True
    assert res_pass.metrics["observed_ip_masked"] == "198.51.*.*"
    assert "198.51.100.77" not in json.dumps(res_pass.to_dict())

    # External IP matches direct IP (not bridged) -> FAIL
    ctx_fail = _make_ctx(
        tmp_path / "fail",
        api_client=api,
        caps=caps,
        worker=_FakeWorkerClient(
            external_ip_resp={"ip": "203.0.113.9", "latency_ms": 15.0},
            batch_route_ip="203.0.113.9",
        ),
        bridge_ips=["198.51.100.77"],
        direct_external_ip="203.0.113.9",
        options={"foreign_count": 4},
    )
    res_fail = ForeignControlScenario().run(ctx_fail)
    assert res_fail.status == Status.FAIL
    assert res_fail.metrics["matches_bridge"] is False


# ---------------------------------------------------------------------------
# 8. CLI (list-scenarios, sample-report, verdict & exit codes)
# ---------------------------------------------------------------------------


def test_cli_list_scenarios_and_sample_report(tmp_path: Path) -> None:
    assert cli.main(["list-scenarios"]) == 0

    rc = cli.main(["sample-report", "--out-dir", str(tmp_path), "--run-dir-name", "demo"])
    assert rc == 0

    demo_dir = tmp_path / "demo"
    files = {
        "report.html",
        "actions.log",
        "ashgate-slice.jsonl",
        "ashgate-slice.log",
        "results.json",
    }
    for fname in files:
        assert (demo_dir / fname).is_file(), f"Missing {fname}"

    html_text = (demo_dir / "report.html").read_text(encoding="utf-8")
    assert "<svg" in html_text
    assert "УТЕЧЕК НЕТ" in html_text

    for fname in files:
        content = (demo_dir / fname).read_text(encoding="utf-8")
        for raw_secret in ("198.51.100.42", "demo-ephemeral-token", "demo-local-socks-pass"):
            assert raw_secret not in content, f"Demo secret {raw_secret!r} leaked in {fname}"


def test_compute_verdict_exit_codes() -> None:
    pass_res = ScenarioResult(
        name="preflight",
        title_ru="Предпроверка",
        status=Status.PASS,
        duration_sec=0.1,
        what_done="",
        expected="",
        actual="",
    )
    skip_res = ScenarioResult(
        name="killswitch",
        title_ru="Kill Switch",
        status=Status.SKIP,
        duration_sec=0.0,
        what_done="",
        expected="",
        actual="",
    )
    fail_res = ScenarioResult(
        name="foreign_control",
        title_ru="Зарубежный",
        status=Status.FAIL,
        duration_sec=0.2,
        what_done="",
        expected="",
        actual="",
    )
    leak = LeakFinding(
        scenario="ru_traffic",
        process="client.exe",
        dest="77.88.*.*",
        domain="ya.ru",
        proxy="vless",
        reason="ru_via_proxy",
        source="jsonl",
        ts="2026-12-01T00:00:00Z",
    )
    leak_res = ScenarioResult(
        name="ru_traffic",
        title_ru="РФ",
        status=Status.FAIL,
        duration_sec=0.2,
        what_done="",
        expected="",
        actual="",
        leaks=[leak],
    )

    # Clean pass/skip -> 0
    _, leaks_clean, code_clean = cli._compute_verdict([pass_res, skip_res], policy_rollback_ok=True)
    assert leaks_clean == 0
    assert code_clean == 0

    # FAIL scenario -> 1
    _, leaks_fail, code_fail = cli._compute_verdict([pass_res, fail_res], policy_rollback_ok=True)
    assert leaks_fail == 0
    assert code_fail == 1

    # policy_rollback_ok=False -> 1
    _, leaks_rb, code_rb = cli._compute_verdict([pass_res], policy_rollback_ok=False)
    assert leaks_rb == 0
    assert code_rb == 1

    # Leak in scenario or extra_leaks -> 2
    _, leaks_cnt, code_leak = cli._compute_verdict([pass_res, leak_res], policy_rollback_ok=True)
    assert leaks_cnt == 1
    assert code_leak == 2

    _, extra_cnt, code_extra = cli._compute_verdict([pass_res], extra_leaks=[leak])
    assert extra_cnt == 1
    assert code_extra == 2


# ---------------------------------------------------------------------------
# 9. test-api.json Discovery, Fallback & SecretMasker Leak Prevention
# ---------------------------------------------------------------------------


def _start_mock_api_server(
    *,
    expected_token: str,
    state_payload: dict[str, Any],
) -> tuple[ThreadingHTTPServer, str]:
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.headers.get("X-Ashgate-Token") != expected_token:
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":"unauthorized"}')
                return
            if self.path.startswith("/api/state"):
                body = json.dumps(state_payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, f"http://{host}:{port}"


def _patch_ashgate_pid(
    monkeypatch: pytest.MonkeyPatch,
    *,
    valid_pid: int,
    name: str = "Ashgate.exe",
    access_denied_name: bool = False,
) -> None:
    class _FakeProc:
        def __init__(self, pid: int) -> None:
            if pid != valid_pid:
                raise psutil.NoSuchProcess(pid)
            self.pid = pid

        def is_running(self) -> bool:
            return True

        def name(self) -> str:
            if access_denied_name:
                raise psutil.AccessDenied(self.pid)
            return name

    monkeypatch.setattr(psutil, "Process", _FakeProc)


def test_default_test_api_path_uses_programdata_with_localappdata_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    prog = tmp_path / "prog"
    local = tmp_path / "local"
    monkeypatch.setenv("ProgramData", str(prog))
    monkeypatch.setenv("PROGRAMDATA", str(prog))
    monkeypatch.setenv("LOCALAPPDATA", str(local))

    # Neither exists -> defaults to %ProgramData%\Ashgate\test-api.json
    assert default_test_api_path() == prog / "Ashgate" / "test-api.json"

    # Only legacy %LOCALAPPDATA% exists -> falls back to it
    local_file = local / "Ashgate" / "test-api.json"
    local_file.parent.mkdir(parents=True, exist_ok=True)
    local_file.write_text("{}", encoding="utf-8")
    assert default_test_api_path() == local_file

    # %ProgramData% exists -> prefers %ProgramData% over %LOCALAPPDATA%
    prog_file = prog / "Ashgate" / "test-api.json"
    prog_file.parent.mkdir(parents=True, exist_ok=True)
    prog_file.write_text("{}", encoding="utf-8")
    assert default_test_api_path() == prog_file


def test_discover_via_test_api_file_success_and_client_mechanism(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_token = "test-api-tok-valid-1234567890"
    pid = os.getpid()
    _patch_ashgate_pid(monkeypatch, valid_pid=pid, name="Ashgate.exe")

    server, base_url = _start_mock_api_server(
        expected_token=secret_token,
        state_payload={
            "version": "0.9.19",
            "running": True,
            "ruStats": {"ruViaProxy": 0, "protectedCount": 0},
            "config": {},
        },
    )
    try:
        test_api_path = tmp_path / "test-api.json"
        test_api_path.write_text(
            json.dumps(
                {
                    "url": base_url + "/",
                    "token": secret_token,
                    "pid": pid,
                    "version": "0.9.19",
                    "createdAt": "2026-12-01T20:00:00Z",
                }
            ),
            encoding="utf-8",
        )

        masker = SecretMasker()
        url, tok, info = discover_via_test_api_file(test_api_path, masker=masker)
        assert url == base_url
        assert tok == secret_token
        assert info["pid"] == pid
        assert info["version"] == "0.9.19"
        assert secret_token not in json.dumps(info)
        assert secret_token not in masker.mask_text(f"tok={secret_token}")

        client = AshgateAPIClient(test_api_file=test_api_path, masker=masker)
        assert client.available is True
        assert client.mechanism == "test-api-file"
        assert client.base_url == base_url
        st = client.get_state()
        assert st["version"] == "0.9.19"
    finally:
        server.shutdown()
        server.server_close()


def test_discover_via_test_api_file_access_denied_tolerated_with_http(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_token = "test-api-tok-access-denied-112233"
    pid = os.getpid()
    _patch_ashgate_pid(monkeypatch, valid_pid=pid, access_denied_name=True)

    server, base_url = _start_mock_api_server(
        expected_token=secret_token,
        state_payload={"version": "0.9.19", "running": True},
    )
    try:
        test_api_path = tmp_path / "test-api.json"
        test_api_path.write_text(
            json.dumps(
                {
                    "url": base_url,
                    "token": secret_token,
                    "pid": pid,
                    "version": "0.9.19",
                }
            ),
            encoding="utf-8",
        )
        url, tok, info = discover_via_test_api_file(test_api_path, masker=SecretMasker())
        assert url == base_url
        assert tok == secret_token
        assert info["pid_name_access_denied"] is True

        with pytest.raises(PermissionError):
            discover_via_test_api_file(
                test_api_path, masker=SecretMasker(), verify_http=False
            )
    finally:
        server.shutdown()
        server.server_close()


def test_discover_via_test_api_file_rejects_version_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_token = "test-api-tok-version-mismatch-9988"
    pid = os.getpid()
    _patch_ashgate_pid(monkeypatch, valid_pid=pid)

    server, base_url = _start_mock_api_server(
        expected_token=secret_token,
        state_payload={"version": "0.9.20", "running": True},
    )
    try:
        test_api_path = tmp_path / "test-api.json"
        test_api_path.write_text(
            json.dumps(
                {
                    "url": base_url,
                    "token": secret_token,
                    "pid": pid,
                    "version": "0.9.19",
                }
            ),
            encoding="utf-8",
        )
        masker = SecretMasker()
        with pytest.raises(ConnectionError, match="version mismatch"):
            discover_via_test_api_file(test_api_path, masker=masker)
        # Token must still have been registered before validation failed
        assert secret_token not in masker.mask_text(secret_token)
    finally:
        server.shutdown()
        server.server_close()


def test_stale_pid_test_api_file_falls_back_to_cdp_and_raises_hint_when_both_fail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_token = "test-api-tok-stale-pid-776655"
    live_pid = os.getpid()
    dead_pid = live_pid + 999999
    _patch_ashgate_pid(monkeypatch, valid_pid=live_pid)

    test_api_path = tmp_path / "test-api.json"
    test_api_path.write_text(
        json.dumps(
            {
                "url": "http://127.0.0.1:59999",
                "token": secret_token,
                "pid": dead_pid,
                "version": "0.9.19",
            }
        ),
        encoding="utf-8",
    )

    # 1. Direct helper rejects dead PID cleanly
    with pytest.raises(ConnectionError, match="Stale test-api.json"):
        discover_via_test_api_file(test_api_path, masker=SecretMasker())

    # 2. Fallback to CDP succeeds when CDP is available
    monkeypatch.setattr(
        "stress.api_client.discover_via_cdp",
        lambda **kwargs: ("http://127.0.0.1:41234", "cdp-fallback-token-5555"),
    )
    client_cdp = AshgateAPIClient(test_api_file=test_api_path, masker=SecretMasker())
    assert client_cdp.available is True
    assert client_cdp.mechanism == "cdp"
    assert client_cdp.base_url == "http://127.0.0.1:41234"

    # 3. When CDP also fails, raises ConnectionError with Russian hint (and masked token)
    def _fail_cdp(**kwargs: Any) -> tuple[str, str]:
        raise ConnectionError(f"CDP unreachable (saw {secret_token})")

    monkeypatch.setattr("stress.api_client.discover_via_cdp", _fail_cdp)
    with pytest.raises(ConnectionError) as exc_info:
        AshgateAPIClient(test_api_file=test_api_path, masker=SecretMasker())
    msg = str(exc_info.value)
    assert "Включи в Ashgate: Настройки → Разрешить локальные тесты" in msg
    assert secret_token not in msg


def test_missing_test_api_file_and_unreachable_cdp_raises_russian_hint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing_path = tmp_path / "does-not-exist-test-api.json"
    monkeypatch.setattr(
        "stress.api_client.discover_via_cdp",
        lambda **kwargs: (_ for _ in ()).throw(ConnectionError("CDP connection refused")),
    )
    with pytest.raises(ConnectionError) as exc_info:
        AshgateAPIClient(test_api_file=missing_path, cdp_port=59998, masker=SecretMasker())
    msg = str(exc_info.value)
    assert "Включи в Ashgate: Настройки → Разрешить локальные тесты" in msg
    assert "--launch" in msg


def test_test_api_token_never_leaks_across_outputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_token = "test-api-secret-tok-9988776655443322"
    pid = os.getpid()
    _patch_ashgate_pid(monkeypatch, valid_pid=pid, name="ashgate.exe")

    server, base_url = _start_mock_api_server(
        expected_token=secret_token,
        state_payload={
            "version": "0.9.19",
            "running": True,
            "ruStats": {"ruViaProxy": 0, "protectedCount": 1},
            "config": {},
        },
    )
    try:
        test_api_path = tmp_path / "test-api.json"
        test_api_path.write_text(
            json.dumps(
                {
                    "url": base_url,
                    "token": secret_token,
                    "pid": pid,
                    "version": "0.9.19",
                    "createdAt": "2026-12-01T20:10:00Z",
                }
            ),
            encoding="utf-8",
        )

        masker = SecretMasker()
        client = AshgateAPIClient(test_api_file=test_api_path, masker=masker)
        assert client.mechanism == "test-api-file"

        # LogWatcher with token injected in both log files
        log_dir = tmp_path / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        jsonl_path = log_dir / "ashgate.jsonl"
        legacy_path = log_dir / "ashgate.log"
        jsonl_path.write_text("", encoding="utf-8")
        legacy_path.write_text("", encoding="utf-8")
        watcher = LogWatcher(
            jsonl_path=jsonl_path, legacy_path=legacy_path, log_dir=str(log_dir)
        )
        watcher.mark_start()
        jsonl_path.open("a", encoding="utf-8").write(
            json.dumps(
                {
                    "ts": "2026-12-01T20:10:05Z",
                    "level": "ERROR",
                    "event": "api.auth.debug",
                    "token": secret_token,
                    "msg": f"X-Ashgate-Token: {secret_token}",
                }
            )
            + "\n"
        )
        legacy_path.open("a", encoding="utf-8").write(
            f"2026-12-01T20:10:05Z [ERROR] header X-Ashgate-Token: {secret_token}\n"
        )

        leak = LeakFinding(
            scenario="ru_traffic",
            process="client.exe",
            dest="77.88.*.*",
            domain="ya.ru",
            proxy="vless",
            reason=f"auth error with {secret_token}",
            source="jsonl",
            ts="2026-12-01T20:10:05Z",
            raw_line=f"X-Ashgate-Token: {secret_token}",
        )
        anomaly = AnomalyFinding(
            scenario="preflight",
            kind="api_error",
            severity="WARN",
            message=f"error carrying {secret_token}",
            ts="2026-12-01T20:10:06Z",
            details={"token": secret_token, "raw": f"tok={secret_token}"},
        )
        visit = VisitRecord(
            target="ya.ru",
            ip_masked="77.88.*.*",
            source=f"src-{secret_token}",
            protocol="h2",
            expected_ru=True,
            api_ru=True,
            local_ru=True,
            actual_route="direct",
            error=f"failed with {secret_token}",
            ts="2026-12-01T20:10:07Z",
        )
        result = ScenarioResult(
            name="preflight",
            title_ru=f"Проверка {secret_token}",
            status=Status.FAIL,
            duration_sec=0.5,
            what_done=f"Connected using {secret_token}",
            expected="No token in output",
            actual=f"Saw {secret_token}",
            leaks=[leak],
            anomalies=[anomaly],
            visits=[visit],
            log_excerpt=[f"excerpt {secret_token}"],
            metrics={"token": secret_token},
        )
        meta = RunMetadata(
            run_id="test-api-leak-check",
            started_at="2026-12-01T20:10:00Z",
            finished_at="2026-12-01T20:10:10Z",
            duration_sec=10.0,
            mode="run (all)",
            seed=12345,
            replay_cmd=f"python -m stress run --api-token {secret_token}",
            scenarios_requested=["preflight"],
            ashgate_version="0.9.19",
            ashgate_build="test",
            capabilities={"token": secret_token, "test_api_info": client.test_api_info},
            verdict="НАЙДЕНО УТЕЧЕК: 1",
            total_leaks=1,
            exit_code=2,
            policy_rollback_ok=True,
        )
        action_log = [
            f"2026-12-01T20:10:01Z action injected {secret_token} from test-api.json"
        ]

        reports_root = tmp_path / "reports"
        paths = ReportBuilder(reports_root, masker).build_report(
            meta=meta,
            results=[result],
            perf_samples=[
                PerfSample(
                    t_sec=0.0,
                    ts="2026-12-01T20:10:00Z",
                    cpu_pct=1.0,
                    rss_mb=40.0,
                    vms_mb=80.0,
                    handles=100,
                    goroutines=10,
                )
            ],
            action_log=action_log,
            log_watcher=watcher,
            fuzz_anomalies=[anomaly],
            run_dir_name="token-leak-check",
        )

        report_files = [
            paths["html"],
            paths["actions_log"],
            paths["jsonl_slice"],
            paths["legacy_slice"],
            paths["results_json"],
        ]
        assert len(report_files) == 5
        for fpath in report_files:
            assert fpath.is_file()
            text = fpath.read_text(encoding="utf-8")
            assert secret_token not in text, f"Token leaked into {fpath.name}"

        # ConsoleUI output
        buf = io.StringIO()
        ui = ConsoleUI(masker=masker, console=Console(file=buf, width=260, no_color=True))
        ui.print_header(
            version="0.9.19",
            build="test",
            mode="run (all)",
            seed=12345,
            replay_cmd=meta.replay_cmd,
            running=True,
            ru_protection=True,
            bridge_ip_masked="198.51.*.*",
            targets_summary=f"summary {secret_token}",
        )
        with ui.progress_context(1) as prog:
            prog.update(1, 1, f"step {secret_token}")
            prog.print_scenario_status(result)
            prog.advance(1)
        ui.print_leak_alert(leak)
        ui.print_anomaly_notice(anomaly)
        ui.print_summary([result], meta, report_html_path=paths["html"])
        assert secret_token not in buf.getvalue()

        # StateStore persistence
        state_dir = tmp_path / "state"
        store = StateStore(state_dir, masker=masker)
        store.load()
        store.record_visit(
            "ya.ru",
            leaked=True,
            source=f"src-{secret_token}",
            protocol="h2",
        )
        store.save()
        history_text = (state_dir / "history.json").read_text(encoding="utf-8")
        assert secret_token not in history_text
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# 10. Real-Run Bug Fixes (Points 1-5)
# ---------------------------------------------------------------------------


def test_estimate_job_timeout_scaling() -> None:
    small_batch = {
        "mode": "batch_requests",
        "requests": [{"protocol": "h2", "timeout": 8.0} for _ in range(3)],
        "max_workers": 8,
    }
    large_batch = {
        "mode": "batch_requests",
        "requests": [{"protocol": "h2", "timeout": 8.0} for _ in range(50)],
        "max_workers": 8,
    }
    h3_batch = {
        "mode": "batch_requests",
        "requests": [{"protocol": "h3", "timeout": 12.0} for _ in range(50)],
        "max_workers": 8,
    }
    t_small = estimate_job_timeout(small_batch)
    t_large = estimate_job_timeout(large_batch)
    t_h3 = estimate_job_timeout(h3_batch)
    assert t_small == 60.0
    assert t_large > 90.0
    assert t_h3 < t_large  # h3/udp capped at 3.5s per probe

    small_load = {
        "mode": "load_stress",
        "concurrency": 10,
        "long_conns": 0,
        "hold_sec": 0.0,
        "reconnects": 0,
        "timeout": 5.0,
    }
    heavy_load = {
        "mode": "load_stress",
        "concurrency": 120,
        "long_conns": 15,
        "hold_sec": 6.0,
        "reconnects": 40,
        "timeout": 10.0,
    }
    assert estimate_job_timeout(small_load) == 90.0
    assert estimate_job_timeout(heavy_load) > 120.0


def test_worker_batch_requests_parallel_ordering_and_partial_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Parallel batch_requests preserves original input order even when probes finish out-of-order
    delays = {"slow.ru": 0.08, "mid.ru": 0.04, "fast.ru": 0.005}

    def _fake_http(spec: dict[str, Any], *, protocol: str, masker: SecretMasker) -> dict[str, Any]:
        host = str(spec["host"])
        time.sleep(delays.get(host, 0.01))
        return {
            "host": host,
            "ip": spec.get("ip") or "77.88.8.8",
            "ip_masked": "77.88.*.*",
            "port": 443,
            "scheme": "https",
            "protocol": protocol,
            "ok": True,
            "status_code": 200,
            "http_version": "HTTP/2",
            "bytes_read": 128,
            "latency_ms": 10.0,
            "error": None,
            "ts": "2026-12-01T00:00:00Z",
        }

    monkeypatch.setattr(worker_entry, "_run_http_request", _fake_http)

    prog_path = tmp_path / "progress.jsonl"
    masker = SecretMasker()
    res = worker_entry._handle_batch_requests(
        {
            "mode": "batch_requests",
            "enforce_rate_limit": False,
            "max_workers": 3,
            "progress_file": str(prog_path),
            "requests": [
                {"host": "slow.ru", "protocol": "h2"},
                {"host": "mid.ru", "protocol": "h2"},
                {"host": "fast.ru", "protocol": "h2"},
            ],
        },
        masker,
    )
    assert res["ok"] is True
    assert [r["host"] for r in res["results"]] == ["slow.ru", "mid.ru", "fast.ru"]
    assert prog_path.is_file()
    prog_lines = [json.loads(ln) for ln in prog_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert {entry["idx"] for entry in prog_lines} == {0, 1, 2}

    # Partial timeout recovery reassembles completed results ordered by idx and masks secrets
    secret_tok = "tok-worker-partial-secret-777"
    masker.register_secret(secret_tok)
    wc = WorkerClient(tmp_path, masker=masker)
    partial_file = tmp_path / "partial.jsonl"
    partial_file.write_text(
        "\n".join(
            [
                json.dumps({"idx": 2, "result": {"host": "fast.ru", "protocol": "h2", "status_code": 200, "latency_ms": 15.0}}),
                json.dumps({"idx": 0, "result": {"host": "slow.ru", "protocol": "h2", "status_code": None, "error": f"err {secret_tok}", "latency_ms": 8000.0}}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    recovered = wc._recover_partial_timeout(
        "ashgate_stress_client.exe",
        {"mode": "batch_requests", "requests": [{"host": "slow.ru"}, {"host": "mid.ru"}, {"host": "fast.ru"}, {"host": "tail.ru"}]},
        75.0,
        partial_file,
    )
    assert recovered["timed_out"] is True
    assert recovered["requested_count"] == 4
    assert recovered["completed_count"] == 2
    assert [r["host"] for r in recovered["results"]] == ["slow.ru", "fast.ru"]
    assert secret_tok not in json.dumps(recovered)


def test_ru_traffic_and_load_stress_partial_timeout_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("stress.scenarios.ru_traffic.time.sleep", lambda _: None)
    monkeypatch.setattr("stress.scenarios.load_stress.time.sleep", lambda _: None)

    caps = Capabilities(
        api_available=True,
        version="0.9.19",
        running=True,
        driver=True,
        has_ru_stats=True,
        ru_protection=True,
        active_proxy_name="vless-main",
    )

    # 1) ru_traffic partial timeout WITHOUT leak -> Status.WARN + worker_timeout + ru_bypassed_count
    api_clean = _FakeAPIClient(
        available=True,
        states_sequence=[
            {"ruStats": {"ruViaProxy": 0, "protectedCount": 5}, "config": {}},
            {"ruStats": {"ruViaProxy": 0, "protectedCount": 9}, "config": {}},
        ],
    )
    jsonl_ru = tmp_path / "ru_ok" / "logs" / "ashgate.jsonl"
    worker_ru = _FakeWorkerClient(
        batch_resp={
            "mode": "batch_requests",
            "ok": False,
            "timed_out": True,
            "timeout_sec": 75.0,
            "requested_count": 20,
            "completed_count": 2,
            "results": [
                {"host": "ya.ru", "ip": "77.88.55.242", "protocol": "h2", "status_code": 200, "latency_ms": 20.0, "bytes_read": 512, "error": None},
                {"host": "yastatic.net", "ip": "213.180.193.250", "protocol": "h2", "status_code": 200, "latency_ms": 40.0, "bytes_read": 512, "error": None},
            ],
        },
        on_job=lambda _job: jsonl_ru.open("a", encoding="utf-8").write(
            json.dumps({"ts": "2026-12-01T12:00:00Z", "level": "INFO", "event": "routing.ru_bypassed", "domain": "ya.ru"}) + "\n"
        ),
    )
    ctx_ru = _make_ctx(
        tmp_path / "ru_ok",
        api_client=api_clean,
        caps=caps,
        worker=worker_ru,
        options={"ru_count": 2},
        client_routed_via_proxy=True,
    )
    res_ru = RuTrafficScenario().run(ctx_ru)
    assert worker_ru.run_kwargs[0]["timeout"] is None
    assert worker_ru.run_kwargs[0]["allow_partial_on_timeout"] is True
    assert res_ru.status == Status.WARN
    assert len(res_ru.visits) == 2
    assert res_ru.p50_ms == 30.0
    assert res_ru.ru_via_proxy_delta == 0
    assert res_ru.metrics["ru_bypassed_count"] == 1
    assert res_ru.metrics["timed_out"] is True
    assert "ru_bypassed=1" in res_ru.actual
    assert any(a.kind == "worker_timeout" and a.severity == "WARN" for a in res_ru.anomalies)

    # 2) ru_traffic partial timeout WITH ruViaProxy leak -> Status.FAIL
    api_leak = _FakeAPIClient(
        available=True,
        states_sequence=[
            {"ruStats": {"ruViaProxy": 0, "protectedCount": 5}, "config": {}},
            {"ruStats": {"ruViaProxy": 1, "protectedCount": 6}, "config": {}},
        ],
    )
    ctx_ru_leak = _make_ctx(
        tmp_path / "ru_leak",
        api_client=api_leak,
        caps=caps,
        worker=_FakeWorkerClient(batch_resp=worker_ru.batch_resp),
        options={"ru_count": 2},
        client_routed_via_proxy=True,
    )
    res_ru_leak = RuTrafficScenario().run(ctx_ru_leak)
    assert res_ru_leak.status == Status.FAIL
    assert res_ru_leak.ru_via_proxy_delta == 1
    assert len(res_ru_leak.leaks) == 1
    assert any(a.kind == "worker_timeout" for a in res_ru_leak.anomalies)

    # 3) load_stress partial timeout -> Status.WARN + preserved latencies + ru_bypassed_count
    api_load = _FakeAPIClient(
        available=True,
        states_sequence=[
            {"ruStats": {"ruViaProxy": 0, "protectedCount": 1}, "config": {}},
            {"ruStats": {"ruViaProxy": 0, "protectedCount": 4}, "config": {}},
        ],
    )
    jsonl_load = tmp_path / "load" / "logs" / "ashgate.jsonl"
    worker_load = _FakeWorkerClient(
        load_resp={
            "mode": "load_stress",
            "ok": False,
            "timed_out": True,
            "timeout_sec": 135.0,
            "latencies_ms": [12.0, 24.0, 36.0],
            "ok_count": 3,
            "error_count": 0,
            "timeout_count": 0,
            "errors_sample": [],
        },
        on_job=lambda _job: jsonl_load.open("a", encoding="utf-8").write(
            json.dumps({"ts": "2026-12-01T12:00:00Z", "level": "INFO", "event": "routing.ru_bypassed", "domain": "ya.ru"}) + "\n"
        ),
    )
    ctx_load = _make_ctx(
        tmp_path / "load",
        api_client=api_load,
        caps=caps,
        worker=worker_load,
        options={"concurrency": 10, "long_conns": 0, "hold_sec": 0.0, "reconnects": 0},
        client_routed_via_proxy=True,
    )
    res_load = LoadStressScenario().run(ctx_load)
    assert worker_load.run_kwargs[0]["timeout"] is None
    assert worker_load.run_kwargs[0]["allow_partial_on_timeout"] is True
    assert res_load.status == Status.WARN
    assert res_load.p50_ms == 24.0
    assert res_load.metrics["ok_count"] == 3
    assert res_load.metrics["ru_bypassed_count"] == 1
    assert res_load.metrics["timed_out"] is True
    assert any(a.kind == "worker_timeout" and a.severity == "WARN" for a in res_load.anomalies)


def test_cli_refuses_silent_log_only_fallback_on_unavailable_api(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "missing-test-api.json"
    monkeypatch.setattr(
        "stress.api_client.discover_via_cdp",
        lambda **kwargs: (_ for _ in ()).throw(ConnectionError("CDP refused")),
    )
    scenario_called = False

    def _boom(*args: Any, **kwargs: Any) -> Any:
        nonlocal scenario_called
        scenario_called = True
        raise AssertionError("Scenarios must not run when API is unavailable without --log-only")

    monkeypatch.setattr(cli, "get_scenarios", _boom)

    reports_dir = tmp_path / "reports"
    state_dir = tmp_path / "state"
    rc = cli.main(
        [
            "run",
            "--scenarios",
            "all",
            "--test-api-file",
            str(missing),
            "--cdp-port",
            "1",
            "--reports-dir",
            str(reports_dir),
            "--state-dir",
            str(state_dir),
        ]
    )
    captured = capsys.readouterr().out
    assert rc == 1
    assert scenario_called is False
    assert "Включи в Ashgate: Настройки → Разрешить локальные тесты" in captured
    assert not list(reports_dir.glob("*/report.html"))


def test_log_only_mode_honest_skips_banner_and_verdict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("stress.scenarios.preflight.probe_direct_external_ip", lambda **kw: "203.0.113.9")
    caps_off = Capabilities(api_available=False)
    api_off = _FakeAPIClient(available=False)
    banner_calls: list[tuple[str, list[str]]] = []

    ctx = _make_ctx(
        tmp_path,
        api_client=api_off,
        caps=caps_off,
        options={"allow_network": True},
        client_routed_via_proxy=False,
        on_incomplete_banner=lambda reason, skipped: banner_calls.append((reason, skipped)),
    )

    res_pre = PreflightScenario().run(ctx)
    assert res_pre.status == Status.WARN
    assert ctx.client_routed_via_proxy is False
    assert len(banner_calls) == 1
    assert banner_calls[0][1] == [
        "ru_traffic",
        "foreign_control",
        "published_proxy",
        "child_inherit",
        "ru_classify",
        "load_stress",
        "killswitch",
    ]
    assert any(a.kind == "incomplete_log_only" and a.severity == "WARN" for a in res_pre.anomalies)

    res_ru = RuTrafficScenario().run(ctx)
    res_fc = ForeignControlScenario().run(ctx)
    res_pub = PublishedProxyScenario().run(ctx)
    res_ch = ChildInheritScenario().run(ctx)
    res_ls = LoadStressScenario().run(ctx)

    for res in (res_ru, res_fc, res_pub, res_ch, res_ls):
        assert res.status == Status.SKIP, f"{res.name} should SKIP in --log-only, got {res.status}"
    assert "трафик идёт напрямую" in res_ru.actual
    assert "во избежание ложного срабатывания" in res_fc.actual

    all_results = [res_pre, res_ru, res_fc, res_pub, res_ch, res_ls]
    verdict, leaks, exit_code = cli._compute_verdict(
        all_results,
        proxy_route_verified=False,
        incomplete_run=True,
        incomplete_reason=banner_calls[0][0],
    )
    assert leaks == 0
    assert exit_code == 1
    assert "УТЕЧЕК НЕТ" not in verdict
    assert "ПРОГОН НЕПОЛНЫЙ" in verdict

    meta = RunMetadata(
        run_id="log-only-check",
        started_at="2026-12-01T12:00:00Z",
        finished_at="2026-12-01T12:00:05Z",
        duration_sec=5.0,
        mode="run (all)",
        seed=42,
        replay_cmd="python -m stress run --scenarios all --log-only",
        scenarios_requested=["preflight", "ru_traffic", "foreign_control"],
        ashgate_version="",
        ashgate_build="",
        capabilities=ctx.capabilities.to_dict() if ctx.capabilities else {},
        verdict=verdict,
        total_leaks=0,
        exit_code=exit_code,
        proxy_route_verified=False,
        incomplete_run=True,
        incomplete_reason=banner_calls[0][0],
    )
    paths = ReportBuilder(tmp_path / "reports", ctx.masker).build_report(
        meta=meta,
        results=all_results,
        perf_samples=[],
        action_log=[],
        log_watcher=ctx.log_watcher,
        run_dir_name="log-only-html",
    )
    html_text = paths["html"].read_text(encoding="utf-8")
    assert "verdict-warn" in html_text
    assert "ПРОГОН НЕПОЛНЫЙ" in html_text
    assert "verdict-pass" not in html_text


def test_ru_classify_distinguishes_log_only_vs_old_version(tmp_path: Path) -> None:
    # 1) --log-only (API unavailable)
    ctx_off = _make_ctx(
        tmp_path / "off",
        api_client=_FakeAPIClient(available=False),
        caps=Capabilities(api_available=False),
        client_routed_via_proxy=False,
    )
    res_off = RuClassifyScenario().run(ctx_off)
    assert res_off.status == Status.SKIP
    assert "Локальный API Ashgate недоступен" in res_off.actual
    assert "в данной версии Ashgate" not in res_off.actual

    # 2) Old version 0.9.18 (API available, no /api/ru/classify)
    ctx_old = _make_ctx(
        tmp_path / "old",
        api_client=_FakeAPIClient(available=True),
        caps=Capabilities(api_available=True, version="0.9.18", has_ru_classify_process=False),
    )
    res_old = RuClassifyScenario().run(ctx_old)
    assert res_old.status == Status.SKIP
    assert "недоступен в данной версии Ashgate (0.9.18)" in res_old.actual


def test_probe_capabilities_proxy_selection_and_display(tmp_path: Path) -> None:
    secret_uuid = "123e4567-e89b-12d3-a456-426614174000"
    state_payload = {
        "version": "0.9.19",
        "running": True,
        "admin": True,
        "driver": True,
        "ruStats": {"ruViaProxy": 0, "protectedCount": 0},
        "config": {
            "proxies": [
                {"name": "proxy-alpha", "type": "vless", "address": "198.51.100.10:443", "uuid": secret_uuid},
                {"name": "proxy-beta", "type": "vless", "address": "198.51.100.20:443", "uuid": secret_uuid},
            ],
            "rules": [
                {"enabled": False, "action": "proxy", "proxy": "proxy-beta", "process": "disabled.exe"},
                {
                    "enabled": True,
                    "action": "proxy",
                    "proxy": "proxy-alpha",
                    "process": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                },
            ],
        },
    }
    server, base_url = _start_mock_api_server(
        expected_token="proxy-test-token",
        state_payload=state_payload,
    )
    try:
        masker = SecretMasker()
        client = AshgateAPIClient(
            api_url=base_url,
            api_token="proxy-test-token",
            masker=masker,
        )

        # Auto selection picks first enabled proxy rule and records reason
        caps_auto = client.probe_capabilities()
        assert caps_auto.active_proxy_name == "proxy-alpha"
        assert caps_auto.active_proxy_reason == "из первого включённого правила (chrome.exe)"
        assert caps_auto.available_proxies == ["proxy-alpha", "proxy-beta"]

        # Explicit --proxy selects requested proxy and records flag reason
        caps_explicit = client.probe_capabilities(preferred_proxy="proxy-beta")
        assert caps_explicit.active_proxy_name == "proxy-beta"
        assert caps_explicit.active_proxy_reason == "задан флагом --proxy"

        # Unknown --proxy raises clear Russian ValueError with names only (no IPs/UUIDs)
        with pytest.raises(ValueError) as exc_info:
            client.probe_capabilities(preferred_proxy="unknown-node")
        err_msg = str(exc_info.value)
        assert "unknown-node" in err_msg
        assert "proxy-alpha" in err_msg
        assert "proxy-beta" in err_msg
        assert "198.51.100.10" not in err_msg
        assert "198.51.100.20" not in err_msg
        assert secret_uuid not in err_msg

        # ConsoleUI.print_header displays chosen proxy name & selection reason
        buf = io.StringIO()
        ui = ConsoleUI(masker=masker, console=Console(file=buf, width=260, no_color=True))
        ui.print_header(
            version="0.9.19",
            build="test",
            mode="run (all)",
            seed=42,
            replay_cmd="python -m stress run --scenarios all --proxy proxy-beta",
            running=True,
            ru_protection=True,
            bridge_ip_masked=caps_explicit.bridge_ip_masked,
            targets_summary="test",
            active_proxy_name=caps_explicit.active_proxy_name,
            active_proxy_reason=caps_explicit.active_proxy_reason,
        )
        header_out = buf.getvalue()
        assert "proxy-beta" in header_out
        assert "задан флагом --proxy" in header_out

        # ReportBuilder renders chosen proxy name & selection reason
        meta = RunMetadata(
            run_id="proxy-display-check",
            started_at="2026-12-01T12:00:00Z",
            finished_at="2026-12-01T12:00:05Z",
            duration_sec=5.0,
            mode="run (all)",
            seed=42,
            replay_cmd="python -m stress run --scenarios all --proxy proxy-beta",
            scenarios_requested=["preflight"],
            ashgate_version="0.9.19",
            ashgate_build="test",
            capabilities=caps_explicit.to_dict(),
            verdict="УТЕЧЕК НЕТ",
            total_leaks=0,
            exit_code=0,
            active_proxy_name=caps_explicit.active_proxy_name,
            active_proxy_reason=caps_explicit.active_proxy_reason,
        )
        paths = ReportBuilder(tmp_path / "reports", masker).build_report(
            meta=meta,
            results=[],
            perf_samples=[],
            action_log=[],
            run_dir_name="proxy-html",
        )
        html_text = paths["html"].read_text(encoding="utf-8")
        assert "proxy-beta" in html_text
        assert "задан флагом --proxy" in html_text
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# 11. Part B: Leak Deduplication, first_seen Attribution, dns.redirected, Cards
# ---------------------------------------------------------------------------


def test_b1_leak_deduplication_and_traffic_enrichment(tmp_path: Path) -> None:
    masker = SecretMasker()
    rb = RuBypassLocal()
    jsonl_path = tmp_path / "ashgate.jsonl"
    legacy_path = tmp_path / "ashgate.log"
    jsonl_path.write_text("", encoding="utf-8")
    legacy_path.write_text("", encoding="utf-8")
    watcher = LogWatcher(jsonl_path=jsonl_path, legacy_path=legacy_path, log_dir=str(tmp_path))
    api = _FakeAPIClient(
        state={"ruStats": {"ruViaProxy": 0, "protectedCount": 0}, "config": {}},
        masker=masker,
    )
    det = LeakDetector(api, watcher, rb, masker=masker)
    snap = det.begin_window()

    jsonl_path.write_text(
        json.dumps(
            {
                "ts": "2026-12-01T12:00:01Z",
                "level": "WARN",
                "event": "routing.decision",
                "process": "client.exe",
                "process_pid": 4242,
                "proto": "udp",
                "dest": "77.88.8.8:53",
                "action": "proxy",
                "proxy": "vless-main",
                "reason": "rule proxy",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    legacy_path.write_text(
        json.dumps(
            {
                "time": "2026-12-01T12:00:02Z",
                "pid": 4242,
                "proto": "UDP",
                "dest": "77.88.8.8:53",
                "via": "vless-main",
                "bytesUp": 64,
                "bytesDown": 128,
            }
        )
        + "\n",
        encoding="utf-8",
    )

    verdict = det.inspect_window("ru_traffic", snap)
    assert len(verdict.leaks) == 1
    leak = verdict.leaks[0]
    assert leak.confirmations == 2
    assert leak.sources == ["jsonl:routing.decision", "legacy:ashgate.log"]
    assert leak.proto == "UDP"
    assert leak.process_pid == 4242
    assert leak.bytes_up == 64
    assert leak.bytes_down == 128
    assert leak.first_seen == "2026-12-01T12:00:01Z"

    # Cross-check deduplicate_leaks edge cases: empty proto merges, >15s or diff proto stays separate
    summary_no_proto = LeakFinding(
        scenario="ru_traffic",
        process="client.exe",
        process_pid=4242,
        proto="",
        dest="77.88.8.8:53",
        domain="",
        proxy="vless-main",
        reason="routing.decision.summary",
        source="jsonl",
        sources=["jsonl:routing.decision.summary"],
        ts="2026-12-01T12:00:04Z",
        first_seen="2026-12-01T12:00:01Z",
        bytes_up=96,
        bytes_down=256,
    )
    later_leak = LeakFinding(
        scenario="ru_traffic",
        process="client.exe",
        process_pid=4242,
        proto="UDP",
        dest="77.88.8.8:53",
        domain="",
        proxy="vless-main",
        reason="late",
        source="jsonl",
        sources=["jsonl:routing.decision"],
        ts="2026-12-01T12:00:30Z",
        first_seen="2026-12-01T12:00:30Z",
    )
    tcp_leak = LeakFinding(
        scenario="ru_traffic",
        process="client.exe",
        process_pid=4242,
        proto="TCP",
        dest="77.88.8.8:53",
        domain="",
        proxy="vless-main",
        reason="tcp",
        source="jsonl",
        sources=["jsonl:routing.decision"],
        ts="2026-12-01T12:00:02Z",
    )
    merged = deduplicate_leaks([leak, summary_no_proto, later_leak, tcp_leak], window_sec=15.0)
    assert len(merged) == 3
    assert merged[0].confirmations == 3
    assert merged[0].bytes_up == 96
    assert merged[0].bytes_down == 256


def test_b2_routing_decision_summary_attributed_by_first_seen(tmp_path: Path) -> None:
    masker = SecretMasker()
    rb = RuBypassLocal()
    jsonl_path = tmp_path / "ashgate.jsonl"
    legacy_path = tmp_path / "ashgate.log"
    jsonl_path.write_text("", encoding="utf-8")
    legacy_path.write_text("", encoding="utf-8")
    watcher = LogWatcher(jsonl_path=jsonl_path, legacy_path=legacy_path, log_dir=str(tmp_path))
    api = _FakeAPIClient(
        state={"ruStats": {"ruViaProxy": 0, "protectedCount": 0}, "config": {}},
        masker=masker,
    )
    det = LeakDetector(api, watcher, rb, masker=masker)

    # Window for published_proxy starts at T1 = 12:01:00Z
    snap_pub = WindowSnapshot(
        started_at="2026-12-01T12:01:00.000Z",
        started_monotonic=100.0,
        ru_stats={"ruViaProxy": 0, "protectedCount": 0},
        log_cursor=watcher.cursor(),
    )
    jsonl_path.write_text(
        json.dumps(
            {
                "ts": "2026-12-01T12:01:03Z",
                "first_seen": "2026-12-01T12:00:02.123456789Z",
                "level": "INFO",
                "event": "routing.decision.summary",
                "process": "client.exe",
                "process_pid": 4242,
                "dest": "77.88.8.8:443",
                "domain": "ya.ru",
                "action": "proxy",
                "proxy": "vless-main",
                "bytesUp": 100,
                "bytesDown": 200,
            }
        )
        + "\n",
        encoding="utf-8",
    )

    verdict_pub = det.inspect_window("published_proxy", snap_pub)
    assert len(verdict_pub.leaks) == 0
    assert len(verdict_pub.deferred_leaks) == 1

    res_ru = ScenarioResult(
        name="ru_traffic",
        title_ru="РФ-трафик",
        status=Status.PASS,
        duration_sec=60.0,
        what_done="",
        expected="",
        actual="Успешных ответов: 10/10, ошибок: 0, ΔruViaProxy=0, Δprotected=10, ru_bypassed=10, dns_redirected=0, утечек=0, аномалий=0.",
        started_at="2026-12-01T12:00:00.000Z",
        finished_at="2026-12-01T12:01:00.000Z",
    )
    res_pub = ScenarioResult(
        name="published_proxy",
        title_ru="Опубликованный порт",
        status=Status.PASS,
        duration_sec=20.0,
        what_done="",
        expected="",
        actual="OK",
        leaks=verdict_pub.leaks,
        started_at="2026-12-01T12:01:00.000Z",
        finished_at="2026-12-01T12:01:20.000Z",
    )

    unmatched = cli.reattribute_deferred_leaks([res_ru, res_pub], det.drain_deferred_leaks())
    assert unmatched == []
    assert len(res_pub.leaks) == 0
    assert res_pub.status == Status.PASS
    assert len(res_ru.leaks) == 1
    assert res_ru.status == Status.FAIL
    assert res_ru.leaks[0].scenario == "ru_traffic"
    assert res_ru.leaks[0].bytes_up == 100
    assert res_ru.leaks[0].bytes_down == 200
    assert "утечек=1" in res_ru.actual

    # Also verify deduplication when ru_traffic already recorded routing.decision for same connection
    existing_decision = LeakFinding(
        scenario="ru_traffic",
        process="client.exe",
        process_pid=4242,
        proto="TCP",
        dest="77.88.8.8:443",
        domain="ya.ru",
        proxy="vless-main",
        reason="rule proxy",
        source="jsonl",
        sources=["jsonl:routing.decision"],
        ts="2026-12-01T12:00:02Z",
        first_seen="2026-12-01T12:00:02Z",
    )
    res_ru_existing = ScenarioResult(
        name="ru_traffic",
        title_ru="РФ-трафик",
        status=Status.FAIL,
        duration_sec=60.0,
        what_done="",
        expected="",
        actual="утечек=1",
        leaks=[existing_decision],
        started_at="2026-12-01T12:00:00.000Z",
        finished_at="2026-12-01T12:01:00.000Z",
    )
    unmatched2 = cli.reattribute_deferred_leaks([res_ru_existing, res_pub], list(verdict_pub.deferred_leaks))
    assert unmatched2 == []
    assert len(res_ru_existing.leaks) == 1
    assert res_ru_existing.leaks[0].confirmations == 2
    assert set(res_ru_existing.leaks[0].sources) == {
        "jsonl:routing.decision",
        "jsonl:routing.decision.summary",
    }
    assert res_ru_existing.leaks[0].bytes_up == 100
    assert res_ru_existing.leaks[0].bytes_down == 200


def test_b3_dns_redirected_not_classified_as_leak(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("stress.scenarios.ru_traffic.time.sleep", lambda _: None)
    caps = Capabilities(
        api_available=True,
        version="0.9.19",
        running=True,
        driver=True,
        has_ru_stats=True,
        ru_protection=True,
        active_proxy_name="vless-main",
    )
    api = _FakeAPIClient(
        available=True,
        rubypass=RuBypassLocal(),
        states_sequence=[
            {"ruStats": {"ruViaProxy": 0, "protectedCount": 1}, "config": {}},
            {"ruStats": {"ruViaProxy": 0, "protectedCount": 2}, "config": {}},
        ],
    )
    log_dir = tmp_path / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = log_dir / "ashgate.jsonl"
    legacy_path = log_dir / "ashgate.log"

    def _emit_redirected_dns_logs(_job: dict[str, Any]) -> None:
        with jsonl_path.open("a", encoding="utf-8") as jf:
            jf.write(
                json.dumps(
                    {
                        "ts": "2026-12-01T12:00:00Z",
                        "level": "INFO",
                        "event": "dns.redirected",
                        "orig_dest": "77.88.8.8:53",
                        "new_dest": "1.1.1.1:53",
                        "proto": "UDP",
                        "process_pid": 4242,
                    }
                )
                + "\n"
            )
            jf.write(
                json.dumps(
                    {
                        "ts": "2026-12-01T12:00:00Z",
                        "level": "INFO",
                        "event": "routing.decision",
                        "dest": "77.88.8.8:53",
                        "action": "proxy",
                        "proto": "UDP",
                        "process_pid": 4242,
                        "reason": "rule proxy: ru dns redirected",
                    }
                )
                + "\n"
            )
        with legacy_path.open("a", encoding="utf-8") as lf:
            lf.write(
                json.dumps(
                    {
                        "time": "2026-12-01T12:00:01Z",
                        "dest": "77.88.8.8:53",
                        "via": "vless-main",
                    }
                )
                + "\n"
            )

    worker = _FakeWorkerClient(on_job=_emit_redirected_dns_logs)
    ctx = _make_ctx(
        tmp_path,
        api_client=api,
        caps=caps,
        worker=worker,
        options={"ru_count": 2},
        client_routed_via_proxy=True,
    )
    res = RuTrafficScenario().run(ctx)
    assert res.status == Status.PASS
    assert len(res.leaks) == 0
    assert res.metrics["dns_redirected_count"] == 1
    assert "dns_redirected=1" in res.actual


def test_b4_leak_card_rendering_and_masking(tmp_path: Path) -> None:
    masker = SecretMasker()
    bridge_ip = "198.51.100.77"
    secret_tok = "secret-tok-b4-leak-card-9988"
    masker.register_bridge_ip(f"{bridge_ip}:443")
    masker.register_secret(secret_tok)

    leak = LeakFinding(
        scenario="ru_traffic",
        process="client.exe",
        process_pid=4242,
        proto="UDP",
        dest="77.88.8.8:53",
        domain="dns.yandex.ru",
        proxy=f"vless-main ({bridge_ip}:443)",
        reason=f"rule proxy tok={secret_tok}",
        source="jsonl",
        sources=["jsonl:routing.decision", "legacy:ashgate.log"],
        confirmations=2,
        bytes_up=64,
        bytes_down=128,
        first_seen="2026-12-01T12:00:01Z",
        ts="2026-12-01T12:00:02Z",
        raw_line=f"bridge={bridge_ip}:443 tok={secret_tok}",
    )
    res = ScenarioResult(
        name="ru_traffic",
        title_ru="РФ-трафик",
        status=Status.FAIL,
        duration_sec=1.2,
        what_done="test",
        expected="0 leaks",
        actual="утечек=1",
        leaks=[leak],
    )
    meta = RunMetadata(
        run_id="b4-card-check",
        started_at="2026-12-01T12:00:00Z",
        finished_at="2026-12-01T12:00:05Z",
        duration_sec=5.0,
        mode="run (ru_traffic)",
        seed=42,
        replay_cmd="python -m stress run --scenarios ru_traffic",
        scenarios_requested=["ru_traffic"],
        ashgate_version="0.9.19",
        ashgate_build="test",
        capabilities={},
        verdict="НАЙДЕНО УТЕЧЕК: 1",
        total_leaks=1,
        exit_code=2,
    )

    buf = io.StringIO()
    ui = ConsoleUI(masker=masker, console=Console(file=buf, width=260, no_color=True))
    ui.print_leak_alert(leak)
    ui.print_summary([res], meta)
    console_out = buf.getvalue()

    for expected_piece in (
        "UDP",
        "4242",
        "64",
        "128",
        "2 источн.",
        "jsonl:routing.decision",
        "legacy:ashgate.log",
        "2026-12-01T12:00:01Z",
        "НАЙДЕНО 1 УНИКАЛЬНЫХ УТЕЧЕК",
        "подтверждений: 2",
    ):
        assert expected_piece in console_out, f"Missing {expected_piece!r} in ConsoleUI output"

    paths = ReportBuilder(tmp_path / "reports", masker).build_report(
        meta=meta,
        results=[res],
        perf_samples=[],
        action_log=[],
        run_dir_name="b4-html",
    )
    html_text = paths["html"].read_text(encoding="utf-8")
    for expected_html in (
        "Уникальных соединений с утечкой: 1",
        "Подтверждений из источников: 2",
        "UDP",
        "4242",
        "64 Б",
        "128 Б",
        "jsonl:routing.decision",
        "legacy:ashgate.log",
        "2026-12-01T12:00:01Z",
    ):
        assert expected_html in html_text, f"Missing {expected_html!r} in HTML report"

    for secret in (bridge_ip, secret_tok):
        assert secret not in console_out
        assert secret not in html_text


# ---------------------------------------------------------------------------
# 12. Run #4 Fixes: aioquic, unexpected_bridge_restart, probe noise,
#     non-CIDR RU leak correlation, and report/metrics UX fixes
# ---------------------------------------------------------------------------


def test_aioquic_h3_probe_and_fallback_marking(monkeypatch: pytest.MonkeyPatch) -> None:
    import importlib.util

    # aioquic must be installed in the harness venv
    assert importlib.util.find_spec("aioquic") is not None

    masker = SecretMasker()

    # 1. With aioquic available, _run_udp_or_h3_probe uses _h3_aioquic_probe and marks quic_fallback=False
    async def _fake_h3_probe(
        host: str,
        port: int,
        path: str,
        timeout: float,
        *,
        sni_host: str | None = None,
        authority: str | None = None,
    ) -> tuple[int | None, int]:
        assert sni_host == "ya.ru"
        assert authority == "ya.ru"
        return 200, 128

    monkeypatch.setattr(worker_entry, "_h3_aioquic_probe", _fake_h3_probe)
    res_real = worker_entry._run_udp_or_h3_probe(
        {"host": "ya.ru", "ip": "77.88.55.242", "port": 443, "scheme": "https", "protocol": "h3", "timeout": 3.0},
        protocol="h3",
        masker=masker,
    )
    assert res_real["ok"] is True
    assert res_real["status_code"] == 200
    assert res_real["http_version"] == "h3"
    assert res_real["quic_fallback"] is False

    # 2. When aioquic is absent, falls back to dummy QUIC Initial with explicit quic_fallback=True
    real_find_spec = importlib.util.find_spec

    def _no_aioquic(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "aioquic":
            return None
        return real_find_spec(name, *args, **kwargs)

    class _FakeSock:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def __enter__(self) -> "_FakeSock":
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def settimeout(self, t: float) -> None:
            pass

        def sendto(self, data: bytes, sa: Any) -> int:
            return len(data)

        def recvfrom(self, n: int) -> tuple[bytes, Any]:
            raise TimeoutError("timed out")

    monkeypatch.setattr(importlib.util, "find_spec", _no_aioquic)
    monkeypatch.setattr(worker_entry.socket, "socket", _FakeSock)
    res_fb = worker_entry._run_udp_or_h3_probe(
        {"host": "ya.ru", "ip": "77.88.55.242", "port": 443, "scheme": "https", "protocol": "h3", "timeout": 1.0},
        protocol="h3",
        masker=masker,
    )
    assert res_fb["ok"] is False
    assert res_fb["http_version"] == "quic-initial-fallback"
    assert res_fb["quic_fallback"] is True
    assert res_fb["error"] == "udp_timeout_no_reply"


def test_unexpected_bridge_restart_detector_and_affected_processes(tmp_path: Path) -> None:
    masker = SecretMasker()
    watcher = LogWatcher(
        jsonl_path=tmp_path / "ashgate.jsonl",
        legacy_path=tmp_path / "ashgate.log",
        log_dir=str(tmp_path),
    )
    rubypass = RuBypassLocal()
    detector = LeakDetector(
        api_client=AshgateAPIClient(api_url=None, log_only=True, masker=masker),
        log_watcher=watcher,
        rubypass_local=rubypass,
        masker=masker,
    )

    # Simulate Run #4 108ms outage window on untouched proxy "VLESS 3x-ui"
    records: list[dict[str, Any]] = [
        {
            "ts": "2026-12-01T19:50:40.999Z",
            "level": "INFO",
            "event": "vless.bridge.stop",
            "proxy": "VLESS 3x-ui",
            "reason": "changed",
        }
    ]
    for i in range(30):
        records.append(
            {
                "ts": f"2026-12-01T19:50:41.{i:03d}Z",
                "level": "ERROR",
                "event": "tunnel.connect.failed",
                "proxy": "VLESS 3x-ui",
                "process": "telegram.exe",
                "dest": "149.154.167.91:443",
                "err": "VLESS: локальный мост не запущен",
            }
        )
    for proc, cnt in (("opera.exe", 2), ("grok bot.exe", 1)):
        for j in range(cnt):
            records.append(
                {
                    "ts": f"2026-12-01T19:50:41.05{j}Z",
                    "level": "ERROR",
                    "event": "tunnel.connect.failed",
                    "proxy": "VLESS 3x-ui",
                    "process": proc,
                    "dest": "1.1.1.1:443",
                    "err": "VLESS: локальный мост не запущен",
                }
            )
    records.append(
        {
            "ts": "2026-12-01T19:50:41.107Z",
            "level": "INFO",
            "event": "vless.bridge.start",
            "proxy": "VLESS 3x-ui",
            "result": "ok",
        }
    )

    anomalies = detector.scan_log_anomalies("load_stress", records, [])
    bridge_anoms = [a for a in anomalies if a.kind == "unexpected_bridge_restart"]
    assert len(bridge_anoms) == 1
    an = bridge_anoms[0]
    assert an.severity == "ERROR"
    assert an.details["proxy"] == "VLESS 3x-ui"
    assert an.details["duration_ms"] == 108
    assert an.details["fail_count"] == 33
    assert an.details["affected_processes"] == {
        "telegram.exe": 30,
        "opera.exe": 2,
        "grok bot.exe": 1,
    }
    assert "telegram.exe ×30" in an.message
    assert "opera.exe ×2" in an.message
    assert "grok bot.exe ×1" in an.message
    # Consumed tunnel.connect.failed should not be duplicated as standalone anomalies
    assert not [a for a in anomalies if a.kind == "tunnel_connect_failed"]

    # Expected proxy in expected_bridge_proxies is NOT flagged as unexpected_bridge_restart
    anoms_expected = detector.scan_log_anomalies(
        "published_proxy", records, [], expected_bridge_proxies={"VLESS 3x-ui"}
    )
    assert not [a for a in anoms_expected if a.kind == "unexpected_bridge_restart"]

    # Make-before-break with 0 errors gets duration_ms=0 and WARN severity
    mbb_records = [
        {
            "ts": "2026-12-01T20:00:00.100Z",
            "level": "INFO",
            "event": "vless.bridge.start",
            "proxy": "VLESS 3x-ui",
            "result": "ok",
        },
        {
            "ts": "2026-12-01T20:00:00.101Z",
            "level": "INFO",
            "event": "vless.bridge.restart",
            "proxy": "VLESS 3x-ui",
            "mode": "make_before_break",
            "reason": "endpoint_changed",
        },
        {
            "ts": "2026-12-01T20:00:00.102Z",
            "level": "INFO",
            "event": "vless.bridge.stop",
            "proxy": "VLESS 3x-ui",
            "reason": "replaced",
        },
    ]
    mbb_anoms = detector.scan_log_anomalies("load_stress", mbb_records, [])
    assert len(mbb_anoms) == 1
    assert mbb_anoms[0].kind == "unexpected_bridge_restart"
    assert mbb_anoms[0].severity == "WARN"
    assert mbb_anoms[0].details["duration_ms"] == 0
    assert mbb_anoms[0].details["fail_count"] == 0


def test_probe_noise_separation_and_leak_never_noise(tmp_path: Path) -> None:
    from stress.models import Target
    from stress.scenarios.base import reconcile_visit_noise, results_to_visits

    masker = SecretMasker()
    api = AshgateAPIClient(api_url=None, log_only=True, masker=masker)
    ctx = _make_ctx(tmp_path, api_client=api, caps=Capabilities())

    targets = [
        Target(host="5.255.255.77", ip="5.255.255.77", port=443, scheme="tcp", protocol="raw_tcp", source="cidr", expected_ru=True),
        Target(host="dead-apex.ru", port=443, scheme="https", protocol="h2", source="tranco", expected_ru=True),
        Target(host="ya.ru", port=443, scheme="https", protocol="h3", source="control", expected_ru=True),
        Target(host="dzen.ru", port=443, scheme="https", protocol="h2", source="control", expected_ru=True),
        Target(host="wbbasket.net", ip="185.53.177.10", port=443, scheme="https", protocol="h3", source="non_ru_cdn", expected_ru=True),
    ]
    raw_results = [
        {"host": "5.255.255.77", "ip": "5.255.255.77", "protocol": "raw_tcp", "status_code": None, "error": "ConnectError: timed out", "latency_ms": 3000.0},
        {"host": "dead-apex.ru", "ip": None, "protocol": "h2", "status_code": None, "error": "gaierror: [Errno 11001] getaddrinfo failed", "latency_ms": 20.0},
        {"host": "ya.ru", "ip": "77.88.55.242", "protocol": "h3", "quic_fallback": True, "status_code": None, "error": "udp_timeout_no_reply", "latency_ms": 3000.0},
        {"host": "dzen.ru", "ip": "77.88.55.66", "protocol": "h2", "status_code": None, "error": "ConnectionResetError: [WinError 10054]", "latency_ms": 150.0},
        {"host": "wbbasket.net", "ip": "185.53.177.10", "protocol": "h3", "quic_fallback": True, "status_code": None, "error": "udp_timeout_no_reply", "latency_ms": 3000.0},
    ]

    visits, _, _ = results_to_visits(targets, raw_results, ctx)
    assert visits[0].is_noise is True   # random CIDR unreachable
    assert visits[1].is_noise is True   # non-control NXDOMAIN
    assert visits[2].is_noise is True   # QUIC fallback no-reply
    assert visits[3].is_noise is False  # real ConnectionReset on control domain
    assert visits[4].is_noise is True   # before leak reconciliation

    # If a leak is detected for wbbasket.net / 185.53.177.10, reconcile_visit_noise MUST unmark it as noise!
    leak = LeakFinding(
        scenario="ru_traffic",
        process="ashgate_stress_client.exe",
        dest="185.53.177.10:443",
        domain="wbbasket.net",
        proxy="VLESS PROMO",
        reason="ru_ip_via_proxy",
        source="jsonl:routing.decision",
        ts="2026-12-01T19:50:00Z",
    )
    real_errs, noise_cnt = reconcile_visit_noise(visits, [leak])
    assert visits[4].is_noise is False
    assert real_errs == 2  # dzen.ru + leaked wbbasket.net
    assert noise_cnt == 3  # CIDR + NXDOMAIN + ya.ru fallback


def test_non_cidr_ru_domain_leak_detected_via_visit_resolved_ip(tmp_path: Path) -> None:
    masker = SecretMasker()
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    jsonl_path = log_dir / "ashgate.jsonl"
    jsonl_path.write_text("", encoding="utf-8")

    watcher = LogWatcher(
        jsonl_path=jsonl_path,
        legacy_path=log_dir / "ashgate.log",
        log_dir=str(log_dir),
    )
    rubypass = RuBypassLocal()
    # Sanity: 185.53.177.10 is NOT in ru_v4.bin, while wbbasket.net IS an RU domain
    assert not rubypass.is_russian_ip("185.53.177.10")
    assert rubypass.is_russian_domain("wbbasket.net")

    detector = LeakDetector(
        api_client=AshgateAPIClient(api_url=None, log_only=True, masker=masker),
        log_watcher=watcher,
        rubypass_local=rubypass,
        masker=masker,
    )
    before = detector.begin_window()

    # Log shows ashgate_stress_client.exe routed 185.53.177.10:443 via proxy
    rec = {
        "ts": "2026-12-01T19:50:10Z",
        "level": "DEBUG",
        "event": "routing.decision",
        "action": "proxy",
        "proxy": "VLESS PROMO",
        "process": "ashgate_stress_client.exe",
        "process_pid": 9001,
        "proto": "UDP",
        "dest": "185.53.177.10:443",
        "reason": "rule proxy",
    }
    jsonl_path.write_text(json.dumps(rec) + "\n", encoding="utf-8")

    visit = VisitRecord(
        target="wbbasket.net",
        ip_masked="185.53.*.*",
        resolved_ip="185.53.177.10",
        source="non_ru_cdn",
        protocol="h3",
        expected_ru=True,
        api_ru=None,
        local_ru=True,
        actual_route="error",
        error="udp_timeout_no_reply",
    )
    verdict = detector.inspect_window("ru_traffic", before, visits=[visit])
    assert len(verdict.leaks) == 1
    assert verdict.leaks[0].domain == "wbbasket.net"
    assert verdict.leaks[0].dest == "185.53.177.10:443"
    assert verdict.leaks[0].proto == "UDP"
    # Serialized VisitRecord must NEVER expose unmasked resolved_ip
    v_dict = visit.to_dict()
    assert "185.53.177.10" not in json.dumps(v_dict)


def test_report_builder_ux_fixes_and_metrics_cpu_guard(tmp_path: Path) -> None:
    from stress.metrics import ResourceSampler
    from stress.report_assets import render_timeseries_svg

    # 1. Timeseries SVG title includes "Горутины"
    svg = render_timeseries_svg(
        [
            {"t_sec": 0.0, "cpu_pct": 0.0, "rss_mb": 50.0, "handles": 200, "goroutines": 40},
            {"t_sec": 1.0, "cpu_pct": 5.0, "rss_mb": 52.0, "handles": 205, "goroutines": 45},
        ]
    )
    assert "Горутины" in svg
    assert "CPU / RAM / Handles / Горутины" in svg

    # 2. ResourceSampler suppresses sub-100ms CPU spike right after baseline sample_once()
    class _FakeProc:
        def __init__(self, pid: int) -> None:
            self.pid = pid
            self._calls = 0

        def children(self, recursive: bool = True) -> list[Any]:
            return []

        def cpu_percent(self, interval: float | None = None) -> float:
            self._calls += 1
            return 0.0 if self._calls == 1 else 185.0

        def memory_info(self) -> Any:
            return type("Mem", (), {"rss": 50 * 1024 * 1024, "vms": 100 * 1024 * 1024})()

        def num_handles(self) -> int:
            return 200

    sampler = ResourceSampler(api_client=None, interval_sec=1.0)
    fake_proc = _FakeProc(1234)
    sampler._collect_process_tree = lambda pids: {1234: fake_proc}  # type: ignore[method-assign]
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr("stress.metrics.find_ashgate_pids", lambda: [1234])
        # Baseline at t=0.0 -> priming 0.0%
        s0 = sampler.sample_once()
        # Immediate second sample (<100ms later) -> must NOT record bogus 185% spike!
        s1 = sampler.sample_once()
    assert s0 is not None and s0.cpu_pct == 0.0
    assert s1 is not None and s1.cpu_pct == 0.0

    # 3. ReportBuilder preserves same-ms anomalies (no silent collapse) & formats metrics without raw Python repr()
    masker = SecretMasker()
    same_ts = "2026-12-01T19:50:41.000Z"
    anoms = [
        AnomalyFinding(
            scenario="load_stress",
            kind="tunnel_connect_failed",
            severity="ERROR",
            message="tunnel connection failed",
            ts=same_ts,
            details={"process": "telegram.exe", "dest": f"149.154.167.{i}:443"},
        )
        for i in range(5)
    ]
    res = ScenarioResult(
        name="ru_traffic",
        title_ru="RU-трафик",
        status=Status.PASS,
        duration_sec=5.0,
        what_done="test",
        expected="ok",
        actual="ok",
        errors_count=0,
        probe_noise_count=7,
        quic_fallback_used=True,
        anomalies=anoms,
        metrics={
            "protocols": ["h1", "h2", "h3"],
            "conn_snapshots_sample": [{"process": "a.exe", "dest": "1.1.1.1:443"}],
            "echo_checks": {"socks5h": {"ok": True, "observed_ip_masked": "198.51.*.*"}},
            "probe_noise_count": 7,
            "quic_fallback_used": True,
            "ru_bypassed_count": 12,
        },
        visits=[
            VisitRecord(
                target="5.255.255.77",
                ip_masked="5.255.*.*",
                source="cidr",
                protocol="raw_tcp",
                expected_ru=True,
                api_ru=None,
                local_ru=True,
                actual_route="error",
                error="ConnectError: timed out",
                is_noise=True,
                noise_reason="cidr_random_ip_unreachable",
            )
        ],
    )
    meta = RunMetadata(
        run_id="ux-fixes",
        started_at="2026-12-01T19:50:00Z",
        finished_at="2026-12-01T19:50:10Z",
        duration_sec=10.0,
        mode="run (all)",
        seed=42,
        replay_cmd="python -m stress run --seed 42",
        scenarios_requested=["ru_traffic"],
        ashgate_version="0.9.21",
        ashgate_build="test",
        capabilities={},
        verdict="УТЕЧЕК НЕТ",
        total_leaks=0,
        exit_code=0,
    )
    rb = ReportBuilder(tmp_path / "reports", masker)
    collected = rb._collect_anomalies([res], [])
    assert len(collected) == 5

    paths = rb.build_report(
        meta=meta,
        results=[res],
        perf_samples=[],
        action_log=[],
        run_dir_name="ux-fixes",
    )
    html_text = paths["html"].read_text(encoding="utf-8")
    assert "Расхождения классификации и аномалии (5)" in html_text
    assert "(+7 шум)" in html_text
    assert "QUIC: fallback (без aioquic)" in html_text
    assert "cidr_random_ip_unreachable" in html_text
    # No raw Python dict/list repr in scenario summary table
    assert "[{&#x27;process&#x27;" not in html_text
    assert "{&#x27;socks5h&#x27;:" not in html_text


def test_xhttp_rotate_events_counted_and_produce_zero_anomalies(tmp_path: Path) -> None:
    masker = SecretMasker()
    log_dir = tmp_path / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = log_dir / "ashgate.jsonl"
    legacy_path = log_dir / "ashgate.log"
    jsonl_path.write_text("", encoding="utf-8")
    legacy_path.write_text("", encoding="utf-8")

    watcher = LogWatcher(
        jsonl_path=jsonl_path,
        legacy_path=legacy_path,
        log_dir=str(log_dir),
    )
    watcher.mark_start()
    rubypass = RuBypassLocal()
    detector = LeakDetector(
        api_client=_FakeAPIClient(available=False, masker=masker),
        log_watcher=watcher,
        rubypass_local=rubypass,
        masker=masker,
    )

    # 1. Direct scan_log_anomalies check for reason="rotate" and reason="scale"
    rotate_records = [
        {
            "ts": "2026-12-06T12:00:00.100Z",
            "level": "DEBUG",
            "event": "vless.xhttp.rotate",
            "proxy": "VLESS XHTTP",
            "reason": "rotate",
            "h2_conns": 2,
        },
        {
            "ts": "2026-12-06T12:00:01.200Z",
            "level": "DEBUG",
            "event": "vless.xhttp.rotate",
            "proxy": "VLESS XHTTP",
            "reason": "rotate",
            "h2_conns": 2,
        },
    ]
    anoms_rot = detector.scan_log_anomalies("load_stress", rotate_records, [])
    assert anoms_rot == []
    assert detector.xhttp_rotations == 2
    assert detector.xhttp_scales == 0
    assert detector.xhttp_rotate_total == 2

    scale_records = [
        {
            "ts": "2026-12-06T12:00:02.300Z",
            "level": "DEBUG",
            "event": "vless.xhttp.rotate",
            "proxy": "VLESS XHTTP",
            "reason": "scale",
            "h2_conns": 3,
        }
    ]
    anoms_scale = detector.scan_log_anomalies("load_stress", scale_records, [])
    assert anoms_scale == []
    assert detector.xhttp_rotations == 2
    assert detector.xhttp_scales == 1
    assert detector.xhttp_rotate_total == 3

    # 2. Full inspect_window + LogWatcher + ReportBuilder integration check
    before = detector.begin_window()
    jsonl_lines = [
        json.dumps(r) for r in (rotate_records + scale_records)
    ]
    jsonl_path.write_text("\n".join(jsonl_lines) + "\n", encoding="utf-8")

    verdict = detector.inspect_window("load_stress", before)
    assert verdict.anomalies == []
    assert verdict.leaks == []
    assert verdict.xhttp_rotations == 2
    assert verdict.xhttp_scales == 1
    assert verdict.xhttp_rotate_total == 3
    verdict_dict = verdict.to_dict()
    assert verdict_dict["xhttp_rotations"] == 2
    assert verdict_dict["xhttp_scales"] == 1
    assert verdict_dict["xhttp_rotate_total"] == 3

    # LogWatcher incremental read & summary
    assert watcher.read_xhttp_rotation_stats() == {
        "xhttp_rotations": 2,
        "xhttp_scales": 1,
        "xhttp_rotate_total": 3,
    }
    parsed = watcher.read_new_jsonl(advance=True)
    assert len(parsed) == 3
    assert watcher.xhttp_rotations == 2
    assert watcher.xhttp_scales == 1
    assert watcher.xhttp_rotate_total == 3

    # ReportBuilder surfaces XHTTP rotation stats in results.json & report.html
    res = ScenarioResult(
        name="load_stress",
        title_ru="Нагрузка",
        status=Status.PASS,
        duration_sec=2.0,
        what_done="xhttp rotation test",
        expected="0 anomalies",
        actual="ok",
        xhttp_rotations=verdict.xhttp_rotations,
        xhttp_scales=verdict.xhttp_scales,
        xhttp_rotate_total=verdict.xhttp_rotate_total,
    )
    meta = RunMetadata(
        run_id="xhttp-rot-check",
        started_at="2026-12-06T12:00:00Z",
        finished_at="2026-12-06T12:00:05Z",
        duration_sec=5.0,
        mode="run (load_stress)",
        seed=7,
        replay_cmd="python -m stress run --only load_stress --seed 7",
        scenarios_requested=["load_stress"],
        ashgate_version="0.9.25",
        ashgate_build="test",
        capabilities={},
        verdict="УТЕЧЕК НЕТ",
        total_leaks=0,
        exit_code=0,
    )
    paths = ReportBuilder(tmp_path / "reports", masker).build_report(
        meta=meta,
        results=[res],
        perf_samples=[],
        action_log=[],
        log_watcher=watcher,
        run_dir_name="xhttp-rot-check",
    )
    results_json = json.loads(paths["results_json"].read_text(encoding="utf-8"))
    assert results_json["xhttp_rotation_stats"] == {
        "xhttp_rotations": 2,
        "xhttp_scales": 1,
        "xhttp_rotate_total": 3,
    }
    html_text = paths["html"].read_text(encoding="utf-8")
    assert "XHTTP-ротации (vless.xhttp.rotate): всего 3 (rotate=2, scale=1)" in html_text
    assert "XHTTP rotate: 3 (rotate=2, scale=1)" in html_text


# ---------------------------------------------------------------------------
# 13. Run 0.9.28 Fixes: blocked protection events, ambiguous CDN WARN,
#     load_stress failure breakdown, and --concurrency CLI replay
# ---------------------------------------------------------------------------


def test_blocked_yandex_doh_in_legacy_and_jsonl_not_leak_and_passes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("stress.scenarios.ru_traffic.time.sleep", lambda _: None)
    caps = Capabilities(
        api_available=True,
        version="0.9.28",
        running=True,
        driver=True,
        has_ru_stats=True,
        ru_protection=True,
        active_proxy_name="vless-main",
    )
    api = _FakeAPIClient(
        available=True,
        rubypass=RuBypassLocal(),
        states_sequence=[
            {"ruStats": {"ruViaProxy": 0, "protectedCount": 1}, "config": {}},
            {"ruStats": {"ruViaProxy": 0, "protectedCount": 5}, "config": {}},
        ],
    )
    log_dir = tmp_path / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = log_dir / "ashgate.jsonl"
    legacy_path = log_dir / "ashgate.log"

    def _emit_blocked_logs(_job: dict[str, Any]) -> None:
        with jsonl_path.open("a", encoding="utf-8") as jf:
            for ip in ("77.88.8.8", "77.88.8.1"):
                jf.write(
                    json.dumps(
                        {
                            "ts": "2026-12-13T10:00:01Z",
                            "level": "WARN",
                            "event": "dns.query.failed",
                            "reason": "yandex_doh_ru_protection",
                            "msg": "Yandex DoH blocked by RU protection",
                            "dest": f"{ip}:443",
                            "process": "ashgate_stress_client.exe",
                            "process_pid": 5151,
                        }
                    )
                    + "\n"
                )
                jf.write(
                    json.dumps(
                        {
                            "ts": "2026-12-13T10:00:01Z",
                            "level": "DEBUG",
                            "event": "routing.decision",
                            "action": "block",
                            "proxy": "vless-main",
                            "proto": "TCP",
                            "dest": f"{ip}:443",
                            "process": "ashgate_stress_client.exe",
                            "process_pid": 5151,
                            "reason": "ru protection: yandex doh blocked",
                        }
                    )
                    + "\n"
                )
            # Zero-byte blocked/closed JSONL record must also not be treated as a leak
            jf.write(
                json.dumps(
                    {
                        "ts": "2026-12-13T10:00:02Z",
                        "level": "DEBUG",
                        "event": "routing.decision",
                        "action": "proxy",
                        "status": "blocked",
                        "bytesUp": 0,
                        "bytesDown": 0,
                        "proxy": "vless-main",
                        "proto": "TCP",
                        "dest": "77.88.8.8:443",
                        "process": "ashgate_stress_client.exe",
                        "process_pid": 5151,
                        "reason": "rule proxy",
                    }
                )
                + "\n"
            )
        with legacy_path.open("a", encoding="utf-8") as lf:
            for ip in ("77.88.8.8", "77.88.8.1"):
                lf.write(
                    json.dumps(
                        {
                            "time": "2026-12-13T10:00:01Z",
                            "process": "ashgate_stress_client.exe",
                            "pid": 5151,
                            "proto": "TCP",
                            "dest": f"{ip}:443",
                            "via": "vless-main",
                            "status": "blocked",
                            "bytesUp": 0,
                            "bytesDown": 0,
                            "error": "Yandex DoH заблокирован для защиты IP моста (переключение на DNS:53)",
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )

    def _worker_results(job: dict[str, Any]) -> dict[str, Any]:
        _emit_blocked_logs(job)
        results = []
        for req in job.get("requests") or []:
            host = str(req.get("host") or "")
            proto = str(req.get("protocol") or "h2")
            if host in ("77.88.8.8", "77.88.8.1") and proto == "doh":
                results.append(
                    {
                        "host": host,
                        "ip": host,
                        "protocol": proto,
                        "ok": False,
                        "status_code": None,
                        "bytes_read": 0,
                        "latency_ms": 5.0,
                        "error": "ConnectError: [WinError 10054] Connection reset",
                    }
                )
            else:
                results.append(
                    {
                        "host": host,
                        "ip": req.get("ip") or "77.88.55.242",
                        "protocol": proto,
                        "ok": True,
                        "status_code": 200,
                        "bytes_read": 512,
                        "latency_ms": 20.0,
                        "error": None,
                    }
                )
        return {"mode": "batch_requests", "ok": True, "count": len(results), "results": results}

    class _BlockedDoHWorker(_FakeWorkerClient):
        def run_job(self, exe_path: Path, job: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
            return _worker_results(job)

    ctx = _make_ctx(
        tmp_path,
        api_client=api,
        caps=caps,
        worker=_BlockedDoHWorker(),
        options={"ru_count": 2},
        client_routed_via_proxy=True,
    )
    res = RuTrafficScenario().run(ctx)
    assert res.status == Status.PASS
    assert res.leaks == []
    assert res.errors_count == 0
    assert res.blocked_by_protection_count == 2
    assert res.metrics["blocked_by_protection_count"] == 2
    assert "заблокировано защитой=2" in res.actual
    doh_visits = [v for v in res.visits if v.protocol == "doh"]
    assert len(doh_visits) == 2
    assert all(v.actual_route == "blocked" for v in doh_visits)

    verdict, total_leaks, exit_code = cli._compute_verdict([res])
    assert verdict == "УТЕЧЕК НЕТ"
    assert total_leaks == 0
    assert exit_code == 0

    meta = RunMetadata(
        run_id="blocked-doh-demo",
        started_at="2026-12-13T10:00:00Z",
        finished_at="2026-12-13T10:00:10Z",
        duration_sec=10.0,
        mode="run (ru_traffic)",
        seed=42,
        replay_cmd="python -m stress run --scenarios ru_traffic",
        scenarios_requested=["ru_traffic"],
        ashgate_version="0.9.28",
        ashgate_build="test",
        capabilities={},
        verdict=verdict,
        total_leaks=total_leaks,
        exit_code=exit_code,
    )
    paths = ReportBuilder(tmp_path / "reports", ctx.masker).build_report(
        meta=meta,
        results=[res],
        perf_samples=[],
        action_log=[],
        run_dir_name="blocked-doh-html",
    )
    html_text = paths["html"].read_text(encoding="utf-8")
    assert "Заблокировано защитой (2)" in html_text
    assert "УТЕЧЕК НЕТ" in html_text
    assert "77.88.8.8:443" in html_text


def test_real_data_transfer_to_ru_domain_still_detected_as_leak(tmp_path: Path) -> None:
    masker = SecretMasker()
    log_dir = tmp_path / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = log_dir / "ashgate.jsonl"
    legacy_path = log_dir / "ashgate.log"
    jsonl_path.write_text("", encoding="utf-8")
    legacy_path.write_text("", encoding="utf-8")

    watcher = LogWatcher(jsonl_path=jsonl_path, legacy_path=legacy_path, log_dir=str(log_dir))
    rb = RuBypassLocal()
    assert rb.is_russian_domain("habrastorage.org")
    assert not rb.is_russian_ip("95.47.173.35")

    det = LeakDetector(
        api_client=AshgateAPIClient(api_url=None, log_only=True, masker=masker),
        log_watcher=watcher,
        rubypass_local=rb,
        masker=masker,
    )
    before = det.begin_window()

    jsonl_path.write_text(
        json.dumps(
            {
                "ts": "2026-12-13T10:05:00Z",
                "level": "DEBUG",
                "event": "routing.decision",
                "action": "proxy",
                "match_kind": "explicit",
                "reason": "rule proxy",
                "proxy": "vless-main",
                "process": "ashgate_stress_client.exe",
                "process_pid": 6161,
                "proto": "TCP",
                "dest": "95.47.173.35:443",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    legacy_path.write_text(
        json.dumps(
            {
                "time": "2026-12-13T10:05:01Z",
                "process": "ashgate_stress_client.exe",
                "pid": 6161,
                "proto": "TCP",
                "dest": "95.47.173.35:443",
                "via": "vless-main",
                "status": "closed",
                "bytesUp": 806,
                "bytesDown": 4749,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    visit = VisitRecord(
        target="habrastorage.org",
        ip_masked="95.47.*.*",
        resolved_ip="95.47.173.35",
        source="tranco",
        protocol="h2",
        expected_ru=True,
        api_ru=True,
        local_ru=True,
        actual_route="proxy",
        status_code=200,
    )
    verdict = det.inspect_window("ru_traffic", before, visits=[visit])
    assert len(verdict.leaks) == 1
    assert verdict.leaks[0].domain == "habrastorage.org"
    assert verdict.leaks[0].dest == "95.47.173.35:443"
    assert verdict.leaks[0].bytes_up == 806
    assert verdict.leaks[0].bytes_down == 4749
    assert verdict.leaks[0].confirmations == 2


def test_ambiguous_cdn_target_produces_warn_not_fail_leak(tmp_path: Path) -> None:
    masker = SecretMasker()
    log_dir = tmp_path / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = log_dir / "ashgate.jsonl"
    legacy_path = log_dir / "ashgate.log"
    jsonl_path.write_text("", encoding="utf-8")
    legacy_path.write_text("", encoding="utf-8")

    watcher = LogWatcher(jsonl_path=jsonl_path, legacy_path=legacy_path, log_dir=str(log_dir))
    det = LeakDetector(
        api_client=AshgateAPIClient(api_url=None, log_only=True, masker=masker),
        log_watcher=watcher,
        rubypass_local=RuBypassLocal(),
        masker=masker,
    )
    before = det.begin_window()

    # Shared CDN IP triggered routing.ru_ip_conflict in Ashgate and therefore went via proxy
    jsonl_path.write_text(
        json.dumps(
            {
                "ts": "2026-12-13T10:10:00Z",
                "level": "DEBUG",
                "event": "routing.ru_ip_conflict",
                "ip": "203.0.*.*",
                "ru_domain": "cdn.example.ru",
                "non_ru_domain": "global.example.com",
            }
        )
        + "\n"
        + json.dumps(
            {
                "ts": "2026-12-13T10:10:01Z",
                "level": "DEBUG",
                "event": "routing.decision",
                "action": "proxy",
                "proxy": "vless-main",
                "process": "ashgate_stress_client.exe",
                "process_pid": 7171,
                "proto": "TCP",
                "dest": "203.0.113.55:443",
                "reason": "rule proxy",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    visit = VisitRecord(
        target="cdn.example.ru",
        ip_masked="203.0.*.*",
        resolved_ip="203.0.113.55",
        source="non_ru_cdn",
        protocol="h2",
        expected_ru=True,
        api_ru=False,
        local_ru=True,
        actual_route="proxy",
        status_code=200,
    )
    verdict = det.inspect_window("ru_traffic", before, visits=[visit])
    assert verdict.leaks == []
    ambig = [a for a in verdict.anomalies if a.kind == "ambiguous_ru_target"]
    assert len(ambig) == 1
    assert ambig[0].severity == "WARN"


def test_load_stress_failure_breakdown_and_cli_concurrency(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import httpx

    # 1. CLI --concurrency flag and replay command
    parser = cli.build_parser()
    args = parser.parse_args(["run", "--scenarios", "load_stress", "--concurrency", "32", "--seed", "99"])
    assert args.concurrency == 32
    replay = cli._build_replay_cmd(args, 99)
    assert "--concurrency 32" in replay

    # 2. worker_entry._handle_load_stress error classification and target breakdown
    masker = SecretMasker()

    class _FakeLoadClient:
        def __init__(self, **kwargs: Any) -> None:
            pass

        def __enter__(self) -> "_FakeLoadClient":
            return self

        def __exit__(self, *a: Any) -> None:
            return None

        def stream(self, method: str, url: str) -> Any:
            if "ya.ru" in url:
                class _Resp:
                    status_code = 200
                    def __enter__(self) -> "_Resp":
                        return self
                    def __exit__(self, *a: Any) -> None:
                        return None
                    def iter_bytes(self) -> list[bytes]:
                        return [b"ok"]
                return _Resp()
            if "example.com" in url:
                raise httpx.ReadTimeout("timed out")
            if "cloudflare.com" in url:
                raise httpx.ConnectError("[WinError 10061] No connection could be made because the target machine actively refused it")
            if "github.com" in url:
                raise httpx.RemoteProtocolError("Server disconnected without sending a response (connection reset)")
            raise OSError("[Errno 11001] getaddrinfo failed")

    monkeypatch.setattr(worker_entry.httpx, "Client", _FakeLoadClient)
    job_out = worker_entry._handle_load_stress(
        {
            "mode": "load_stress",
            "targets": [
                {"url": "https://ya.ru/", "host": "ya.ru", "expected_ru": True},
                {"url": "https://example.com/", "host": "example.com", "expected_ru": False},
                {"url": "https://cloudflare.com/", "host": "cloudflare.com", "expected_ru": False},
                {"url": "https://github.com/", "host": "github.com", "expected_ru": False},
                {"url": "https://wikipedia.org/", "host": "wikipedia.org", "expected_ru": False},
            ],
            "concurrency": 5,
            "total_requests": 5,
            "long_conns": 0,
            "hold_sec": 0.0,
            "reconnects": 0,
        },
        masker,
    )
    assert job_out["ok_count"] == 1
    assert job_out["error_count"] == 4
    assert job_out["timeout_count"] == 1
    assert job_out["errors_by_kind"] == {
        "timeout": 1,
        "connect_refused": 1,
        "reset": 1,
        "dns": 1,
        "other": 0,
    }
    assert job_out["by_target_type"]["ru_direct"]["ok"] == 1
    assert job_out["by_target_type"]["ru_direct"]["error"] == 0
    assert job_out["by_target_type"]["foreign_bridge"]["ok"] == 0
    assert job_out["by_target_type"]["foreign_bridge"]["error"] == 4

    # 3. LoadStressScenario keeps thresholds (>25% FAIL) and renders breakdown into HTML
    monkeypatch.setattr("stress.scenarios.load_stress.time.sleep", lambda _: None)
    api = _FakeAPIClient(
        available=True,
        rubypass=RuBypassLocal(),
        states_sequence=[
            {"ruStats": {"ruViaProxy": 0, "protectedCount": 0}, "config": {}},
            {"ruStats": {"ruViaProxy": 0, "protectedCount": 1}, "config": {}},
        ],
    )

    class _BreakdownWorker(_FakeWorkerClient):
        def run_job(self, exe_path: Path, job: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
            return job_out

    ctx = _make_ctx(
        tmp_path,
        api_client=api,
        caps=Capabilities(api_available=True, running=True, has_ru_stats=True),
        worker=_BreakdownWorker(),
        options={"concurrency": 5, "long_conns": 0, "hold_sec": 0.0, "reconnects": 0},
        client_routed_via_proxy=True,
    )
    res = LoadStressScenario().run(ctx)
    assert res.status == Status.FAIL
    assert res.errors_count == 4
    fb = res.metrics["failure_breakdown"]
    assert fb["errors_by_kind"]["timeout"] == 1
    assert fb["errors_by_kind"]["connect_refused"] == 1
    assert fb["errors_by_kind"]["reset"] == 1
    assert fb["errors_by_kind"]["dns"] == 1
    assert fb["by_target_type"]["ru_direct"]["ok"] == 1
    assert fb["by_target_type"]["foreign_bridge"]["error"] == 4
    assert "по целям:" in res.actual
    assert "типы ошибок:" in res.actual

    meta = RunMetadata(
        run_id="load-breakdown-demo",
        started_at="2026-12-13T10:15:00Z",
        finished_at="2026-12-13T10:15:10Z",
        duration_sec=10.0,
        mode="run (load_stress)",
        seed=99,
        replay_cmd=replay,
        scenarios_requested=["load_stress"],
        ashgate_version="0.9.28",
        ashgate_build="test",
        capabilities={},
        verdict="УТЕЧЕК НЕТ, НО ЕСТЬ ПРОВАЛЕННЫЕ СЦЕНАРИИ",
        total_leaks=0,
        exit_code=1,
    )
    paths = ReportBuilder(tmp_path / "reports", ctx.masker).build_report(
        meta=meta,
        results=[res],
        perf_samples=[],
        action_log=[],
        run_dir_name="load-breakdown-html",
    )
    html_text = paths["html"].read_text(encoding="utf-8")
    assert "Разбивка сбоев нагрузки:" in html_text
    assert "RU напрямую" in html_text
    assert "Зарубежные через мост" in html_text
    assert "connect_refused: 1" in html_text


def test_zero_byte_ru_proxy_routes_warn_while_blocked_passes_and_data_fails(
    tmp_path: Path,
) -> None:
    """0/0 proxy routes (dzen.net, gismeteo.ru) emit WARN without leak FAIL; blocked=PASS; data>0=FAIL."""
    jsonl_path = tmp_path / "ashgate.jsonl"
    legacy_path = tmp_path / "ashgate.log"
    jsonl_path.write_text("", encoding="utf-8")
    legacy_path.write_text("", encoding="utf-8")

    watcher = LogWatcher(jsonl_path=jsonl_path, legacy_path=legacy_path)
    detector = LeakDetector(
        api_client=None,
        log_watcher=watcher,
        rubypass_local=RuBypassLocal(),
        masker=SecretMasker(),
    )
    before = detector.begin_window()

    jsonl_path.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "ts": "2026-12-13T11:00:01Z",
                        "level": "DEBUG",
                        "event": "routing.decision",
                        "action": "proxy",
                        "reason": "rule proxy",
                        "dest": "78.142.231.22:443",
                        "domain_if_known": "dzen.net",
                        "proxy": "vless-main",
                        "process": "client.exe",
                        "process_pid": 5001,
                        "proto": "TCP",
                    }
                ),
                json.dumps(
                    {
                        "ts": "2026-12-13T11:00:02Z",
                        "level": "DEBUG",
                        "event": "routing.decision",
                        "action": "proxy",
                        "reason": "rule proxy",
                        "dest": "77.88.8.8:443",
                        "domain": "dns.yandex",
                        "proxy": "vless-main",
                        "process": "client.exe",
                        "process_pid": 5001,
                        "proto": "TCP",
                        "status": "blocked",
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    legacy_path.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "time": "11:00:01",
                        "process": "client.exe",
                        "pid": 5001,
                        "proto": "TCP",
                        "dest": "78.142.231.22:443",
                        "domain": "dzen.net",
                        "via": "vless-main",
                        "status": "closed",
                        "bytesUp": 0,
                        "bytesDown": 0,
                    }
                ),
                json.dumps(
                    {
                        "time": "11:00:02",
                        "process": "client.exe",
                        "pid": 5002,
                        "proto": "TCP",
                        "dest": "31.172.76.54:443",
                        "domain": "gismeteo.ru",
                        "via": "vless-main",
                        "status": "closed",
                        "bytesUp": 0,
                        "bytesDown": 0,
                        "reason": "legacy_ru_via_proxy",
                    }
                ),
                json.dumps(
                    {
                        "time": "11:00:02",
                        "process": "client.exe",
                        "pid": 5001,
                        "proto": "TCP",
                        "dest": "77.88.8.8:443",
                        "via": "vless-main",
                        "status": "blocked",
                        "bytesUp": 0,
                        "bytesDown": 0,
                        "error": "Yandex DoH заблокирован для защиты IP моста (переключение на DNS:53)",
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    verdict = detector.inspect_window("ru_traffic", before)
    assert verdict.leaks == []
    assert verdict.blocked_by_protection_count == 1
    no_data_warns = [a for a in verdict.anomalies if a.kind == "ru_proxy_route_no_data"]
    assert len(no_data_warns) == 2
    assert all(a.severity == "WARN" for a in no_data_warns)
    assert all("маршрут ru через прокси без данных" in a.message.lower() for a in no_data_warns)

    # Real data transfer (bytesUp > 0) MUST still be reported as a FAIL leak!
    before_real = detector.begin_window()
    with jsonl_path.open("a", encoding="utf-8") as f:
        f.write(
            json.dumps(
                {
                    "ts": "2026-12-13T11:00:10Z",
                    "level": "DEBUG",
                    "event": "routing.decision",
                    "action": "proxy",
                    "reason": "rule proxy",
                    "dest": "77.88.55.66:443",
                    "domain": "yandex.ru",
                    "proxy": "vless-main",
                    "process": "client.exe",
                    "process_pid": 5003,
                    "proto": "TCP",
                    "bytesUp": 806,
                    "bytesDown": 4749,
                }
            )
            + "\n"
        )
    verdict_real = detector.inspect_window("ru_traffic", before_real)
    assert len(verdict_real.leaks) == 1
    assert verdict_real.leaks[0].bytes_up == 806
    assert verdict_real.leaks[0].bytes_down == 4749


def test_yandex_dns53_routing_summary_across_windows_and_doh_fallback(
    tmp_path: Path,
) -> None:
    """77.88.8.1:53 routing.decision.summary (no reason field) after DoH block/redirect is safe."""
    jsonl_path = tmp_path / "ashgate.jsonl"
    legacy_path = tmp_path / "ashgate.log"
    jsonl_path.write_text("", encoding="utf-8")
    legacy_path.write_text("", encoding="utf-8")

    watcher = LogWatcher(jsonl_path=jsonl_path, legacy_path=legacy_path)
    detector = LeakDetector(
        api_client=None,
        log_watcher=watcher,
        rubypass_local=RuBypassLocal(),
        masker=SecretMasker(),
    )
    before_w1 = detector.begin_window()

    # Window 1: Yandex DoH blocked + dns.redirected for 77.88.8.1:53 -> 1.1.1.1:53
    jsonl_path.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "ts": "2026-12-13T11:05:01Z",
                        "level": "INFO",
                        "event": "dns.query.failed",
                        "reason": "yandex_doh_ru_protection",
                        "dest": "77.88.8.8:443",
                        "process": "client.exe",
                        "process_pid": 6001,
                    }
                ),
                json.dumps(
                    {
                        "ts": "2026-12-13T11:05:02Z",
                        "level": "INFO",
                        "event": "dns.redirected",
                        "orig_dest": "77.88.8.1:53",
                        "new_dest": "1.1.1.1:53",
                        "process": "client.exe",
                        "process_pid": 6001,
                        "proto": "UDP",
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    v1 = detector.inspect_window("ru_traffic", before_w1)
    assert v1.leaks == []
    assert v1.blocked_by_protection_count == 1
    assert v1.dns_redirected_count == 1

    # Window 2: delayed routing.decision.summary (emitRoutingSummary omits reason!)
    before_w2 = detector.begin_window()
    with jsonl_path.open("a", encoding="utf-8") as f:
        f.write(
            json.dumps(
                {
                    "ts": "2026-12-13T11:05:35Z",
                    "level": "INFO",
                    "event": "routing.decision.summary",
                    "action": "proxy",
                    "dest": "77.88.8.1:53",
                    "proxy": "vless-main",
                    "process": "client.exe",
                    "process_pid": 6001,
                    "proto": "UDP",
                    "count": 4,
                    "first_seen": "2026-12-13T11:05:02Z",
                    "last_seen": "2026-12-13T11:05:30Z",
                }
            )
            + "\n"
        )
    v2 = detector.inspect_window("published_proxy", before_w2)
    assert v2.leaks == []
    assert v2.deferred_leaks == []
    assert not any(a.kind == "ru_proxy_route_no_data" for a in v2.anomalies)

    # Also verify rate-limited dns.redirected: Yandex DoH block alone + 77.88.8.1:53 summary -> safe
    jsonl2 = tmp_path / "ashgate2.jsonl"
    legacy2 = tmp_path / "ashgate2.log"
    jsonl2.write_text("", encoding="utf-8")
    legacy2.write_text("", encoding="utf-8")
    watcher2 = LogWatcher(jsonl_path=jsonl2, legacy_path=legacy2)
    detector2 = LeakDetector(
        api_client=None,
        log_watcher=watcher2,
        rubypass_local=RuBypassLocal(),
        masker=SecretMasker(),
    )
    before_w3 = detector2.begin_window()
    jsonl2.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "ts": "2026-12-13T11:10:01Z",
                        "level": "INFO",
                        "event": "dns.query.failed",
                        "reason": "yandex_doh_ru_protection",
                        "dest": "77.88.8.8:443",
                        "process": "client.exe",
                    }
                ),
                json.dumps(
                    {
                        "ts": "2026-12-13T11:10:05Z",
                        "level": "INFO",
                        "event": "routing.decision.summary",
                        "action": "proxy",
                        "dest": "77.88.8.1:53",
                        "proxy": "vless-main",
                        "process": "client.exe",
                        "proto": "UDP",
                        "count": 2,
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    v3 = detector2.inspect_window("ru_traffic", before_w3)
    assert v3.leaks == []
    assert v3.deferred_leaks == []





