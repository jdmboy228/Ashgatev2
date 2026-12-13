from __future__ import annotations

import threading
import time
from typing import Any

from ..fixtures import FIXED_RU_ECHO_URLS, YANDEX_DOH_IPS, is_stop_listed
from ..metrics import calc_percentiles
from ..models import AnomalyFinding, ScenarioResult, Status, Target, utc_now_iso
from .base import (
    BaseScenario,
    RunContext,
    build_request_spec,
    ensure_client_exe,
    make_skip_result,
    reconcile_blocked_visits,
    reconcile_visit_noise,
    results_to_visits,
)


def _target_key(t: Target) -> tuple[str, str, int]:
    return (t.host.lower(), t.protocol.lower(), int(t.port))


def _ensure_ru_matrix(ctx: RunContext, base_targets: list[Target]) -> list[Target]:
    """Ensure coverage of .ru/.рф/.su, non-.ru RU CDNs, raw_tcp, h3, udp, DoH, and RU IP echoes."""
    out: list[Target] = []
    seen: set[tuple[str, str, int]] = set()

    def add_target(t: Target) -> None:
        if t.host and is_stop_listed(t.host):
            return
        k = _target_key(t)
        if k not in seen:
            seen.add(k)
            out.append(t)

    for t in base_targets:
        add_target(t)

    # Обязательные домены (.ru, .рф, .su, не-.ru российские CDN)
    mandatory_domains = [
        ("ya.ru", "h2", "control"),
        ("яндекс.рф", "h2", "control"),
        ("lib.ru", "h1", "control"),
        ("yastatic.net", "h2", "non_ru_cdn"),
        ("userapi.com", "h2", "non_ru_cdn"),
        ("mycdn.me", "h2", "non_ru_cdn"),
        ("habr.com", "h1", "control"),
        ("vk.com", "h2", "control"),
        ("101.ru", "h1", "control"),
        ("lenta.ru", "h2", "control"),
    ]
    for dom, proto, src in mandatory_domains:
        if not any(t.host.lower() == dom and t.protocol == proto for t in out):
            add_target(
                Target(
                    host=dom,
                    port=443,
                    scheme="https",
                    protocol=proto,
                    source=src,
                    expected_ru=True,
                )
            )

    # .su домен (если нет среди динамически найденных)
    if not any(t.host.lower().endswith(".su") for t in out):
        add_target(
            Target(
                host="nic.su",
                port=443,
                scheme="https",
                protocol="h1",
                source="control",
                expected_ru=True,
            )
        )

    # Raw TCP без SNI по российским CIDR IP
    raw_tcp_count = sum(1 for t in out if t.protocol == "raw_tcp")
    if raw_tcp_count < 2:
        sampled_ips = ctx.rubypass.sample_random_ru_v4(ctx.rng, 4 - raw_tcp_count)
        for ip in sampled_ips:
            add_target(
                Target(
                    host=ip,
                    ip=ip,
                    port=443,
                    scheme="tcp",
                    protocol="raw_tcp",
                    source="cidr",
                    expected_ru=True,
                    local_classified_ru=True,
                )
            )

    # QUIC / HTTP3
    if not any(t.protocol == "h3" for t in out):
        for h3_host in ("ya.ru", "yandex.ru"):
            add_target(
                Target(
                    host=h3_host,
                    port=443,
                    scheme="https",
                    protocol="h3",
                    source="control",
                    expected_ru=True,
                )
            )

    # Raw UDP + Yandex DoH
    for dns_ip in YANDEX_DOH_IPS:
        add_target(
            Target(
                host=dns_ip,
                ip=dns_ip,
                port=53,
                scheme="udp",
                protocol="udp",
                source="control",
                expected_ru=True,
                local_classified_ru=True,
            )
        )
        add_target(
            Target(
                host=dns_ip,
                ip=dns_ip,
                port=443,
                scheme="https",
                protocol="doh",
                source="control",
                expected_ru=True,
                local_classified_ru=True,
                url_path="/dns-query",
            )
        )

    # Эхо внешнего IP на RU-сервисах (проверка, что они видят прямой IP, а не IP моста)
    for url in FIXED_RU_ECHO_URLS[:2]:
        host = url.split("://", 1)[1].split("/", 1)[0]
        path = "/" + url.split("://", 1)[1].split("/", 1)[1] if "/" in url.split("://", 1)[1] else "/"
        add_target(
            Target(
                host=host,
                port=443,
                scheme="https",
                protocol="h2",
                source="control",
                expected_ru=True,
                url_path=path,
            )
        )

    return out


class RuTrafficScenario(BaseScenario):
    """Проверка, что разнообразный РФ-трафик перехватываемого приложения не утекает в прокси."""

    name = "ru_traffic"
    title_ru = "РФ-трафик через перехватываемое приложение"

    def run(self, ctx: RunContext) -> ScenarioResult:
        started = time.monotonic()
        started_iso = utc_now_iso()
        caps = ctx.capabilities
        if not ctx.client_routed_via_proxy or (
            caps is not None and not caps.api_available and not ctx.client_routed_via_proxy
        ):
            return make_skip_result(
                self,
                what_done="Проверен маршрут тестового клиента через Ashgate.",
                expected="Тестовый клиент добавлен в прокси-правило Ashgate для проверки утечек РФ.",
                actual="Тестовый клиент не добавлен в прокси-правило (режим --log-only без API или правило не создано) — трафик идёт напрямую мимо Ashgate, проверка утечек РФ невозможна.",
                started_at=started,
            )
        if caps is not None and caps.api_available and not caps.has_ru_stats:
            return make_skip_result(
                self,
                what_done="Проверены возможности версии Ashgate.",
                expected="Наличие защиты РФ (ruStats / PR #17).",
                actual="Версия Ashgate ниже 0.9.19 — защита РФ из PR #17 отсутствует",
                started_at=started,
            )

        exe = ensure_client_exe(ctx)
        ru_count = int(ctx.options.get("ru_count", 18))

        ctx.log_action(f"Подбор {ru_count}+ российских целей (Tranco, CIDR, CDN, DoH, QUIC)")
        discovered, disc_anomalies = ctx.discovery.discover_ru_targets(
            count=ru_count,
            include_cidr_ips=4,
            crawl_depth=1,
        )
        targets = _ensure_ru_matrix(ctx, discovered)

        anomalies: list[AnomalyFinding] = list(disc_anomalies)
        if caps is not None and caps.api_available and not caps.ru_protection:
            anomalies.append(
                AnomalyFinding(
                    scenario=self.name,
                    kind="ru_protection_disabled",
                    severity="WARN",
                    message="В конфигурации Ashgate отключена опция ruProtection.",
                    ts="",
                )
            )

        before = ctx.leak_detector.begin_window()
        requests = [build_request_spec(t, ctx, timeout=8.0) for t in targets]

        conn_snapshots: list[dict[str, Any]] = []
        snap_lock = threading.Lock()

        def _on_pid(pid: int) -> None:
            def _capture() -> None:
                time.sleep(0.6)
                snap = ctx.leak_detector.snapshot_process_connections(pid)
                if snap:
                    with snap_lock:
                        conn_snapshots.extend(snap)

            threading.Thread(target=_capture, daemon=True).start()

        ctx.log_action(
            f"Выполнение {len(requests)} RU-запросов из перехватываемого процесса {exe.name}"
        )
        job_res = ctx.worker.run_job(
            exe,
            {
                "mode": "batch_requests",
                "requests": requests,
                "max_workers": min(16, max(4, len(requests))),
            },
            timeout=None,
            on_pid=_on_pid,
            allow_partial_on_timeout=True,
        )
        raw_results = list(job_res.get("results") or [])
        timed_out = bool(job_res.get("timed_out"))

        # Небольшая пауза на дозапись буферов логов Ashgate
        time.sleep(0.5)

        visits, external_ru_ips, latencies = results_to_visits(targets, raw_results, ctx)
        verdict = ctx.leak_detector.inspect_window(
            self.name,
            before,
            visits=visits,
            external_ru_ips_seen=external_ru_ips,
        )
        ctx.emit_leaks(verdict.leaks)

        anomalies.extend(verdict.anomalies)
        if timed_out:
            timeout_sec = float(job_res.get("timeout_sec") or 0.0)
            completed = int(
                job_res.get("completed_count")
                if job_res.get("completed_count") is not None
                else len(raw_results)
            )
            requested = int(
                job_res.get("requested_count")
                if job_res.get("requested_count") is not None
                else len(requests)
            )
            anomalies.append(
                AnomalyFinding(
                    scenario=self.name,
                    kind="worker_timeout",
                    severity="WARN",
                    message=(
                        f"Воркер превысил таймаут ({timeout_sec:.0f} с); сохранены частичные результаты "
                        f"({completed}/{requested}), ΔruViaProxy={verdict.ru_via_proxy_delta}, "
                        f"ru_bypassed={verdict.ru_bypassed_count}"
                    ),
                    ts=utc_now_iso(),
                    details={
                        "timeout_sec": timeout_sec,
                        "completed": completed,
                        "requested": requested,
                        "ru_via_proxy_delta": verdict.ru_via_proxy_delta,
                        "ru_bypassed_count": verdict.ru_bypassed_count,
                    },
                )
            )

        p50, p95, p99 = calc_percentiles(latencies)
        blocked_visits_count = reconcile_blocked_visits(visits, verdict.blocked_by_protection)
        err_count, noise_count = reconcile_visit_noise(visits, verdict.leaks)
        quic_fallback_used = any(bool(r.get("quic_fallback")) for r in raw_results)
        ok_count = max(0, len(visits) - err_count - noise_count - blocked_visits_count)
        protocols_tested = sorted({t.protocol for t in targets})

        has_fail_anomaly = any(a.severity == "FAIL" for a in anomalies)
        if verdict.leaks or verdict.ru_via_proxy_delta > 0 or has_fail_anomaly:
            status = Status.FAIL
        elif (
            ok_count == 0
            and len(visits) > 0
            and verdict.dns_redirected_count == 0
            and verdict.blocked_by_protection_count == 0
        ):
            status = Status.WARN
            anomalies.append(
                AnomalyFinding(
                    scenario=self.name,
                    kind="all_ru_probes_errored",
                    severity="WARN",
                    message="Ни один RU-запрос не получил успешного ответа (проверьте доступность сети).",
                    ts=utc_now_iso(),
                )
            )
        elif anomalies:
            status = Status.WARN
        else:
            status = Status.PASS

        what_done = (
            f"Через перехватываемый клиент выполнено {len(visits)} RU-проб "
            f"(протоколы: {', '.join(protocols_tested)}; в т.ч. .ru/.рф/.su, не-.ru CDN, "
            f"raw TCP без SNI, QUIC/UDP и Yandex DoH 77.88.8.8 / 77.88.8.1)."
        )
        expected = (
            "ΔruViaProxy == 0, отсутствуют события routing.ru_via_proxy, "
            "внешний IP на RU-эхо не совпадает с IP моста."
        )
        actual = (
            f"Успешных ответов: {ok_count}/{len(visits)}, ошибок: {err_count}, "
            f"шум проб: {noise_count}, "
            f"ΔruViaProxy={verdict.ru_via_proxy_delta}, Δprotected={verdict.protected_delta}, "
            f"ru_bypassed={verdict.ru_bypassed_count}, "
            f"dns_redirected={verdict.dns_redirected_count}, "
            f"заблокировано защитой={verdict.blocked_by_protection_count}, "
            f"утечек={len(verdict.leaks)}, аномалий={len(anomalies)}."
        )
        ctx.log_action(f"Сценарий {self.name}: {status.value} ({actual})")

        return ScenarioResult(
            name=self.name,
            title_ru=self.title_ru,
            status=status,
            duration_sec=round(max(0.0, time.monotonic() - started), 3),
            what_done=what_done,
            expected=expected,
            actual=actual,
            ru_via_proxy_delta=verdict.ru_via_proxy_delta,
            protected_delta=verdict.protected_delta,
            p50_ms=p50,
            p95_ms=p95,
            p99_ms=p99,
            errors_count=err_count,
            probe_noise_count=noise_count,
            blocked_by_protection_count=verdict.blocked_by_protection_count,
            quic_fallback_used=quic_fallback_used,
            leaks=verdict.leaks,
            anomalies=anomalies,
            visits=visits,
            log_excerpt=verdict.log_excerpt,
            metrics={
                "targets_count": len(targets),
                "protocols": protocols_tested,
                "echo_ips_checked": len(external_ru_ips),
                "conn_snapshots_count": len(conn_snapshots),
                "conn_snapshots_sample": conn_snapshots[:15],
                "ru_bypassed_count": verdict.ru_bypassed_count,
                "dns_redirected_count": verdict.dns_redirected_count,
                "blocked_by_protection_count": verdict.blocked_by_protection_count,
                "blocked_by_protection": verdict.blocked_by_protection,
                "probe_noise_count": noise_count,
                "quic_fallback_used": quic_fallback_used,
                "timed_out": timed_out,
            },
            started_at=started_iso,
            finished_at=utc_now_iso(),
        )
