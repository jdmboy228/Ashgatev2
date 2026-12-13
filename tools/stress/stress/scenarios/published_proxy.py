from __future__ import annotations

import time
import urllib.parse
from typing import Any

from ..api_client import APIError
from ..config_backup import PublishedPortUnavailableError
from ..fixtures import FOREIGN_IP_ECHO_URLS
from ..metrics import calc_percentiles
from ..models import AnomalyFinding, ScenarioResult, Status, Target, utc_now_iso
from ..sanitizer import mask_ip_partial
from .base import (
    BaseScenario,
    RunContext,
    build_request_spec,
    make_skip_result,
    reconcile_visit_noise,
    results_to_visits,
)


def _build_proxy_url(scheme: str, port: int, user: str, password: str) -> str:
    if user or password:
        u = urllib.parse.quote(user, safe="")
        p = urllib.parse.quote(password, safe="")
        return f"{scheme}://{u}:{p}@127.0.0.1:{port}"
    return f"{scheme}://127.0.0.1:{port}"


class PublishedProxyScenario(BaseScenario):
    """Проверка защиты РФ и проксирования зарубежных адресов через опубликованные SOCKS5 и HTTP порты."""

    name = "published_proxy"
    title_ru = "Опубликованный порт SOCKS5 / HTTP"

    def run(self, ctx: RunContext) -> ScenarioResult:
        started = time.monotonic()
        started_iso = utc_now_iso()
        caps = ctx.capabilities
        if not ctx.api_client.available or (caps is not None and not caps.api_available):
            return make_skip_result(
                self,
                what_done="Проверена доступность API Ashgate.",
                expected="Доступный API для получения/публикации SOCKS5 и HTTP портов.",
                actual="Локальный API Ashgate недоступен (режим --log-only); включите в Ashgate: Настройки → Разрешить локальные тесты",
                started_at=started,
            )
        if caps is not None and not caps.has_ru_stats:
            return make_skip_result(
                self,
                what_done="Проверены возможности версии Ashgate.",
                expected="Поддержка ruProtectPublished (0.9.19+).",
                actual="Нет поддержки ruProtectPublished в данной версии Ashgate",
                started_at=started,
            )
        if caps is not None and not caps.active_proxy_name:
            return make_skip_result(
                self,
                what_done="Проверена конфигурация прокси.",
                expected="Активный VLESS-прокси для публикации порта.",
                actual="Активный прокси не найден в конфигурации Ashgate",
                started_at=started,
            )
        if caps is not None and not caps.ru_protect_published:
            return make_skip_result(
                self,
                what_done="Проверена настройка ruProtectPublished.",
                expected="Включённая защита РФ на опубликованных портах.",
                actual="Опция ruProtectPublished отключена в конфигурации Ashgate",
                started_at=started,
            )

        assert caps is not None
        ctx.log_action(
            f"Проверка опубликованных портов SOCKS5/HTTP для {caps.active_proxy_name}"
        )
        try:
            socks_port, http_port, user, password = ctx.config_guard.ensure_published_socks_port(
                caps.active_proxy_name
            )
        except PublishedPortUnavailableError as exc:
            ctx.log_action(f"Опубликованный порт: SKIP ({exc.hint})")
            return make_skip_result(
                self,
                what_done="Проверены опубликованные порты SOCKS5 и HTTP у активного прокси.",
                expected="Включённые опубликованные порты SOCKS5 и HTTP на 127.0.0.1.",
                actual=exc.hint,
                started_at=started,
                metrics={"skip_reason": exc.reason},
            )
        except APIError as exc:
            if exc.is_forbidden:
                hint = (
                    "Изменение настроек прокси запрещено тестовому токену (HTTP 403 forbidden); "
                    "включите опубликованные порты в Ashgate вручную "
                    "(Прокси → Изменить → Локальный SOCKS5-порт) и повторите прогон."
                )
                ctx.log_action(f"Опубликованный порт: SKIP ({hint})")
                return make_skip_result(
                    self,
                    what_done="Проверена доступность опубликованных портов SOCKS5 и HTTP.",
                    expected="Включённые опубликованные порты SOCKS5 и HTTP на 127.0.0.1.",
                    actual=hint,
                    started_at=started,
                    metrics={"skip_reason": "forbidden", "http_status": exc.status},
                )
            return ScenarioResult(
                name=self.name,
                title_ru=self.title_ru,
                status=Status.FAIL,
                duration_sec=round(max(0.0, time.monotonic() - started), 3),
                what_done="Проверка опубликованных портов SOCKS5 и HTTP.",
                expected="Открытые порты SOCKS5 и HTTP на 127.0.0.1.",
                actual=f"Ошибка API при проверке опубликованного порта: {ctx.masker.mask_text(str(exc))}",
                errors_count=1,
            )
        except Exception as exc:
            return ScenarioResult(
                name=self.name,
                title_ru=self.title_ru,
                status=Status.FAIL,
                duration_sec=round(max(0.0, time.monotonic() - started), 3),
                what_done="Проверка опубликованных портов SOCKS5 и HTTP.",
                expected="Открытые порты SOCKS5 и HTTP на 127.0.0.1.",
                actual=f"Ошибка подготовки опубликованного порта: {ctx.masker.mask_text(str(exc))}",
                errors_count=1,
            )

        socks_url = _build_proxy_url("socks5h", socks_port, user, password)
        ctx.masker.register_secret(socks_url)
        http_url = _build_proxy_url("http", http_port, user, password) if http_port > 0 else ""
        if http_url:
            ctx.masker.register_secret(http_url)

        # Отдельный неперехватываемый процесс, чтобы тестировать именно опубликованный порт.
        pub_exe = ctx.worker.prepare_client_exe("ashgate_pub_client.exe")

        sampled_ru = ctx.rubypass.sample_random_ru_v4(ctx.rng, 1)
        raw_ru_ip = sampled_ru[0] if sampled_ru else "77.88.8.8"
        ru_targets = [
            Target(host="ya.ru", port=443, scheme="https", protocol="h2", source="control", expected_ru=True),
            Target(host="yastatic.net", port=443, scheme="https", protocol="h2", source="non_ru_cdn", expected_ru=True),
            Target(host="userapi.com", port=443, scheme="https", protocol="h1", source="non_ru_cdn", expected_ru=True),
            Target(host=raw_ru_ip, ip=raw_ru_ip, port=443, scheme="tcp", protocol="raw_tcp", source="cidr", expected_ru=True, local_classified_ru=True),
        ]

        proxy_modes: list[tuple[str, str]] = [("socks5h", socks_url)]
        if http_url:
            proxy_modes.append(("http", http_url))

        before = ctx.leak_detector.begin_window()
        all_visits = []
        all_latencies: list[float] = []
        external_ru_ips: list[tuple[str, str]] = []
        echo_checks: dict[str, dict[str, Any]] = {}
        anomalies: list[AnomalyFinding] = []
        timed_out_jobs: list[tuple[float, int, int]] = []

        for label, purl in proxy_modes:
            ctx.log_action(f"Проверка RU-целей и зарубежного IP через опубликованный {label}-порт")
            ext_res = ctx.worker.run_job(
                pub_exe,
                {
                    "mode": "external_ip",
                    "urls": FOREIGN_IP_ECHO_URLS,
                    "proxy_url": purl,
                    "timeout": 12.0,
                },
                timeout=None,
                allow_partial_on_timeout=True,
            )
            obs_ip = str(ext_res.get("ip") or "").strip()
            if isinstance(ext_res.get("latency_ms"), (int, float)):
                all_latencies.append(float(ext_res["latency_ms"]))
            ext_timed_out = bool(ext_res.get("timed_out"))
            if ext_timed_out:
                timed_out_jobs.append(
                    (float(ext_res.get("timeout_sec") or 0.0), 1 if obs_ip else 0, 1)
                )

            matches_bridge = bool(obs_ip and ctx.is_bridge_ip(obs_ip))
            differs_direct = bool(
                obs_ip and ctx.direct_external_ip and obs_ip != ctx.direct_external_ip
            )
            obs_masked = (
                mask_ip_partial(obs_ip, force_mask_private=matches_bridge)
                if obs_ip
                else "не определён"
            )
            echo_checks[label] = {
                "observed_ip_masked": obs_masked,
                "matches_bridge": matches_bridge,
                "differs_from_direct": differs_direct,
                "timed_out": ext_timed_out,
                "ok": bool(
                    obs_ip
                    and (
                        matches_bridge
                        or (not ctx.has_literal_bridge_ips() and differs_direct)
                    )
                ),
                "error": ctx.masker.mask_text(str(ext_res.get("error") or "")),
            }

            reqs = [build_request_spec(t, ctx, proxy_url=purl, timeout=8.0) for t in ru_targets]
            batch_res = ctx.worker.run_job(
                pub_exe,
                {
                    "mode": "batch_requests",
                    "requests": reqs,
                    "max_workers": len(reqs),
                },
                timeout=None,
                allow_partial_on_timeout=True,
            )
            raw_results = list(batch_res.get("results") or [])
            if batch_res.get("timed_out"):
                t_sec = float(batch_res.get("timeout_sec") or 0.0)
                completed = int(
                    batch_res.get("completed_count")
                    if batch_res.get("completed_count") is not None
                    else len(raw_results)
                )
                requested = int(
                    batch_res.get("requested_count")
                    if batch_res.get("requested_count") is not None
                    else len(reqs)
                )
                timed_out_jobs.append((t_sec, completed, requested))

            v_list, ru_ips, lats = results_to_visits(ru_targets, raw_results, ctx)
            all_visits.extend(v_list)
            external_ru_ips.extend(ru_ips)
            all_latencies.extend(lats)

        time.sleep(0.5)
        expected_bridges = {caps.active_proxy_name} if caps.active_proxy_name else None
        verdict = ctx.leak_detector.inspect_window(
            self.name,
            before,
            visits=all_visits,
            external_ru_ips_seen=external_ru_ips,
            expected_bridge_proxies=expected_bridges,
        )
        ctx.emit_leaks(verdict.leaks)
        anomalies.extend(verdict.anomalies)

        for t_sec, completed, requested in timed_out_jobs:
            anomalies.append(
                AnomalyFinding(
                    scenario=self.name,
                    kind="worker_timeout",
                    severity="WARN",
                    message=(
                        f"Воркер превысил таймаут ({t_sec:.0f} с); сохранены частичные результаты "
                        f"({completed}/{requested}), ΔruViaProxy={verdict.ru_via_proxy_delta}, "
                        f"ru_bypassed={verdict.ru_bypassed_count}"
                    ),
                    ts=utc_now_iso(),
                    details={"timeout_sec": t_sec, "completed": completed, "requested": requested},
                )
            )

        echo_failures = [
            lbl
            for lbl, info in echo_checks.items()
            if not info["ok"] and not info.get("timed_out")
        ]
        if echo_failures:
            anomalies.append(
                AnomalyFinding(
                    scenario=self.name,
                    kind="published_proxy_echo_failed",
                    severity="FAIL",
                    message=(
                        "Зарубежный IP через опубликованный порт не подтвердил выход через мост: "
                        + ", ".join(echo_failures)
                    ),
                    ts=utc_now_iso(),
                    details=echo_checks,
                )
            )

        p50, p95, p99 = calc_percentiles(all_latencies)
        err_count, noise_count = reconcile_visit_noise(all_visits, verdict.leaks)
        has_fail_anomaly = any(a.severity == "FAIL" for a in anomalies)

        if verdict.leaks or verdict.ru_via_proxy_delta > 0 or has_fail_anomaly:
            status = Status.FAIL
        elif anomalies:
            status = Status.WARN
        else:
            status = Status.PASS

        what_done = (
            f"Через опубликованные порты SOCKS5 (127.0.0.1:{socks_port})"
            + (f" и HTTP (127.0.0.1:{http_port})" if http_port else "")
            + f" отправлены {len(all_visits)} RU-запросов (.ru, не-.ru CDN, raw IP) и зарубежные IP-эхо."
        )
        expected = (
            "RU-запросы на опубликованных портах блокируются/обходят мост (ΔruViaProxy == 0), "
            "а зарубежные запросы выходят через IP моста."
        )
        echo_summary = ", ".join(
            f"{k}: IP={v['observed_ip_masked']} (мост={'да' if v['matches_bridge'] else 'нет'})"
            for k, v in echo_checks.items()
        )
        actual = (
            f"ΔruViaProxy={verdict.ru_via_proxy_delta}, утечек={len(verdict.leaks)}, "
            f"эхо: [{echo_summary}]."
        )
        ctx.log_action(f"Опубликованный порт: {status.value} ({actual})")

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
            leaks=verdict.leaks,
            anomalies=anomalies,
            visits=all_visits,
            log_excerpt=verdict.log_excerpt,
            metrics={
                "socks_port": socks_port,
                "http_port": http_port,
                "echo_checks": echo_checks,
                "ru_bypassed_count": verdict.ru_bypassed_count,
                "blocked_by_protection_count": verdict.blocked_by_protection_count,
                "blocked_by_protection": verdict.blocked_by_protection,
                "probe_noise_count": noise_count,
                "timed_out": bool(timed_out_jobs),
            },
            started_at=started_iso,
            finished_at=utc_now_iso(),
        )
