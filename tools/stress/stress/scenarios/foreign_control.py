from __future__ import annotations

import time
from typing import Any

from ..fixtures import FOREIGN_IP_ECHO_URLS
from ..metrics import calc_percentiles
from ..models import AnomalyFinding, ScenarioResult, Status, utc_now_iso
from ..sanitizer import mask_ip_partial
from .base import (
    BaseScenario,
    RunContext,
    build_request_spec,
    ensure_client_exe,
    make_skip_result,
    results_to_visits,
)


class ForeignControlScenario(BaseScenario):
    """Контрольная группа: проверка, что зарубежный трафик действительно идёт через мост."""

    name = "foreign_control"
    title_ru = "Контрольная группа: зарубежный трафик через мост"

    def run(self, ctx: RunContext) -> ScenarioResult:
        started = time.monotonic()
        started_iso = utc_now_iso()
        if not ctx.client_routed_via_proxy:
            return make_skip_result(
                self,
                what_done="Проверен маршрут тестового клиента через Ashgate.",
                expected="Тестовый клиент добавлен в прокси-правило Ashgate для проверки выхода через мост.",
                actual="Тестовый клиент не добавлен в прокси-правило (режим --log-only без API или правило не создано) — проверка выхода через мост пропущена во избежание ложного срабатывания.",
                started_at=started,
            )

        exe = ensure_client_exe(ctx)
        foreign_count = int(ctx.options.get("foreign_count", 6))

        ctx.log_action(f"Запуск контрольной группы зарубежного трафика через {exe.name}")
        targets = ctx.discovery.discover_foreign_targets(count=foreign_count)

        before = ctx.leak_detector.begin_window()
        ext_res: dict[str, Any] = ctx.worker.run_job(
            exe,
            {
                "mode": "external_ip",
                "urls": FOREIGN_IP_ECHO_URLS,
                "proxy_url": None,
                "timeout": 10.0,
            },
            timeout=None,
            allow_partial_on_timeout=True,
        )
        observed_ip = str(ext_res.get("ip") or "").strip()

        requests = [build_request_spec(t, ctx, timeout=10.0) for t in targets]
        batch_res = ctx.worker.run_job(
            exe,
            {
                "mode": "batch_requests",
                "requests": requests,
                "max_workers": min(8, max(2, len(requests))),
            },
            timeout=None,
            allow_partial_on_timeout=True,
        )
        raw_results = list(batch_res.get("results") or [])
        time.sleep(0.4)

        visits, _, latencies = results_to_visits(targets, raw_results, ctx, proxy_forced=True)
        if isinstance(ext_res.get("latency_ms"), (int, float)):
            latencies.append(float(ext_res["latency_ms"]))

        verdict = ctx.leak_detector.inspect_window(self.name, before, visits=visits)
        ctx.emit_leaks(verdict.leaks)

        matches_bridge = bool(observed_ip and ctx.is_bridge_ip(observed_ip))
        differs_from_direct = bool(
            observed_ip and ctx.direct_external_ip and observed_ip != ctx.direct_external_ip
        )
        same_as_direct = bool(
            observed_ip and ctx.direct_external_ip and observed_ip == ctx.direct_external_ip
        )

        # Если observed_ip совпадает с мостом — показываем ТОЛЬКО замаскированную форму.
        observed_masked = (
            mask_ip_partial(observed_ip, force_mask_private=matches_bridge)
            if observed_ip
            else "не определён"
        )
        bridge_masked = (
            ctx.capabilities.bridge_ip_masked
            if (ctx.capabilities and ctx.capabilities.bridge_ip_masked)
            else "не задан"
        )

        ok_sites = sum(
            1
            for v in visits
            if v.status_code is not None and 100 <= v.status_code < 600
        )
        err_count = len(visits) - ok_sites
        p50, p95, p99 = calc_percentiles(latencies)
        anomalies: list[AnomalyFinding] = list(verdict.anomalies)

        ext_timed_out = bool(ext_res.get("timed_out"))
        batch_timed_out = bool(batch_res.get("timed_out"))
        any_timed_out = ext_timed_out or batch_timed_out

        if ext_timed_out:
            t_sec = float(ext_res.get("timeout_sec") or 0.0)
            anomalies.append(
                AnomalyFinding(
                    scenario=self.name,
                    kind="worker_timeout",
                    severity="WARN",
                    message=(
                        f"Воркер превысил таймаут ({t_sec:.0f} с); сохранены частичные результаты "
                        f"({1 if observed_ip else 0}/1), ΔruViaProxy={verdict.ru_via_proxy_delta}, "
                        f"ru_bypassed={verdict.ru_bypassed_count}"
                    ),
                    ts=utc_now_iso(),
                    details={"job": "external_ip", "timeout_sec": t_sec},
                )
            )
        if batch_timed_out:
            t_sec = float(batch_res.get("timeout_sec") or 0.0)
            completed = int(
                batch_res.get("completed_count")
                if batch_res.get("completed_count") is not None
                else len(raw_results)
            )
            requested = int(
                batch_res.get("requested_count")
                if batch_res.get("requested_count") is not None
                else len(requests)
            )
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
                    details={"job": "batch_requests", "timeout_sec": t_sec, "completed": completed, "requested": requested},
                )
            )

        has_literal_bridge = ctx.has_literal_bridge_ips()
        routed_via_bridge = matches_bridge or (
            not has_literal_bridge and differs_from_direct
        )

        if any(a.severity == "FAIL" for a in anomalies) or verdict.leaks or verdict.ru_via_proxy_delta > 0:
            status = Status.FAIL
            reason = "Во время контрольной проверки зафиксированы критические ошибки или утечки."
        elif same_as_direct and not matches_bridge:
            status = Status.FAIL
            reason = (
                "Внешний IP зарубежных запросов совпал с прямым IP — трафик пошёл в обход моста!"
            )
        elif observed_ip and has_literal_bridge and not matches_bridge:
            status = Status.FAIL
            reason = (
                f"Внешний IP ({observed_masked}) не совпадает с IP моста ({bridge_masked})."
            )
        elif any_timed_out:
            status = Status.WARN
            reason = "Воркер превысил таймаут, сохранены частичные результаты контрольной группы."
        elif not observed_ip:
            status = Status.FAIL
            reason = "Внешний IP через перехватываемый клиент не определён (эхо-сервисы недоступны)."
        elif not routed_via_bridge and ctx.direct_external_ip is None:
            status = Status.FAIL
            reason = (
                "Не удалось подтвердить выход через мост (прямой IP неизвестен, совпадение с IP моста: нет)."
            )
        elif ok_sites == 0 and len(visits) > 0:
            status = Status.FAIL
            reason = "Ни один зарубежный контрольный сайт не ответил через мост."
        elif anomalies:
            status = Status.WARN
            reason = "Трафик идёт через мост, но в логах найдены предупреждения."
        else:
            status = Status.PASS
            reason = "Зарубежный трафик идёт через мост, контрольные сайты доступны."

        what_done = (
            f"Через перехватываемое приложение {exe.name} проверен внешний IP и "
            f"выполнены запросы к {len(visits)} зарубежным контрольным доменам."
        )
        expected = (
            f"Внешний IP совпадает с мостом ({bridge_masked}) или отличается от прямого IP, "
            "контрольные зарубежные сайты отвечают."
        )
        actual = (
            f"{reason} Внешний IP: {observed_masked}, совпадает с IP моста: "
            f"{'да' if matches_bridge else 'нет'}, "
            f"отличается от прямого IP: {'да' if differs_from_direct else ('нет' if same_as_direct else 'н/д')}, "
            f"сайты ответили: {ok_sites}/{len(visits)}."
        )
        ctx.log_action(f"Контрольная группа: {status.value} ({actual})")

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
            leaks=verdict.leaks,
            anomalies=anomalies,
            visits=visits,
            log_excerpt=verdict.log_excerpt,
            metrics={
                "matches_bridge": matches_bridge,
                "differs_from_direct": differs_from_direct,
                "observed_ip_masked": observed_masked,
                "bridge_ip_masked": bridge_masked,
                "foreign_ok": ok_sites,
                "foreign_total": len(visits),
                "echo_error": ctx.masker.mask_text(str(ext_res.get("error") or "")),
                "ru_bypassed_count": verdict.ru_bypassed_count,
                "timed_out": any_timed_out,
            },
            started_at=started_iso,
            finished_at=utc_now_iso(),
        )
