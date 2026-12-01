from __future__ import annotations

import time
from typing import Any

from ..fixtures import (
    FALLBACK_RUNET_DOMAINS,
    FIXED_FOREIGN_CONTROL_DOMAINS,
    FIXED_RU_CONTROL_DOMAINS,
    is_stop_listed,
)
from ..metrics import ResourceSampler, calc_percentiles
from ..models import AnomalyFinding, ScenarioResult, Status, utc_now_iso
from .base import BaseScenario, RunContext, ensure_client_exe, make_skip_result


class LoadStressScenario(BaseScenario):
    """Нагрузочное тестирование: параллельные и долгие соединения, переподключения, память/handles/goroutines."""

    name = "load_stress"
    title_ru = "Нагрузка: параллельные и долгие соединения, ресурсы"

    def run(self, ctx: RunContext) -> ScenarioResult:
        started = time.monotonic()
        started_iso = utc_now_iso()
        if not ctx.client_routed_via_proxy:
            return make_skip_result(
                self,
                what_done="Проверен маршрут тестового клиента через Ashgate.",
                expected="Тестовый клиент добавлен в прокси-правило Ashgate для нагрузочного теста.",
                actual="Тестовый клиент не добавлен в прокси-правило (режим --log-only без API) — нагрузочный тест через Ashgate пропущен.",
                started_at=started,
            )
        exe = ensure_client_exe(ctx)

        base_concurrency = int(ctx.options.get("concurrency", 120))
        if base_concurrency >= 10:
            concurrency = max(10, int(round(base_concurrency * ctx.rng.uniform(0.9, 1.1))))
        else:
            concurrency = max(1, base_concurrency)
        long_conns = int(ctx.options.get("long_conns", 15))
        hold_sec = float(ctx.options.get("hold_sec", 6.0))
        reconnects = int(ctx.options.get("reconnects", 40))

        # Смесь безопасных зарубежных и российских целей
        load_targets: list[dict[str, Any]] = []
        for dom in FIXED_FOREIGN_CONTROL_DOMAINS:
            load_targets.append(
                {
                    "url": f"https://{dom}/",
                    "host": dom,
                    "ip": None,
                    "expected_ru": False,
                    "protocol": "h2",
                }
            )

        ru_pool = [
            d
            for d in (FIXED_RU_CONTROL_DOMAINS + FALLBACK_RUNET_DOMAINS[:10])
            if not is_stop_listed(d) and d.isascii()
        ]
        # Убираем дубликаты, сохраняя порядок
        ru_unique = list(dict.fromkeys(ru_pool))
        ctx.rng.shuffle(ru_unique)
        for dom in ru_unique[:6]:
            load_targets.append(
                {
                    "url": f"https://{dom}/",
                    "host": dom,
                    "ip": None,
                    "expected_ru": True,
                    "protocol": "h2",
                }
            )

        sampler = ResourceSampler(ctx.api_client, interval_sec=1.0)
        baseline_sample = sampler.sample_once()
        sampler.start()

        ctx.log_action(
            f"Запуск нагрузочного теста: concurrency={concurrency}, long_conns={long_conns} "
            f"(hold={hold_sec:.1f}s), reconnects={reconnects}"
        )
        before = ctx.leak_detector.begin_window()
        job_res: dict[str, Any] = {}
        post_sample = None
        try:
            job_res = ctx.worker.run_job(
                exe,
                {
                    "mode": "load_stress",
                    "targets": load_targets,
                    "concurrency": concurrency,
                    "long_conns": long_conns,
                    "hold_sec": hold_sec,
                    "reconnects": reconnects,
                    "timeout": 10.0,
                },
                timeout=None,
                allow_partial_on_timeout=True,
            )
            ctx.log_action("Нагрузка завершена, ожидание cooldown 3 с для замера утечек ресурсов")
            time.sleep(3.0)
            post_sample = sampler.sample_once()
        finally:
            samples = sampler.stop()
            ctx.perf_samples.extend(samples)

        growth = sampler.growth_summary()
        verdict = ctx.leak_detector.inspect_window(self.name, before)
        ctx.emit_leaks(verdict.leaks)

        timed_out = bool(job_res.get("timed_out"))
        latencies = [float(x) for x in (job_res.get("latencies_ms") or []) if isinstance(x, (int, float))]
        ok_count = int(job_res.get("ok_count") or 0)
        error_count = int(job_res.get("error_count") or 0)
        timeout_count = int(job_res.get("timeout_count") or 0)
        total_ops = ok_count + error_count + timeout_count
        fail_ops = error_count + timeout_count
        error_rate = (fail_ops / total_ops) if total_ops > 0 else (0.0 if timed_out else 1.0)
        p50, p95, p99 = calc_percentiles(latencies)

        anomalies: list[AnomalyFinding] = list(verdict.anomalies)
        if timed_out:
            timeout_sec = float(job_res.get("timeout_sec") or 0.0)
            requested_ops = (concurrency * 2) + (long_conns * 2) + reconnects
            anomalies.append(
                AnomalyFinding(
                    scenario=self.name,
                    kind="worker_timeout",
                    severity="WARN",
                    message=(
                        f"Воркер превысил таймаут ({timeout_sec:.0f} с); сохранены частичные результаты "
                        f"({total_ops}/{requested_ops}), ΔruViaProxy={verdict.ru_via_proxy_delta}, "
                        f"ru_bypassed={verdict.ru_bypassed_count}"
                    ),
                    ts=utc_now_iso(),
                    details={
                        "timeout_sec": timeout_sec,
                        "completed": total_ops,
                        "requested": requested_ops,
                        "ru_via_proxy_delta": verdict.ru_via_proxy_delta,
                        "ru_bypassed_count": verdict.ru_bypassed_count,
                    },
                )
            )

        rss_delta_mb = 0.0
        handles_delta = 0
        goroutines_delta = 0
        if baseline_sample is not None and post_sample is not None:
            rss_delta_mb = round(post_sample.rss_mb - baseline_sample.rss_mb, 2)
            handles_delta = int(post_sample.handles - baseline_sample.handles)
            if post_sample.goroutines is not None and baseline_sample.goroutines is not None:
                goroutines_delta = int(post_sample.goroutines - baseline_sample.goroutines)
        elif growth:
            rss_delta_mb = float(growth.get("rss_delta_mb") or 0.0)
            handles_delta = int(growth.get("handles_delta") or 0)
            goroutines_delta = int(growth.get("goroutines_delta") or 0)

        if rss_delta_mb > 150.0 or handles_delta > 500 or goroutines_delta > 200:
            anomalies.append(
                AnomalyFinding(
                    scenario=self.name,
                    kind="resource_growth",
                    severity="WARN",
                    message=(
                        f"Заметный рост ресурсов после cooldown: ΔRSS={rss_delta_mb:+.1f} МБ, "
                        f"Δhandles={handles_delta:+d}, Δgoroutines={goroutines_delta:+d}"
                    ),
                    ts=utc_now_iso(),
                    details={
                        "rss_delta_mb": rss_delta_mb,
                        "handles_delta": handles_delta,
                        "goroutines_delta": goroutines_delta,
                        "growth": growth,
                    },
                )
            )

        critical_kinds = {"runtime_panic", "legacy_panic", "goroutine_stalled"}
        has_critical = (
            bool(verdict.leaks)
            or verdict.ru_via_proxy_delta > 0
            or any(a.severity == "FAIL" or a.kind in critical_kinds for a in anomalies)
        )
        has_perf_warn = any(
            a.kind in ("perf_anomaly", "log_buffer_dropped", "resource_growth") or a.severity in ("WARN", "ERROR")
            for a in anomalies
        )

        if has_critical or (not timed_out and error_rate > 0.25):
            status = Status.FAIL
        elif timed_out or has_perf_warn or error_rate > 0.05:
            status = Status.WARN
        else:
            status = Status.PASS

        what_done = (
            f"Выполнена нагрузка: concurrency={concurrency}, долгих соединений={long_conns} "
            f"(удержание {hold_sec:.1f} с), переподключений={reconnects} по смешанным RU и зарубежным целям; "
            f"собрано {len(samples)} замеров ресурсов."
        )
        expected = (
            "Отсутствуют утечки РФ (ΔruViaProxy == 0), паники и зависания горутин; "
            "ошибки ≤5%, после cooldown нет утечки памяти/дескрипторов."
        )
        actual = (
            f"Операций: ok={ok_count}, err={error_count}, timeout={timeout_count} "
            f"(доля сбоев {error_rate * 100:.1f}%); "
            f"p50/p95/p99={p50}/{p95}/{p99} мс; "
            f"ΔRSS={rss_delta_mb:+.1f} МБ, Δhandles={handles_delta:+d}, Δgoroutines={goroutines_delta:+d}; "
            f"ΔruViaProxy={verdict.ru_via_proxy_delta}, ru_bypassed={verdict.ru_bypassed_count}, "
            f"утечек={len(verdict.leaks)}, аномалий={len(anomalies)}."
        )
        ctx.log_action(f"Нагрузка: {status.value} ({actual})")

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
            errors_count=fail_ops,
            leaks=verdict.leaks,
            anomalies=anomalies,
            log_excerpt=verdict.log_excerpt,
            metrics={
                "concurrency": concurrency,
                "long_conns": long_conns,
                "hold_sec": hold_sec,
                "reconnects": reconnects,
                "ok_count": ok_count,
                "error_count": error_count,
                "timeout_count": timeout_count,
                "error_rate_pct": round(error_rate * 100.0, 2),
                "rss_delta_mb": rss_delta_mb,
                "handles_delta": handles_delta,
                "goroutines_delta": goroutines_delta,
                "growth_summary": growth,
                "ru_bypassed_count": verdict.ru_bypassed_count,
                "timed_out": timed_out,
                "errors_sample": [
                    ctx.masker.mask_text(str(e)) for e in (job_res.get("errors_sample") or [])[:10]
                ],
            },
            started_at=started_iso,
            finished_at=utc_now_iso(),
        )
