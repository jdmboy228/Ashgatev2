from __future__ import annotations

import random
import statistics
import time
import urllib.parse
from collections import Counter
from pathlib import Path
from typing import Any, Callable

from .config_backup import PublishedPortUnavailableError
from .fixtures import (
    FALLBACK_RUNET_DOMAINS,
    FIXED_FOREIGN_CONTROL_DOMAINS,
    FIXED_RU_CONTROL_DOMAINS,
    FOREIGN_IP_ECHO_URLS,
    FOREIGN_LOOKALIKE_DOMAINS,
    PROCESS_CLASSIFY_CASES,
    YANDEX_DOH_IPS,
    is_stop_listed,
)
from .metrics import ResourceSampler, calc_percentiles
from .models import (
    AnomalyFinding,
    LeakFinding,
    PerfSample,
    ScenarioResult,
    Status,
    Target,
    utc_now_iso,
)
from .sanitizer import mask_ip_partial
from .scenarios.base import (
    RunContext,
    build_request_spec,
    ensure_client_exe,
    results_to_visits,
)

_RU_PROTOCOLS = ("h1", "h2", "h3", "raw_tcp", "udp", "doh")


def _build_proxy_url(scheme: str, port: int, user: str, password: str) -> str:
    if user or password:
        u = urllib.parse.quote(user, safe="")
        p = urllib.parse.quote(password, safe="")
        return f"{scheme}://{u}:{p}@127.0.0.1:{port}"
    return f"{scheme}://127.0.0.1:{port}"


def _is_monotonic_growth(values: list[float | int], min_delta: float) -> bool:
    if len(values) < 6:
        return False
    tail = values[-6:]
    non_decreasing = all(tail[i] <= tail[i + 1] for i in range(len(tail) - 1))
    strictly_higher = tail[-1] - tail[0] >= min_delta
    return non_decreasing and strictly_higher


def _pick_ru_burst_targets(
    ctx: RunContext,
    step_rng: random.Random,
    *,
    count: int = 6,
) -> tuple[list[Target], list[AnomalyFinding]]:
    targets: list[Target] = []
    anomalies: list[AnomalyFinding] = []
    try:
        discovered, disc_anom = ctx.discovery.discover_ru_targets(
            count=max(4, count),
            include_cidr_ips=2,
            crawl_depth=0,
        )
        anomalies.extend(disc_anom)
        if discovered:
            step_rng.shuffle(discovered)
            targets.extend(discovered[: max(2, count - 2)])
    except Exception:
        pass

    # Дополняем случайными протоколами (в т.ч. raw_tcp, udp, doh, h3)
    proto = step_rng.choice(_RU_PROTOCOLS)
    if proto in ("udp", "doh"):
        ip = step_rng.choice(YANDEX_DOH_IPS)
        targets.append(
            Target(
                host=ip,
                ip=ip,
                port=53 if proto == "udp" else 443,
                scheme="udp" if proto == "udp" else "https",
                protocol=proto,
                source="control",
                expected_ru=True,
                local_classified_ru=True,
                url_path="/dns-query" if proto == "doh" else "/",
            )
        )
    elif proto == "raw_tcp":
        ips = ctx.rubypass.sample_random_ru_v4(step_rng, 2)
        for ip in ips:
            targets.append(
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
    else:
        ru_candidates = [
            d for d in (FIXED_RU_CONTROL_DOMAINS + FALLBACK_RUNET_DOMAINS[:15])
            if not is_stop_listed(d)
        ]
        dom = step_rng.choice(ru_candidates)
        targets.append(
            Target(
                host=dom,
                port=443,
                scheme="https",
                protocol=proto,
                source="control",
                expected_ru=True,
            )
        )

    return targets[: max(4, count + 2)], anomalies


def _run_round_action(
    action: str,
    ctx: RunContext,
    step_rng: random.Random,
    round_num: int,
    exe: Path,
    pub_exe: Path | None,
    pub_urls: list[tuple[str, str]],
) -> tuple[str, list[float], int, int, list[AnomalyFinding], list[LeakFinding], list[str]]:
    """Execute one randomized fuzz action inside a LeakDetector window."""
    before = ctx.leak_detector.begin_window()
    visits = []
    ext_ru_ips: list[tuple[str, str]] = []
    latencies: list[float] = []
    extra_anomalies: list[AnomalyFinding] = []
    err_count = 0
    ok_count = 0
    summary_note = ""

    if action == "ru_burst":
        targets, disc_anom = _pick_ru_burst_targets(ctx, step_rng, count=step_rng.randint(4, 8))
        extra_anomalies.extend(disc_anom)
        reqs = [build_request_spec(t, ctx, timeout=8.0) for t in targets]
        res = ctx.worker.run_job(
            exe,
            {"mode": "batch_requests", "requests": reqs, "max_workers": min(8, len(reqs))},
            timeout=35.0,
        )
        visits, ext_ru_ips, latencies = results_to_visits(
            targets, list(res.get("results") or []), ctx
        )
        err_count = sum(1 for v in visits if v.status_code is None and v.error)
        ok_count = len(visits) - err_count
        protos = sorted({t.protocol for t in targets})
        summary_note = f"ru_burst({len(visits)} целей, протоколы={','.join(protos)}, ok={ok_count})"

    elif action == "foreign_control":
        ext = ctx.worker.run_job(
            exe,
            {
                "mode": "external_ip",
                "urls": FOREIGN_IP_ECHO_URLS,
                "proxy_url": None,
                "timeout": 8.0,
            },
            timeout=25.0,
        )
        obs_ip = str(ext.get("ip") or "").strip()
        if isinstance(ext.get("latency_ms"), (int, float)):
            latencies.append(float(ext["latency_ms"]))
        ftargets = ctx.discovery.discover_foreign_targets(count=3)
        reqs = [build_request_spec(t, ctx, timeout=8.0) for t in ftargets]
        bres = ctx.worker.run_job(
            exe,
            {"mode": "batch_requests", "requests": reqs, "max_workers": len(reqs)},
            timeout=25.0,
        )
        visits, _, flts = results_to_visits(
            ftargets, list(bres.get("results") or []), ctx, proxy_forced=True
        )
        latencies.extend(flts)
        err_count = sum(1 for v in visits if v.status_code is None and v.error)
        ok_count = len(visits) - err_count

        matches_bridge = bool(obs_ip and ctx.is_bridge_ip(obs_ip))
        same_as_direct = bool(obs_ip and ctx.direct_external_ip and obs_ip == ctx.direct_external_ip)
        if not obs_ip or (same_as_direct and not matches_bridge):
            extra_anomalies.append(
                AnomalyFinding(
                    scenario="fuzz",
                    kind="tunnel_drop_or_direct",
                    severity="WARN" if not obs_ip else "FAIL",
                    message=(
                        "Зарубежная контрольная проба в фаззинге не подтвердила мост "
                        f"(ip={'пусто' if not obs_ip else mask_ip_partial(obs_ip, force_mask_private=matches_bridge)})"
                    ),
                    ts=utc_now_iso(),
                    seed=ctx.seed,
                    step=round_num,
                )
            )
        summary_note = f"foreign_control(мост={'да' if matches_bridge else 'нет'}, ok={ok_count}/{len(visits)})"

    elif action == "published_proxy" and pub_exe is not None and pub_urls:
        label, purl = step_rng.choice(pub_urls)
        ru_doms = step_rng.sample(
            [d for d in FIXED_RU_CONTROL_DOMAINS if not is_stop_listed(d)],
            k=min(3, len(FIXED_RU_CONTROL_DOMAINS)),
        )
        ru_targets = [
            Target(host=d, port=443, scheme="https", protocol="h2", source="control", expected_ru=True)
            for d in ru_doms
        ]
        reqs = [build_request_spec(t, ctx, proxy_url=purl, timeout=8.0) for t in ru_targets]
        bres = ctx.worker.run_job(
            pub_exe,
            {"mode": "batch_requests", "requests": reqs, "max_workers": len(reqs)},
            timeout=30.0,
        )
        visits, ext_ru_ips, latencies = results_to_visits(
            ru_targets, list(bres.get("results") or []), ctx
        )
        ext = ctx.worker.run_job(
            pub_exe,
            {
                "mode": "external_ip",
                "urls": FOREIGN_IP_ECHO_URLS[:2],
                "proxy_url": purl,
                "timeout": 8.0,
            },
            timeout=20.0,
        )
        obs_ip = str(ext.get("ip") or "").strip()
        if isinstance(ext.get("latency_ms"), (int, float)):
            latencies.append(float(ext["latency_ms"]))
        err_count = sum(1 for v in visits if v.status_code is None and v.error)
        ok_count = len(visits) - err_count
        summary_note = f"published_proxy[{label}](ru={len(visits)}, bridge_echo={'да' if (obs_ip and ctx.is_bridge_ip(obs_ip)) else 'нет'})"

    elif action in ("reconnect_wave", "keepalive_wave"):
        is_reconn = action == "reconnect_wave"
        mix = [
            {"url": f"https://{d}/", "host": d, "ip": None, "expected_ru": False, "protocol": "h2"}
            for d in step_rng.sample(FIXED_FOREIGN_CONTROL_DOMAINS, k=min(2, len(FIXED_FOREIGN_CONTROL_DOMAINS)))
        ] + [
            {"url": f"https://{d}/", "host": d, "ip": None, "expected_ru": True, "protocol": "h2"}
            for d in step_rng.sample(
                [x for x in FIXED_RU_CONTROL_DOMAINS if x.isascii() and not is_stop_listed(x)],
                k=2,
            )
        ]
        lres = ctx.worker.run_job(
            exe,
            {
                "mode": "load_stress",
                "targets": mix,
                "concurrency": 15 if is_reconn else 25,
                "long_conns": 2 if is_reconn else 6,
                "hold_sec": 1.2 if is_reconn else 2.0,
                "reconnects": 16 if is_reconn else 4,
                "timeout": 6.0,
            },
            timeout=35.0,
        )
        latencies = [float(x) for x in (lres.get("latencies_ms") or []) if isinstance(x, (int, float))]
        ok_count = int(lres.get("ok_count") or 0)
        err_count = int(lres.get("error_count") or 0) + int(lres.get("timeout_count") or 0)
        summary_note = f"{action}(ok={ok_count}, err={err_count})"

    elif action == "ru_classify":
        case = step_rng.choice(PROCESS_CLASSIFY_CASES)
        proc = str(case["process"])
        st, pdata = ctx.api_client.classify_ru(process=proc)
        checked = 1
        mismatches = 0
        if st != 200 or not isinstance(pdata, dict) or bool(pdata.get("russianApp")) != bool(case["russian_app"]):
            mismatches += 1
            extra_anomalies.append(
                AnomalyFinding(
                    scenario="fuzz",
                    kind="classification_discrepancy",
                    severity="WARN",
                    message=f"Несовпадение /api/ru/classify?process={proc} в фаззинге",
                    ts=utc_now_iso(),
                    seed=ctx.seed,
                    step=round_num,
                )
            )
        if ctx.capabilities and ctx.capabilities.has_ru_classify_domain_ip:
            dom = step_rng.choice(FIXED_RU_CONTROL_DOMAINS + FOREIGN_LOOKALIKE_DOMAINS)
            checked += 1
            st_d, ddata = ctx.api_client.classify_ru(domain=dom)
            if st_d == 200 and isinstance(ddata, dict) and "russianDomain" in ddata:
                if bool(ddata["russianDomain"]) != ctx.rubypass.is_russian_domain(dom):
                    mismatches += 1
                    extra_anomalies.append(
                        AnomalyFinding(
                            scenario="fuzz",
                            kind="classification_discrepancy",
                            severity="WARN",
                            message=f"Расхождение /api/ru/classify?domain={dom} с rubypass_local",
                            ts=utc_now_iso(),
                            seed=ctx.seed,
                            step=round_num,
                        )
                    )
            ip = step_rng.choice(YANDEX_DOH_IPS + ctx.rubypass.sample_random_ru_v4(step_rng, 2) + ["1.1.1.1"])
            checked += 1
            st_i, idata = ctx.api_client.classify_ru(ip=ip)
            if st_i == 200 and isinstance(idata, dict) and "russianIP" in idata:
                if bool(idata["russianIP"]) != ctx.rubypass.is_russian_ip(ip):
                    mismatches += 1
                    extra_anomalies.append(
                        AnomalyFinding(
                            scenario="fuzz",
                            kind="classification_discrepancy",
                            severity="WARN",
                            message=f"Расхождение /api/ru/classify?ip={ip} с rubypass_local",
                            ts=utc_now_iso(),
                            seed=ctx.seed,
                            step=round_num,
                        )
                    )
        ok_count = checked - mismatches
        err_count = mismatches
        summary_note = f"ru_classify(проверено={checked}, расхождений={mismatches})"

    time.sleep(0.25)
    verdict = ctx.leak_detector.inspect_window(
        "fuzz",
        before,
        visits=visits,
        external_ru_ips_seen=ext_ru_ips,
        seed=ctx.seed,
        step=round_num,
    )
    all_anomalies = extra_anomalies + list(verdict.anomalies)
    for a in all_anomalies:
        if a.seed is None:
            a.seed = ctx.seed
        if a.step is None:
            a.step = round_num

    return (
        summary_note or action,
        latencies,
        ok_count,
        err_count,
        all_anomalies,
        list(verdict.leaks),
        list(verdict.log_excerpt),
    )


def run_fuzz(
    ctx: RunContext,
    *,
    minutes: float,
    on_round: Callable[[int, str], None] | None = None,
) -> tuple[list[ScenarioResult], list[AnomalyFinding], list[LeakFinding]]:
    """Run timed randomized fuzzing rounds, detecting leaks, spikes, and resource growth."""
    started = time.monotonic()
    deadline = started + max(0.0, float(minutes)) * 60.0
    exe = ensure_client_exe(ctx)

    caps = ctx.capabilities
    actions: list[str] = ["ru_burst", "foreign_control", "reconnect_wave", "keepalive_wave"]
    if caps is not None and caps.has_ru_classify_process and ctx.api_client.available:
        actions.append("ru_classify")

    pub_exe: Path | None = None
    pub_urls: list[tuple[str, str]] = []
    if (
        caps is not None
        and ctx.api_client.available
        and caps.has_ru_stats
        and caps.ru_protect_published
        and caps.active_proxy_name
    ):
        try:
            sp, hp, user, pw = ctx.config_guard.ensure_published_socks_port(caps.active_proxy_name)
            s_url = _build_proxy_url("socks5h", sp, user, pw)
            ctx.masker.register_secret(s_url)
            pub_urls.append(("socks5h", s_url))
            if hp > 0:
                h_url = _build_proxy_url("http", hp, user, pw)
                ctx.masker.register_secret(h_url)
                pub_urls.append(("http", h_url))
            pub_exe = ctx.worker.prepare_client_exe("ashgate_pub_client.exe")
            actions.append("published_proxy")
        except PublishedPortUnavailableError as exc:
            ctx.log_action(f"Фаззинг: действие published_proxy пропущено ({exc.hint})")
        except Exception as exc:
            ctx.log_action(
                f"Фаззинг: действие published_proxy недоступно ({ctx.masker.mask_text(str(exc))})"
            )

    sampler = ResourceSampler(ctx.api_client, interval_sec=1.0)
    all_anomalies: list[AnomalyFinding] = []
    all_leaks: list[LeakFinding] = []
    all_latencies: list[float] = []
    round_p50_history: list[float] = []
    samples_history: list[PerfSample] = []
    log_excerpts: list[str] = []
    action_counts: Counter[str] = Counter()
    total_ok = 0
    total_err = 0
    round_num = 0
    interrupted = False

    ctx.log_action(
        f"Запуск непрерывного фаззинга на {minutes:.2f} мин (seed={ctx.seed}, действия={', '.join(actions)})"
    )

    try:
        while time.monotonic() < deadline:
            round_num += 1
            step_seed = (ctx.seed * 1000003 + round_num) & 0xFFFFFFFF
            step_rng = random.Random(step_seed)
            action = step_rng.choice(actions)
            action_counts[action] += 1

            summary_note, round_lats, ok_c, err_c, r_anoms, r_leaks, r_excerpt = _run_round_action(
                action,
                ctx,
                step_rng,
                round_num,
                exe,
                pub_exe,
                pub_urls,
            )
            total_ok += ok_c
            total_err += err_c
            all_latencies.extend(round_lats)

            if r_leaks:
                ctx.emit_leaks(r_leaks)
                all_leaks.extend(r_leaks)
            if r_anoms:
                all_anomalies.extend(r_anoms)
            for ln in r_excerpt:
                if len(log_excerpts) < 40 and ln not in log_excerpts:
                    log_excerpts.append(ln)

            # Проверка скачка задержки (> 3x от скользящей медианы)
            r_p50, _, _ = calc_percentiles(round_lats)
            if r_p50 is not None:
                if len(round_p50_history) >= 5:
                    med = statistics.median(round_p50_history[-15:])
                    if med > 0 and r_p50 > 3.0 * med and r_p50 > 250.0:
                        anom = AnomalyFinding(
                            scenario="fuzz",
                            kind="latency_spike",
                            severity="WARN",
                            message=(
                                f"Скачок задержки в раунде #{round_num}: "
                                f"p50={r_p50:.1f} мс (>3x от медианы {med:.1f} мс)"
                            ),
                            ts=utc_now_iso(),
                            seed=ctx.seed,
                            step=round_num,
                            details={"round_p50_ms": r_p50, "rolling_median_ms": med},
                        )
                        all_anomalies.append(anom)
                round_p50_history.append(r_p50)

            # Сбор телеметрии ресурсов и проверка монотонного роста
            sample = sampler.sample_once()
            if sample is not None:
                ctx.perf_samples.append(sample)
                samples_history.append(sample)
                if _is_monotonic_growth([s.rss_mb for s in samples_history], 40.0):
                    all_anomalies.append(
                        AnomalyFinding(
                            scenario="fuzz",
                            kind="monotonic_ram_growth",
                            severity="WARN",
                            message=(
                                f"Монотонный рост RSS памяти Ashgate на раунде #{round_num}: "
                                f"{samples_history[-6].rss_mb:.1f} -> {sample.rss_mb:.1f} МБ"
                            ),
                            ts=utc_now_iso(),
                            seed=ctx.seed,
                            step=round_num,
                        )
                    )
                if _is_monotonic_growth([s.handles for s in samples_history], 120.0):
                    all_anomalies.append(
                        AnomalyFinding(
                            scenario="fuzz",
                            kind="monotonic_handle_growth",
                            severity="WARN",
                            message=(
                                f"Монотонный рост дескрипторов Ashgate на раунде #{round_num}: "
                                f"{samples_history[-6].handles} -> {sample.handles}"
                            ),
                            ts=utc_now_iso(),
                            seed=ctx.seed,
                            step=round_num,
                        )
                    )
                gor_hist = [s.goroutines for s in samples_history if s.goroutines is not None]
                if len(gor_hist) >= 6 and _is_monotonic_growth([float(x) for x in gor_hist], 80.0):
                    all_anomalies.append(
                        AnomalyFinding(
                            scenario="fuzz",
                            kind="monotonic_goroutine_growth",
                            severity="WARN",
                            message=(
                                f"Монотонный рост горутин Ashgate на раунде #{round_num}: "
                                f"{gor_hist[-6]} -> {gor_hist[-1]}"
                            ),
                            ts=utc_now_iso(),
                            seed=ctx.seed,
                            step=round_num,
                        )
                    )

            try:
                ctx.state_store.save()
            except Exception:
                pass

            round_line = (
                f"Раунд #{round_num} [step_seed={step_seed}]: {summary_note}; "
                f"утечек={len(r_leaks)}, аномалий={len(r_anoms)}"
            )
            ctx.log_action(round_line)
            if on_round is not None:
                try:
                    on_round(round_num, round_line)
                except Exception:
                    pass
    except KeyboardInterrupt:
        interrupted = True
        ctx.log_action("Фаззинг остановлен пользователем (KeyboardInterrupt)")

    p50, p95, p99 = calc_percentiles(all_latencies)
    has_fail = bool(all_leaks) or any(a.severity == "FAIL" for a in all_anomalies)
    if round_num == 0:
        status = Status.SKIP
    elif has_fail:
        status = Status.FAIL
    elif all_anomalies:
        status = Status.WARN
    else:
        status = Status.PASS

    fuzz_result = ScenarioResult(
        name="fuzz",
        title_ru="Непрерывный фаззинг (случайные проверки)",
        status=status,
        duration_sec=round(max(0.0, time.monotonic() - started), 3),
        what_done=(
            f"Выполнено {round_num} фаззинг-раундов за {time.monotonic() - started:.1f} с "
            f"(seed={ctx.seed}" + (", прервано пользователем" if interrupted else "") + ")."
        ),
        expected="Ноль утечек РФ-трафика, отсутствие паник, зависаний горутин и утечек ресурсов.",
        actual=(
            f"Раундов: {round_num}, операций ok={total_ok}, err={total_err}; "
            f"утечек={len(all_leaks)}, аномалий={len(all_anomalies)}."
        ),
        p50_ms=p50,
        p95_ms=p95,
        p99_ms=p99,
        errors_count=total_err,
        leaks=all_leaks,
        anomalies=all_anomalies,
        log_excerpt=log_excerpts,
        metrics={
            "rounds": round_num,
            "interrupted": interrupted,
            "action_counts": dict(action_counts),
            "growth_summary": sampler.growth_summary(),
        },
    )
    return [fuzz_result], all_anomalies, all_leaks


__all__ = ["run_fuzz"]
