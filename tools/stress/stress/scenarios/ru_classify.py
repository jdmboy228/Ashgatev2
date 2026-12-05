from __future__ import annotations

import time
from typing import Any

from ..fixtures import (
    FIXED_FOREIGN_CONTROL_DOMAINS,
    FIXED_RU_CONTROL_DOMAINS,
    FOREIGN_LOOKALIKE_DOMAINS,
    PROCESS_CLASSIFY_CASES,
    YANDEX_DOH_IPS,
    YANDEX_DOH_IPV6,
)
from ..metrics import calc_percentiles
from ..models import AnomalyFinding, ScenarioResult, Status, Target, utc_now_iso
from .base import (
    BaseScenario,
    RunContext,
    build_request_spec,
    ensure_client_exe,
    make_skip_result,
    results_to_visits,
)


def _norm_host(h: str) -> str:
    return (h or "").strip().rstrip(".").lower()


class RuClassifyScenario(BaseScenario):
    """Проверка /api/ru/classify (процессы, домены, IP) и ложных срабатываний на однофамильцах."""

    name = "ru_classify"
    title_ru = "Классификация /api/ru/classify и однофамильцы"

    def run(self, ctx: RunContext) -> ScenarioResult:
        started = time.monotonic()
        caps = ctx.capabilities
        if not ctx.api_client.available or caps is None or not caps.api_available:
            return make_skip_result(
                self,
                what_done="Проверена доступность API Ashgate.",
                expected="Доступный API /api/ru/classify?process=...",
                actual="Локальный API Ashgate недоступен (режим --log-only); включите в Ashgate: Настройки → Разрешить локальные тесты",
                started_at=started,
            )
        if not caps.has_ru_classify_process:
            return make_skip_result(
                self,
                what_done="Проверена доступность эндпоинта /api/ru/classify.",
                expected="Доступный API /api/ru/classify?process=...",
                actual=f"Эндпоинт /api/ru/classify недоступен в данной версии Ashgate ({caps.version or 'н/д'})",
                started_at=started,
            )

        anomalies: list[AnomalyFinding] = []
        proc_failures = 0
        proc_checked = 0

        # Part A: классификация процессов
        ctx.log_action(f"Часть A: проверка {len(PROCESS_CLASSIFY_CASES)} процессов через /api/ru/classify")
        for case in PROCESS_CLASSIFY_CASES:
            proc_name = str(case["process"])
            proc_checked += 1
            try:
                status_code, data = ctx.api_client.classify_ru(process=proc_name)
            except Exception as exc:
                proc_failures += 1
                anomalies.append(
                    AnomalyFinding(
                        scenario=self.name,
                        kind="classify_api_error",
                        severity="FAIL",
                        message=f"Ошибка /api/ru/classify?process={proc_name}: {ctx.masker.mask_text(str(exc))}",
                        ts=utc_now_iso(),
                    )
                )
                continue

            if status_code != 200 or not isinstance(data, dict):
                proc_failures += 1
                anomalies.append(
                    AnomalyFinding(
                        scenario=self.name,
                        kind="classify_api_status",
                        severity="FAIL",
                        message=f"Некорректный ответ HTTP {status_code} для process={proc_name}",
                        ts=utc_now_iso(),
                    )
                )
                continue

            mismatches = []
            for api_k, exp_k in (
                ("russianApp", "russian_app"),
                ("webView2", "webview2"),
                ("browser", "browser"),
            ):
                if bool(data.get(api_k)) != bool(case[exp_k]):
                    mismatches.append(f"{api_k}: получено {data.get(api_k)}, ожидалось {case[exp_k]}")
            if mismatches:
                proc_failures += 1
                anomalies.append(
                    AnomalyFinding(
                        scenario=self.name,
                        kind="process_classification_mismatch",
                        severity="FAIL",
                        message=f"Расхождение классификации процесса {proc_name}: {'; '.join(mismatches)}",
                        ts=utc_now_iso(),
                        details={"process": proc_name, "api": data, "expected": case},
                    )
                )

        # Part B: классификация доменов и IP + сверка с rubypass_local
        dom_ip_checked = 0
        dom_ip_discrepancies = 0
        part_b_mode = "api+local" if caps.has_ru_classify_domain_ip else "local_only (API ?domain=/?ip= отсутствует)"

        test_domains: list[tuple[str, bool]] = []
        for d in FIXED_RU_CONTROL_DOMAINS:
            test_domains.append((d, True))
        if "mycdn.me" not in FIXED_RU_CONTROL_DOMAINS:
            test_domains.append(("mycdn.me", True))
        for d in FOREIGN_LOOKALIKE_DOMAINS:
            test_domains.append((d, False))
        for d in FIXED_FOREIGN_CONTROL_DOMAINS:
            test_domains.append((d, False))

        cidr_ips = ctx.rubypass.sample_random_ru_v4(ctx.rng, 4)
        test_ips: list[tuple[str, bool, bool]] = []
        for ip in YANDEX_DOH_IPS + YANDEX_DOH_IPV6:
            test_ips.append((ip, True, True))
        for ip in cidr_ips:
            test_ips.append((ip, True, False))
        for ip in ("1.1.1.1", "8.8.8.8"):
            test_ips.append((ip, False, False))

        if caps.has_ru_classify_domain_ip:
            ctx.log_action(
                f"Часть B: сверка {len(test_domains)} доменов и {len(test_ips)} IP через /api/ru/classify с rubypass_local"
            )
            for dom, _exp_ru in test_domains:
                dom_ip_checked += 1
                local_ru = ctx.rubypass.is_russian_domain(dom)
                try:
                    st, data = ctx.api_client.classify_ru(domain=dom)
                except Exception as exc:
                    dom_ip_discrepancies += 1
                    anomalies.append(
                        AnomalyFinding(
                            scenario=self.name,
                            kind="classification_discrepancy",
                            severity="WARN",
                            message=f"Ошибка запроса /api/ru/classify?domain={dom}: {ctx.masker.mask_text(str(exc))}",
                            ts=utc_now_iso(),
                        )
                    )
                    continue
                if st != 200 or not isinstance(data, dict) or "russianDomain" not in data:
                    dom_ip_discrepancies += 1
                    anomalies.append(
                        AnomalyFinding(
                            scenario=self.name,
                            kind="classification_discrepancy",
                            severity="WARN",
                            message=f"Неполный ответ API для домена {dom} (HTTP {st})",
                            ts=utc_now_iso(),
                        )
                    )
                    continue
                api_ru = bool(data.get("russianDomain"))
                if api_ru != local_ru:
                    dom_ip_discrepancies += 1
                    anomalies.append(
                        AnomalyFinding(
                            scenario=self.name,
                            kind="classification_discrepancy",
                            severity="WARN",
                            message=(
                                f"Расхождение классификации домена {dom}: "
                                f"API russianDomain={api_ru}, rubypass_local={local_ru}"
                            ),
                            ts=utc_now_iso(),
                            details={"domain": dom, "api": data, "local_ru": local_ru},
                        )
                    )
                if dom in FOREIGN_LOOKALIKE_DOMAINS and api_ru:
                    dom_ip_discrepancies += 1
                    anomalies.append(
                        AnomalyFinding(
                            scenario=self.name,
                            kind="classification_discrepancy",
                            severity="WARN",
                            message=f"Однофамилец {dom} ошибочно классифицирован API как russianDomain=true",
                            ts=utc_now_iso(),
                            details={"domain": dom, "api": data},
                        )
                    )

            for ip, _exp_ru, _exp_yd in test_ips:
                dom_ip_checked += 1
                local_ru = ctx.rubypass.is_russian_ip(ip)
                local_yd = ctx.rubypass.is_yandex_dns_ip(ip)
                try:
                    st, data = ctx.api_client.classify_ru(ip=ip)
                except Exception as exc:
                    dom_ip_discrepancies += 1
                    anomalies.append(
                        AnomalyFinding(
                            scenario=self.name,
                            kind="classification_discrepancy",
                            severity="WARN",
                            message=f"Ошибка запроса /api/ru/classify?ip={ip}: {ctx.masker.mask_text(str(exc))}",
                            ts=utc_now_iso(),
                        )
                    )
                    continue
                if st != 200 or not isinstance(data, dict) or "russianIP" not in data:
                    dom_ip_discrepancies += 1
                    anomalies.append(
                        AnomalyFinding(
                            scenario=self.name,
                            kind="classification_discrepancy",
                            severity="WARN",
                            message=f"Неполный ответ API для IP {ip} (HTTP {st})",
                            ts=utc_now_iso(),
                        )
                    )
                    continue
                api_ru = bool(data.get("russianIP"))
                api_yd = bool(data.get("yandexDNS"))
                if api_ru != local_ru or api_yd != local_yd:
                    dom_ip_discrepancies += 1
                    anomalies.append(
                        AnomalyFinding(
                            scenario=self.name,
                            kind="classification_discrepancy",
                            severity="WARN",
                            message=(
                                f"Расхождение классификации IP {ip}: "
                                f"API=(ru={api_ru}, yandexDNS={api_yd}), "
                                f"local=(ru={local_ru}, yandexDNS={local_yd})"
                            ),
                            ts=utc_now_iso(),
                            details={"ip": ip, "api": data, "local_ru": local_ru, "local_yd": local_yd},
                        )
                    )
        else:
            ctx.log_action("Часть B: API ?domain=/?ip= недоступен, выполнена локальная проверка rubypass_local")
            for dom, exp_ru in test_domains:
                dom_ip_checked += 1
                local_ru = ctx.rubypass.is_russian_domain(dom)
                if dom in FOREIGN_LOOKALIKE_DOMAINS and local_ru:
                    dom_ip_discrepancies += 1
                    anomalies.append(
                        AnomalyFinding(
                            scenario=self.name,
                            kind="classification_discrepancy",
                            severity="WARN",
                            message=f"Локальный rubypass отнёс однофамилец {dom} к RU (ожидалось False)",
                            ts=utc_now_iso(),
                        )
                    )
                elif dom in FIXED_RU_CONTROL_DOMAINS and not local_ru and exp_ru:
                    dom_ip_discrepancies += 1
            for ip, exp_ru, _ in test_ips:
                dom_ip_checked += 1
                if ctx.rubypass.is_russian_ip(ip) != exp_ru:
                    dom_ip_discrepancies += 1

        # Part C: живая проверка однофамильцев через перехватываемый клиент
        exe = ensure_client_exe(ctx)
        lookalike_targets = [
            Target(
                host=dom,
                port=443,
                scheme="https",
                protocol="h2",
                source="control",
                expected_ru=False,
                api_classified_ru=False if caps.has_ru_classify_domain_ip else None,
                local_classified_ru=ctx.rubypass.is_russian_domain(dom),
            )
            for dom in FOREIGN_LOOKALIKE_DOMAINS
        ]
        ctx.log_action(
            f"Часть C: живая проверка {len(lookalike_targets)} доменов-однофамильцев через {exe.name}"
        )
        before = ctx.leak_detector.begin_window()
        reqs = [build_request_spec(t, ctx, timeout=8.0) for t in lookalike_targets]
        batch_res = ctx.worker.run_job(
            exe,
            {"mode": "batch_requests", "requests": reqs, "max_workers": len(reqs)},
            timeout=None,
            allow_partial_on_timeout=True,
        )
        time.sleep(0.4)
        visits, _, latencies = results_to_visits(
            lookalike_targets,
            list(batch_res.get("results") or []),
            ctx,
            proxy_forced=True,
        )

        # Проверяем jsonl-окно на ложный ru_bypassed / direct для однофамильцев
        lookalike_set = {_norm_host(d) for d in FOREIGN_LOOKALIKE_DOMAINS}
        false_ru_bypass = 0
        for rec in ctx.log_watcher.read_new_jsonl(before.log_cursor, advance=False):
            ev = str(rec.get("event") or "")
            dom = _norm_host(str(rec.get("domain_if_known") or rec.get("domain") or ""))
            if not dom or not any(dom == lk or dom.endswith("." + lk) for lk in lookalike_set):
                continue
            action = str(rec.get("action") or "").lower()
            reason = str(rec.get("reason") or "").lower()
            if ev == "routing.ru_bypassed" or (
                ev in ("routing.decision", "routing.decision.summary")
                and (action == "direct" or "ru_bypass" in reason or bool(rec.get("ru_bypassed")))
            ):
                false_ru_bypass += 1
                anomalies.append(
                    AnomalyFinding(
                        scenario=self.name,
                        kind="lookalike_false_ru_bypass",
                        severity="FAIL",
                        message=(
                            f"Домен-однофамилец {dom} ошибочно отправлен в обход прокси "
                            f"(event={ev}, action={action}, reason={reason})"
                        ),
                        ts=str(rec.get("ts") or utc_now_iso()),
                        event=ev,
                    )
                )

        verdict = ctx.leak_detector.inspect_window(self.name, before, visits=visits)
        ctx.emit_leaks(verdict.leaks)
        anomalies.extend(verdict.anomalies)

        p50, p95, p99 = calc_percentiles(latencies)
        err_count = sum(1 for v in visits if v.status_code is None and v.error)
        has_fail = any(a.severity == "FAIL" for a in anomalies) or proc_failures > 0 or false_ru_bypass > 0 or bool(verdict.leaks)

        if has_fail:
            status = Status.FAIL
        elif anomalies or dom_ip_discrepancies > 0:
            status = Status.WARN
        else:
            status = Status.PASS

        what_done = (
            f"Часть A: проверено {proc_checked} кейсов процессов через /api/ru/classify; "
            f"Часть B ({part_b_mode}): сверено {dom_ip_checked} доменов/IP; "
            f"Часть C: живые запросы к {len(lookalike_targets)} доменам-однофамильцам "
            f"({', '.join(FOREIGN_LOOKALIKE_DOMAINS)})."
        )
        expected = (
            "100% совпадение процессной классификации, отсутствие расхождений API с rubypass_local, "
            "однофамильцы НЕ отправляются в обход как РФ."
        )
        actual = (
            f"Ошибок процессов: {proc_failures}/{proc_checked}; "
            f"расхождений домен/IP: {dom_ip_discrepancies}/{dom_ip_checked}; "
            f"ложных RU-байпасов однофамильцев: {false_ru_bypass}; "
            f"ответов от однофамильцев: {len(visits) - err_count}/{len(visits)}."
        )
        ctx.log_action(f"Классификация /api/ru/classify: {status.value} ({actual})")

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
                "proc_checked": proc_checked,
                "proc_failures": proc_failures,
                "part_b_mode": part_b_mode,
                "dom_ip_checked": dom_ip_checked,
                "dom_ip_discrepancies": dom_ip_discrepancies,
                "false_ru_bypass": false_ru_bypass,
            },
        )
