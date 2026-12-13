from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from ..api_client import APIError
from ..metrics import find_ashgate_pids
from ..models import AnomalyFinding, ScenarioResult, Status, utc_now_iso
from ..sanitizer import mask_ip_partial
from .base import BaseScenario, RunContext, probe_direct_external_ip


class PreflightScenario(BaseScenario):
    """Предпроверка окружения, прав, API Ashgate, логов и временного тестового правила."""

    name = "preflight"
    title_ru = "Предпроверка окружения и Ashgate"

    def run(self, ctx: RunContext) -> ScenarioResult:
        started = time.monotonic()
        anomalies: list[AnomalyFinding] = []
        ctx.log_action("Запуск предпроверки Ashgate и тестового окружения")

        pids = find_ashgate_pids()
        caps = ctx.api_client.probe_capabilities(preferred_proxy=ctx.options.get("proxy"))
        ctx.capabilities = caps

        jsonl_path = ctx.log_watcher.jsonl_path
        legacy_path = ctx.log_watcher.legacy_path
        jsonl_exists = bool(jsonl_path and jsonl_path.is_file())
        legacy_exists = bool(legacy_path and legacy_path.is_file())

        state: dict[str, Any] = {}
        rules_count = 0
        proxies_count = 0

        if ctx.api_client.available:
            try:
                state = ctx.api_client.get_state()
                ctx.masker.register_from_state(state)
                bridge_ips = ctx.api_client.extract_bridge_ips(
                    state, preferred_proxy=caps.active_proxy_name
                )
                ctx.bridge_ips = list(bridge_ips)
                for bip in bridge_ips:
                    ctx.leak_detector.add_bridge_ip(bip)
                cfg = state.get("config") if isinstance(state.get("config"), dict) else {}
                rules_count = len(cfg.get("rules") or [])
                proxies_count = len(cfg.get("proxies") or [])
                if not jsonl_exists and not legacy_exists:
                    from ..logs_watcher import discover_log_paths

                    disc_j, disc_l = discover_log_paths(state=state)
                    if disc_j and not ctx.log_watcher.jsonl_path:
                        ctx.log_watcher.jsonl_path = disc_j
                        jsonl_path = disc_j
                        jsonl_exists = disc_j.is_file()
                    if disc_l and not ctx.log_watcher.legacy_path:
                        ctx.log_watcher.legacy_path = disc_l
                        legacy_path = disc_l
                        legacy_exists = disc_l.is_file()
                ctx.log_watcher.mark_start()
            except Exception as exc:
                anomalies.append(
                    AnomalyFinding(
                        scenario=self.name,
                        kind="preflight_state_error",
                        severity="WARN",
                        message=f"Не удалось прочитать /api/state: {ctx.masker.mask_text(str(exc))}",
                        ts=utc_now_iso(),
                    )
                )
        else:
            ctx.log_watcher.mark_start()

        allow_network = bool(ctx.options.get("allow_network", True))
        if allow_network and ctx.direct_external_ip is None:
            ctx.log_action("Определение прямого внешнего IP (без прокси)")
            direct_ip = probe_direct_external_ip(timeout=5.0)
            ctx.direct_external_ip = direct_ip
            if direct_ip and ctx.is_bridge_ip(direct_ip):
                anomalies.append(
                    AnomalyFinding(
                        scenario=self.name,
                        kind="direct_ip_matches_bridge",
                        severity="WARN",
                        message=(
                            "Прямой внешний IP текущего процесса совпал с IP моста "
                            "(возможно, системный прокси или правило для python.exe)."
                        ),
                        ts=utc_now_iso(),
                    )
                )

        use_existing_rule = bool(ctx.options.get("use_existing_rule", False))
        explicit_client = ctx.options.get("client_exe")
        if explicit_client:
            ctx.client_exe = Path(explicit_client)
        elif not use_existing_rule:
            ctx.client_exe = ctx.worker.prepare_client_exe()

        temp_rule_added = False
        if (
            not use_existing_rule
            and ctx.api_client.available
            and caps.running
            and caps.active_proxy_name
            and ctx.client_exe is not None
        ):
            try:
                ctx.config_guard.backup()
                orphan_error = getattr(ctx.config_guard, "orphan_cleanup_error", "")
                if orphan_error:
                    hint = ctx.config_guard.format_manual_cleanup_hint()
                    msg = f"{orphan_error}. {hint}" if hint else orphan_error
                    ctx.log_action(msg)
                    anomalies.append(
                        AnomalyFinding(
                            scenario=self.name,
                            kind="orphaned_temp_rules",
                            severity="WARN",
                            message=ctx.masker.mask_text(msg),
                            ts=utc_now_iso(),
                        )
                    )
                ctx.config_guard.add_temp_proxy_rule(
                    str(ctx.client_exe),
                    caps.active_proxy_name,
                    children=False,
                    kill_switch=False,
                    verify_removable=True,
                )
                temp_rule_added = True
                ctx.log_action(
                    f"Добавлено временное правило проксирования для {ctx.client_exe.name} "
                    f"(обратимость отката проверена) через {caps.active_proxy_name}"
                )
            except APIError as exc:
                if ctx.config_guard.has_temp_rules():
                    # First write succeeded, then removal probe was rejected by Ashgate.
                    temp_rule_added = True
                if exc.is_forbidden:
                    msg = (
                        "Сервер Ashgate отклонил операцию с временным правилом "
                        "(HTTP 403 forbidden — ограничение тестового токена): "
                        f"{ctx.masker.mask_text(exc.message)}"
                    )
                    kind = (
                        "temp_rule_rollback_blocked"
                        if (ctx.config_guard.rollback_blocked and ctx.config_guard.has_temp_rules())
                        else "temp_rule_forbidden"
                    )
                else:
                    msg = (
                        "Не удалось добавить временное правило проксирования: "
                        f"{ctx.masker.mask_text(str(exc))}"
                    )
                    kind = "temp_rule_failed"
                ctx.log_action(msg)
                anomalies.append(
                    AnomalyFinding(
                        scenario=self.name,
                        kind=kind,
                        severity="FAIL",
                        message=msg,
                        ts=utc_now_iso(),
                    )
                )
            except Exception as exc:
                msg = (
                    "Не удалось добавить временное правило проксирования: "
                    f"{ctx.masker.mask_text(str(exc))}"
                )
                ctx.log_action(msg)
                anomalies.append(
                    AnomalyFinding(
                        scenario=self.name,
                        kind="temp_rule_failed",
                        severity="FAIL",
                        message=msg,
                        ts=utc_now_iso(),
                    )
                )

        ctx.client_routed_via_proxy = bool(temp_rule_added or use_existing_rule)
        caps.client_routed_via_proxy = ctx.client_routed_via_proxy

        if not caps.api_available:
            if use_existing_rule:
                skipped_scenarios = [
                    "published_proxy",
                    "child_inherit",
                    "ru_classify",
                    "killswitch",
                ]
                incomplete_reason = (
                    "Локальный API Ashgate недоступен (режим --log-only); используется --use-existing-rule, "
                    "но API-сценарии будут пропущены."
                )
            else:
                skipped_scenarios = [
                    "ru_traffic",
                    "foreign_control",
                    "published_proxy",
                    "child_inherit",
                    "ru_classify",
                    "load_stress",
                    "killswitch",
                ]
                incomplete_reason = (
                    "Локальный API Ashgate недоступен (режим --log-only) и тестовый клиент не добавлен "
                    "в прокси-правило — трафик идёт мимо Ashgate, проверка утечек РФ неполная."
                )
            anomalies.append(
                AnomalyFinding(
                    scenario=self.name,
                    kind="incomplete_log_only",
                    severity="WARN",
                    message=incomplete_reason,
                    ts=utc_now_iso(),
                )
            )
            if ctx.on_incomplete_banner is not None:
                try:
                    ctx.on_incomplete_banner(incomplete_reason, skipped_scenarios)
                except Exception:
                    pass

        direct_ip_masked = (
            mask_ip_partial(
                ctx.direct_external_ip,
                force_mask_private=bool(
                    ctx.direct_external_ip and ctx.is_bridge_ip(ctx.direct_external_ip)
                ),
            )
            if ctx.direct_external_ip
            else "не определён"
        )

        proxy_detail = f"{caps.active_proxy_name or 'нет'} ({caps.active_proxy_type or '-'})"
        if caps.active_proxy_reason:
            proxy_detail += f" [{caps.active_proxy_reason}]"

        details = [
            f"PID Ashgate: {pids if pids else 'не найден'}",
            f"API: {'доступен' if caps.api_available else 'недоступен (--log-only)'}",
            f"версия: {caps.version or 'н/д'}",
            f"перехват: {'вкл' if caps.running else 'выкл'}",
            f"драйвер WinDivert: {'ок' if caps.driver else 'нет'}",
            f"активный прокси: {proxy_detail}",
            f"мост: {caps.bridge_ip_masked or 'не задан'}",
            f"защита РФ: {'вкл' if caps.ru_protection else 'выкл'}",
            f"защита опубликованных портов: {'вкл' if caps.ru_protect_published else 'выкл'}",
            f"прямой IP: {direct_ip_masked}",
            f"jsonl-лог: {'найден' if jsonl_exists else 'не найден'}",
            f"правил={rules_count}, прокси={proxies_count}",
        ]
        if temp_rule_added:
            details.append("временное правило добавлено")
        elif use_existing_rule:
            details.append("используется существующее правило (--use-existing-rule)")

        what_done = (
            "Проверены процессы Ashgate, возможности API, драйвер WinDivert, настройки защиты РФ, "
            "логи и подготовлен изолированный тестовый клиент."
        )
        expected = (
            "Ashgate запущен, перехват и драйвер активны, выбран прокси, лог доступен, "
            "прямой IP отличается от моста."
        )
        actual = "; ".join(details)

        status = Status.PASS
        if ctx.api_client.available:
            if not pids or not caps.running:
                status = Status.FAIL
                actual = f"Ashgate не запущен или перехват трафика выключен ({actual})"
            elif not caps.driver:
                status = Status.FAIL
                actual = f"Драйвер WinDivert не активен ({actual})"
            elif not caps.active_proxy_name:
                status = Status.FAIL
                actual = f"В конфигурации Ashgate не найден активный прокси ({actual})"
            elif any(a.severity == "FAIL" for a in anomalies):
                status = Status.FAIL
                fail_msgs = [a.message for a in anomalies if a.severity == "FAIL"]
                actual = f"{'; '.join(fail_msgs)} ({actual})"
            elif anomalies:
                status = Status.WARN
        else:
            status = Status.WARN
            if jsonl_exists or legacy_exists:
                actual = f"Режим без API (--log-only): проверка неполная, маршрут тестового клиента через прокси не установлен ({actual})"
            else:
                actual = f"Режим без API (--log-only): файлы логов Ashgate не найдены, маршрут клиента не установлен ({actual})"

        ctx.log_action(f"Предпроверка завершена со статусом {status.value}")
        return ScenarioResult(
            name=self.name,
            title_ru=self.title_ru,
            status=status,
            duration_sec=round(max(0.0, time.monotonic() - started), 3),
            what_done=what_done,
            expected=expected,
            actual=actual,
            anomalies=anomalies,
            metrics={
                "ashgate_pids": pids,
                "api_available": caps.api_available,
                "version": caps.version,
                "running": caps.running,
                "driver": caps.driver,
                "has_ru_stats": caps.has_ru_stats,
                "ru_protection": caps.ru_protection,
                "ru_protect_published": caps.ru_protect_published,
                "rules_count": rules_count,
                "proxies_count": proxies_count,
                "jsonl_exists": jsonl_exists,
                "legacy_exists": legacy_exists,
                "temp_rule_added": temp_rule_added,
                "client_routed_via_proxy": ctx.client_routed_via_proxy,
                "active_proxy_name": caps.active_proxy_name,
                "active_proxy_reason": caps.active_proxy_reason,
            },
        )
