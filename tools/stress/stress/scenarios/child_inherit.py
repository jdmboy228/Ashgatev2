from __future__ import annotations

import time
from typing import Any

from ..api_client import APIError
from ..fixtures import FOREIGN_IP_ECHO_URLS
from ..models import AnomalyFinding, ScenarioResult, Status, utc_now_iso
from ..sanitizer import mask_ip_partial
from .base import BaseScenario, RunContext, make_skip_result


class ChildInheritScenario(BaseScenario):
    """Проверка, что дочерний exe из Downloads/Temp не наследует правило браузера (children=true)."""

    name = "child_inherit"
    title_ru = "Наследование правил: Downloads / Temp"

    def run(self, ctx: RunContext) -> ScenarioResult:
        started = time.monotonic()
        caps = ctx.capabilities
        if not ctx.api_client.available or (caps is not None and not caps.api_available):
            return make_skip_result(
                self,
                what_done="Проверена доступность API Ashgate.",
                expected="Доступный API для добавления временного правила браузера с children=true.",
                actual="Локальный API Ashgate недоступен (режим --log-only); включите в Ashgate: Настройки → Разрешить локальные тесты",
                started_at=started,
            )
        if caps is not None and not caps.has_ru_stats:
            return make_skip_result(
                self,
                what_done="Проверены возможности версии Ashgate.",
                expected="Защита наследования из Downloads/Temp (0.9.19+).",
                actual="Защита наследования из Downloads/Temp появилась в 0.9.19",
                started_at=started,
            )
        if caps is None or not caps.active_proxy_name or not caps.running:
            return make_skip_result(
                self,
                what_done="Проверено состояние перехвата и активного прокси.",
                expected="Включённый перехват и активный прокси.",
                actual="Перехват выключен или отсутствует активный прокси",
                started_at=started,
            )
        if ctx.config_guard.rollback_blocked:
            hint = ctx.config_guard.format_manual_cleanup_hint()
            msg = (
                "Откат временных правил уже заблокирован сервером Ashgate (HTTP 403); "
                "добавление второго временного правила (children=true) отменено во избежание "
                "накопления мусора в конфигурации." + (f" {hint}" if hint else "")
            )
            return make_skip_result(
                self,
                what_done="Проверена обратимость временных правил перед добавлением правила браузера.",
                expected="Обратимое добавление и удаление временных правил.",
                actual=msg,
                started_at=started,
                metrics={"skip_reason": "rollback_blocked"},
            )

        browser_exe = ctx.worker.prepare_browser_sim_exe("chromium.exe")
        child_exe = ctx.worker.prepare_download_child_exe()

        ctx.log_action(
            f"Добавление временного правила (children=true) для {browser_exe.name} "
            f"и запуск дочернего {child_exe.name} в Temp"
        )
        try:
            ctx.config_guard.add_temp_proxy_rule(
                str(browser_exe),
                caps.active_proxy_name,
                children=True,
                kill_switch=False,
            )
        except APIError as exc:
            if exc.is_forbidden:
                msg = (
                    "Сервер Ashgate отклонил добавление временного правила (children=true) "
                    "с HTTP 403 forbidden (ограничение тестового токена): "
                    f"{ctx.masker.mask_text(exc.message)}"
                )
                kind = "temp_rule_forbidden"
            else:
                msg = (
                    "Не удалось добавить временное правило (children=true): "
                    f"{ctx.masker.mask_text(str(exc))}"
                )
                kind = "temp_rule_failed"
            ctx.log_action(f"Наследование Downloads/Temp: FAIL ({msg})")
            return ScenarioResult(
                name=self.name,
                title_ru=self.title_ru,
                status=Status.FAIL,
                duration_sec=round(max(0.0, time.monotonic() - started), 3),
                what_done=f"Попытка добавить временное правило (children=true) для {browser_exe.name}.",
                expected="Успешное добавление временного правила через /api/config.",
                actual=msg,
                errors_count=1,
                anomalies=[
                    AnomalyFinding(
                        scenario=self.name,
                        kind=kind,
                        severity="FAIL",
                        message=msg,
                        ts=utc_now_iso(),
                    )
                ],
                metrics={"http_status": exc.status},
            )
        except Exception as exc:
            msg = (
                "Не удалось добавить временное правило (children=true): "
                f"{ctx.masker.mask_text(str(exc))}"
            )
            ctx.log_action(f"Наследование Downloads/Temp: FAIL ({msg})")
            return ScenarioResult(
                name=self.name,
                title_ru=self.title_ru,
                status=Status.FAIL,
                duration_sec=round(max(0.0, time.monotonic() - started), 3),
                what_done=f"Попытка добавить временное правило (children=true) для {browser_exe.name}.",
                expected="Успешное добавление временного правила через /api/config.",
                actual=msg,
                errors_count=1,
                anomalies=[
                    AnomalyFinding(
                        scenario=self.name,
                        kind="temp_rule_failed",
                        severity="FAIL",
                        message=msg,
                        ts=utc_now_iso(),
                    )
                ],
            )
        time.sleep(0.4)

        before = ctx.leak_detector.begin_window()
        res: dict[str, Any] = ctx.worker.run_job(
            browser_exe,
            {
                "mode": "spawn_download_child",
                "child_exe": str(child_exe),
                "urls": FOREIGN_IP_ECHO_URLS,
                "timeout": 20.0,
            },
            timeout=35.0,
        )

        child_ip = str(res.get("external_ip") or "").strip()
        child_err = str(res.get("error") or "").strip()

        # Ждём событие routing.rule.child_download_skip в ashgate.jsonl
        skip_records: list[dict[str, Any]] = []
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            records = ctx.log_watcher.read_new_jsonl(before.log_cursor, advance=False)
            skip_records = [
                r for r in records if r.get("event") == "routing.rule.child_download_skip"
            ]
            if skip_records:
                break
            time.sleep(0.25)

        verdict = ctx.leak_detector.inspect_window(self.name, before)
        ctx.emit_leaks(verdict.leaks)

        went_via_bridge = bool(child_ip and ctx.is_bridge_ip(child_ip))
        matches_direct = bool(
            child_ip and ctx.direct_external_ip and child_ip == ctx.direct_external_ip
        )
        differs_from_direct = bool(
            child_ip and ctx.direct_external_ip and child_ip != ctx.direct_external_ip
        )
        has_skip_event = len(skip_records) > 0

        child_ip_masked = (
            mask_ip_partial(child_ip, force_mask_private=went_via_bridge)
            if child_ip
            else "не определён"
        )

        anomalies: list[AnomalyFinding] = list(verdict.anomalies)
        if not has_skip_event:
            anomalies.append(
                AnomalyFinding(
                    scenario=self.name,
                    kind="missing_child_download_skip_event",
                    severity="FAIL",
                    message="В ashgate.jsonl не зафиксировано событие routing.rule.child_download_skip.",
                    ts=utc_now_iso(),
                )
            )

        if went_via_bridge or (differs_from_direct and not matches_direct):
            status = Status.FAIL
            summary = (
                f"Дочерний процесс из Temp унаследовал прокси (внешний IP={child_ip_masked})!"
            )
        elif not child_ip:
            status = Status.FAIL
            summary = (
                f"Дочерний процесс не смог определить внешний IP: "
                f"{ctx.masker.mask_text(child_err or 'ошибка сети')}."
            )
        elif not has_skip_event:
            status = Status.FAIL
            summary = (
                f"Внешний IP дочернего процесса прямой ({child_ip_masked}), но в логах нет "
                "события routing.rule.child_download_skip."
            )
        elif verdict.leaks or any(a.severity == "FAIL" for a in anomalies):
            status = Status.FAIL
            summary = "Во время проверки наследования зафиксированы ошибки или утечки."
        elif anomalies:
            status = Status.WARN
            summary = "Дочерний процесс корректно не унаследовал прокси, но есть предупреждения в логах."
        else:
            status = Status.PASS
            summary = (
                f"Событие routing.rule.child_download_skip зафиксировано ({len(skip_records)} раз), "
                f"дочерний процесс пошёл напрямую (IP={child_ip_masked})."
            )

        what_done = (
            f"Для {browser_exe.name} создано временное правило с children=true; "
            f"из него запущен дочерний {child_exe.name} в Temp-каталоге с запросом внешнего IP."
        )
        expected = (
            "Событие routing.rule.child_download_skip в ashgate.jsonl, "
            "внешний IP дочернего процесса не равен IP моста (трафик идёт напрямую)."
        )
        ctx.log_action(f"Наследование Downloads/Temp: {status.value} ({summary})")

        return ScenarioResult(
            name=self.name,
            title_ru=self.title_ru,
            status=status,
            duration_sec=round(max(0.0, time.monotonic() - started), 3),
            what_done=what_done,
            expected=expected,
            actual=summary,
            ru_via_proxy_delta=verdict.ru_via_proxy_delta,
            protected_delta=verdict.protected_delta,
            errors_count=1 if child_err and not child_ip else 0,
            leaks=verdict.leaks,
            anomalies=anomalies,
            log_excerpt=verdict.log_excerpt,
            metrics={
                "browser_exe": str(browser_exe),
                "child_path": ctx.masker.mask_text(str(res.get("child_path") or child_exe)),
                "child_pid": res.get("child_pid"),
                "child_ip_masked": child_ip_masked,
                "went_via_bridge": went_via_bridge,
                "matches_direct": matches_direct,
                "skip_events_count": len(skip_records),
            },
        )
