"""Rich-интерфейс консоли на русском языке для Ashgate Stress & Leak Harness."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskID,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table
from rich.text import Text

from .models import (
    AnomalyFinding,
    LeakFinding,
    RunMetadata,
    ScenarioResult,
    Status,
)
from .sanitizer import SecretMasker

__all__ = ["ConsoleUI", "LiveProgress"]

_STATUS_BADGE: dict[Status, tuple[str, str]] = {
    Status.PASS: ("[PASS]", "bold green"),
    Status.FAIL: ("[FAIL]", "bold red"),
    Status.WARN: ("[WARN]", "bold yellow"),
    Status.SKIP: ("[SKIP]", "dim"),
}


def _one_line(text: str, max_len: int = 120) -> str:
    """Сжимает строку в одну линию и аккуратно обрезает по длине."""
    collapsed = " ".join(text.split())
    if len(collapsed) <= max_len:
        return collapsed
    return collapsed[: max_len - 1] + "…"


def _format_bytes_ru(value: int | None) -> str:
    """Форматирует объём трафика в байтах/КиБ/МиБ для карточки утечки."""
    if value is None:
        return "н/д"
    if value < 1024:
        return f"{value} Б"
    if value < 1024 * 1024:
        return f"{value} Б ({value / 1024:.1f} КиБ)"
    return f"{value} Б ({value / (1024 * 1024):.2f} МиБ)"


class LiveProgress:
    """Помощник обновления прогресса и вывода статусов сценариев."""

    def __init__(
        self,
        console: Console,
        masker: SecretMasker,
        progress: Progress,
        task_id: TaskID,
    ) -> None:
        self._console = console
        self._masker = masker
        self._progress = progress
        self._task_id = task_id

    def _mask(self, value: Any) -> str:
        if value is None:
            return ""
        return self._masker.mask_text(str(value))

    def update(self, scenario_idx: int, total: int, message: str) -> None:
        """Обновляет подпись текущего шага в прогресс-баре."""
        masked_msg = self._mask(message)
        prefix = f"[{scenario_idx}/{total}] " if total > 0 else ""
        safe_desc = escape(f"{prefix}{masked_msg}")
        self._progress.update(self._task_id, description=safe_desc)

    def advance(self, n: int = 1) -> None:
        """Продвигает прогресс-бар на ``n`` шагов."""
        self._progress.advance(self._task_id, n)

    def print_scenario_status(self, result: ScenarioResult) -> None:
        """Печатает компактную строку статуса завершённого сценария."""
        badge, badge_style = _STATUS_BADGE.get(
            result.status, (f"[{result.status.value}]", "dim")
        )
        title = self._mask(result.title_ru or result.name)
        summary_raw = result.actual or result.expected or ""
        summary = _one_line(self._mask(summary_raw), max_len=110)

        line = Text()
        line.append(badge, style=badge_style)
        line.append(" ")
        line.append(title, style="bold")
        line.append(f" ({result.duration_sec:.2f} с)", style="dim")
        if result.leaks:
            line.append(f" • утечек: {len(result.leaks)}", style="bold red")
        if summary:
            line.append(" — ", style="dim")
            line.append(summary)

        self._console.print(line)


class ConsoleUI:
    """Консольный интерфейс стресс-теста Ashgate с обязательным маскированием."""

    def __init__(self, masker: SecretMasker, console: Console | None = None) -> None:
        self.masker = masker
        self.console = console or Console()

    def _mask(self, value: Any) -> str:
        if value is None:
            return ""
        return self.masker.mask_text(str(value))

    def print_header(
        self,
        *,
        version: str,
        build: str,
        mode: str,
        seed: int,
        replay_cmd: str,
        running: bool,
        ru_protection: bool | None,
        bridge_ip_masked: str,
        targets_summary: str,
        active_proxy_name: str = "",
        active_proxy_reason: str = "",
    ) -> None:
        """Выводит стартовую панель с параметрами прогона и командой повтора."""
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="bold cyan", no_wrap=True)
        grid.add_column()

        ver_str = self._mask(version or "неизвестно")
        build_str = self._mask(build or "—")
        mode_str = self._mask(mode)
        seed_str = self._mask(str(seed))
        replay_str = self._mask(replay_cmd)
        bridge_str = self._mask(bridge_ip_masked or "не задан")
        targets_str = self._mask(targets_summary or "—")

        proxy_name_clean = str(active_proxy_name or "").strip()
        proxy_reason_clean = str(active_proxy_reason or "").strip()
        if proxy_name_clean and proxy_reason_clean:
            proxy_display = f"{proxy_name_clean} ({proxy_reason_clean})"
        elif proxy_name_clean:
            proxy_display = proxy_name_clean
        elif proxy_reason_clean:
            proxy_display = f"не выбран ({proxy_reason_clean})"
        else:
            proxy_display = "не выбран"
        proxy_str = self._mask(proxy_display)

        capture_text = (
            Text("ВКЛ", style="bold green")
            if running
            else Text("ВЫКЛ", style="bold yellow")
        )
        if ru_protection is True:
            ru_text = Text("ВКЛ", style="bold green")
        elif ru_protection is False:
            ru_text = Text("ВЫКЛ", style="bold yellow")
        else:
            ru_text = Text("НЕТ", style="dim")

        seed_line = Text()
        seed_line.append(seed_str, style="bold")
        if replay_str:
            seed_line.append("  •  повтор: ", style="dim")
            seed_line.append(replay_str, style="italic")

        grid.add_row(Text("Версия:"), Text(f"{ver_str} (сборка {build_str})"))
        grid.add_row(Text("Режим:"), Text(mode_str, style="bold"))
        grid.add_row(Text("Seed / Повтор:"), seed_line)
        grid.add_row(Text("Перехват трафика:"), capture_text)
        grid.add_row(Text("Защита РФ:"), ru_text)
        grid.add_row(
            Text("Прокси:"),
            Text(proxy_str, style="cyan" if proxy_name_clean else "yellow"),
        )
        grid.add_row(Text("IP моста (маска):"), Text(bridge_str, style="cyan"))
        grid.add_row(Text("Цели:"), Text(targets_str))

        panel = Panel(
            grid,
            title="Ashgate Stress & Leak Harness",
            title_align="left",
            box=box.ROUNDED,
            border_style="cyan",
            padding=(1, 2),
        )
        self.console.print(panel)

    def print_api_unavailable_error(self, detail: str) -> None:
        """Выводит красную панель ошибки при недоступности локального API Ashgate."""
        body = Text()
        body.append("Включи в Ashgate: ", style="bold white")
        body.append("Настройки → Разрешить локальные тесты", style="bold yellow")
        body.append("\n\n")
        body.append("Альтернативные способы:\n", style="bold cyan")
        body.append("  • ")
        body.append("--launch", style="bold")
        body.append(" (от администратора)\n")
        body.append("  • ")
        body.append("--cdp-port 9222", style="bold")
        body.append("\n")
        body.append("  • ")
        body.append("--api-url", style="bold")
        body.append(" + ")
        body.append("--api-token", style="bold")
        body.append("\n")
        body.append("  • либо явный ")
        body.append("--log-only", style="bold yellow")
        body.append(" для неполной проверки только по журналам.")

        masked_detail = self._mask(detail or "").strip()
        if masked_detail:
            body.append("\n\nДетали ошибки: ", style="dim")
            body.append(masked_detail, style="red")

        panel = Panel(
            body,
            title="✖ ЛОКАЛЬНЫЙ API ASHGATE НЕДОСТУПЕН",
            title_align="left",
            box=box.HEAVY,
            border_style="bold red",
            padding=(1, 2),
        )
        self.console.print(panel)

    def print_incomplete_run_banner(
        self, *, reason: str, skipped_scenarios: list[str]
    ) -> None:
        """Выводит заметную жёлтую панель предупреждения о неполном прогоне."""
        body = Text()
        masked_reason = self._mask(
            reason
            or "Маршрут тестового клиента через прокси не установлен — проверка утечек РФ неполная."
        )
        body.append("Причина: ", style="bold yellow")
        body.append(masked_reason)

        cleaned_skipped = [
            self._mask(str(s).strip()) for s in skipped_scenarios if str(s).strip()
        ]
        if cleaned_skipped:
            body.append("\n")
            body.append("Пропускаемые сценарии: ", style="bold")
            body.append(", ".join(cleaned_skipped))

        panel = Panel(
            body,
            title="⚠ ПРОГОН НЕПОЛНЫЙ",
            title_align="left",
            box=box.HEAVY,
            border_style="bold yellow",
            padding=(1, 2),
        )
        self.console.print(panel)

    @contextmanager
    def progress_context(self, total_steps: int) -> Iterator[LiveProgress]:
        """Контекстный менеджер с живым прогресс-баром сценариев."""
        progress = Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            TimeElapsedColumn(),
            console=self.console,
            transient=False,
        )
        task_total = total_steps if total_steps > 0 else 1
        init_desc = escape(self._mask("Подготовка сценариев…"))
        with progress:
            task_id = progress.add_task(init_desc, total=task_total)
            yield LiveProgress(self.console, self.masker, progress, task_id)

    def print_leak_alert(self, leak: LeakFinding) -> None:
        """Немедленно выводит красную панель при обнаружении утечки РФ через мост."""
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style="bold red", no_wrap=True)
        grid.add_column()

        domain = self._mask(leak.domain)
        dest = self._mask(leak.dest)
        if domain and dest and domain != dest:
            where = f"{domain} ({dest})"
        else:
            where = domain or dest or "неизвестно"

        grid.add_row(Text("Процесс:"), Text(self._mask(leak.process or "неизвестно"), style="bold"))
        if leak.process_pid > 0:
            grid.add_row(Text("PID:"), Text(self._mask(str(leak.process_pid))))
        grid.add_row(Text("Протокол:"), Text(self._mask(leak.proto or "н/д")))
        grid.add_row(Text("Куда:"), Text(where, style="bold"))
        if leak.bytes_up is not None or leak.bytes_down is not None:
            traffic_str = (
                f"↑ {_format_bytes_ru(leak.bytes_up)} / ↓ {_format_bytes_ru(leak.bytes_down)}"
            )
        else:
            traffic_str = "н/д"
        grid.add_row(Text("Трафик:"), Text(self._mask(traffic_str)))
        grid.add_row(Text("Через какой прокси:"), Text(self._mask(leak.proxy or "неизвестно")))
        conf_count = max(
            1,
            int(getattr(leak, "confirmations", 1) or 1),
            len(leak.sources or []),
        )
        if leak.sources:
            conf_str = f"{conf_count} источн. ({', '.join(leak.sources)})"
        elif leak.source:
            conf_str = f"{conf_count} источн. ({leak.source})"
        else:
            conf_str = f"{conf_count} источн."
        grid.add_row(Text("Подтверждения:"), Text(self._mask(conf_str)))
        grid.add_row(
            Text("Источник и причина:"),
            Text(self._mask(f"{leak.source}: {leak.reason}")),
        )
        if leak.first_seen:
            grid.add_row(Text("Первое появление:"), Text(self._mask(leak.first_seen)))
        if leak.scenario:
            grid.add_row(Text("Сценарий:"), Text(self._mask(leak.scenario)))
        grid.add_row(
            Text("Почему это опасно:"),
            Text(
                self._mask(
                    "ТСПУ видит обращение зарубежного IP моста к российскому ресурсу — "
                    "высокий риск блокировки IP моста."
                ),
                style="yellow",
            ),
        )

        panel = Panel(
            grid,
            title="⚠ ОБНАРУЖЕНА УТЕЧКА РФ ЧЕРЕЗ МОСТ",
            title_align="left",
            box=box.HEAVY,
            border_style="bold red",
            padding=(0, 2),
        )
        self.console.print(panel)

    def print_anomaly_notice(self, anomaly: AnomalyFinding) -> None:
        """Выводит компактное уведомление о расхождении классификации или аномалии."""
        sev = self._mask(anomaly.severity or "WARN").upper()
        style = "bold red" if sev in ("FAIL", "ERROR") else "bold yellow"

        line = Text()
        line.append(f"[АНОМАЛИЯ {sev}] ", style=style)
        line.append(self._mask(anomaly.scenario), style="bold")
        if anomaly.kind:
            line.append(f" ({self._mask(anomaly.kind)})", style="dim")
        line.append(": ")
        line.append(self._mask(anomaly.message))

        extra_parts: list[str] = []
        if anomaly.seed is not None:
            extra_parts.append(f"seed={anomaly.seed}")
        if anomaly.step is not None:
            extra_parts.append(f"шаг={anomaly.step}")
        if extra_parts:
            line.append(self._mask(f" [{', '.join(extra_parts)}]"), style="dim")

        self.console.print(line)

    def _format_metrics_cell(self, result: ScenarioResult) -> str:
        skip_keys = {
            "conn_snapshots_sample",
            "growth_summary",
            "errors_sample",
            "echo_checks",
            "blocked_by_protection",
            "blocked_by_protection_count",
            "failure_breakdown",
        }
        parts: list[str] = []
        if result.apply_ms is not None:
            parts.append(f"apply={result.apply_ms} мс")
        if getattr(result, "probe_noise_count", 0) > 0:
            parts.append(f"шум={result.probe_noise_count}")
        blocked_n = int(
            getattr(result, "blocked_by_protection_count", 0)
            or (result.metrics.get("blocked_by_protection_count") if isinstance(result.metrics, dict) else 0)
            or 0
        )
        if blocked_n > 0:
            parts.append(f"заблокировано={blocked_n}")
        if getattr(result, "quic_fallback_used", False):
            parts.append("QUIC=fallback")
        if result.metrics:
            shown = 0
            for key, val in result.metrics.items():
                if key in skip_keys or key in ("probe_noise_count", "quic_fallback_used"):
                    continue
                if val is None or val == "" or val == []:
                    continue
                if isinstance(val, bool):
                    v_str = "да" if val else "нет"
                elif isinstance(val, (list, tuple)):
                    v_str = (
                        ", ".join(str(x) for x in val[:4])
                        if all(isinstance(x, (str, int, float, bool)) for x in val)
                        else f"{len(val)} записей"
                    )
                elif isinstance(val, dict):
                    v_str = f"{len(val)} полей"
                else:
                    v_str = str(val)
                parts.append(f"{key}={v_str}")
                shown += 1
                if shown >= 4:
                    break
        if not parts:
            return "—"
        return self._mask(", ".join(parts))

    def print_summary(
        self,
        results: list[ScenarioResult],
        meta: RunMetadata,
        report_html_path: Path | None = None,
    ) -> None:
        """Печатает итоговую таблицу сценариев, вердикт прогона и путь к отчёту."""
        table = Table(
            title=self._mask("Итоги прогона сценариев"),
            box=box.ROUNDED,
            header_style="bold cyan",
            show_lines=False,
        )
        table.add_column("Сценарий", no_wrap=False)
        table.add_column("Статус", justify="center", no_wrap=True)
        table.add_column("Время", justify="right", no_wrap=True)
        table.add_column("ruViaProxy", justify="right", no_wrap=True)
        table.add_column("protected", justify="right", no_wrap=True)
        table.add_column("p95 (мс)", justify="right", no_wrap=True)
        table.add_column("Ошибки", justify="right", no_wrap=True)
        table.add_column("Ключевые цифры / apply_ms", no_wrap=False)

        for r in results:
            badge, badge_style = _STATUS_BADGE.get(
                r.status, (f"[{r.status.value}]", "dim")
            )
            status_text = Text(badge.strip("[]"), style=badge_style)
            ru_proxy_text = Text(
                str(r.ru_via_proxy_delta),
                style="bold red" if r.ru_via_proxy_delta > 0 else "green",
            )
            prot_str = f"+{r.protected_delta}" if r.protected_delta > 0 else str(r.protected_delta)
            prot_text = Text(prot_str, style="cyan" if r.protected_delta > 0 else "dim")
            p95_str = f"{r.p95_ms:.1f}" if r.p95_ms is not None else "—"
            noise_n = int(getattr(r, "probe_noise_count", 0) or 0)
            err_label = f"{r.errors_count} (+{noise_n} шум)" if noise_n > 0 else str(r.errors_count)
            err_text = Text(
                err_label,
                style="bold red" if r.errors_count > 0 else "dim",
            )

            table.add_row(
                Text(self._mask(r.title_ru or r.name)),
                status_text,
                Text(f"{r.duration_sec:.2f} с"),
                ru_proxy_text,
                prot_text,
                Text(p95_str),
                err_text,
                Text(self._format_metrics_cell(r)),
            )

        self.console.print()
        self.console.print(table)

        has_fail = any(r.status == Status.FAIL for r in results)
        passed = sum(1 for r in results if r.status == Status.PASS)
        warned = sum(1 for r in results if r.status == Status.WARN)
        failed = sum(1 for r in results if r.status == Status.FAIL)
        skipped = sum(1 for r in results if r.status == Status.SKIP)
        total_protected = sum(r.protected_delta for r in results)
        total_blocked = sum(
            int(
                getattr(r, "blocked_by_protection_count", 0)
                or (r.metrics.get("blocked_by_protection_count") if isinstance(r.metrics, dict) else 0)
                or 0
            )
            for r in results
        )

        blocked_part = f" • заблокировано защитой: {total_blocked}" if total_blocked > 0 else ""
        details = (
            f"Сценарии: {passed} PASS, {warned} WARN, {failed} FAIL, {skipped} SKIP"
            f" • protected Δ: {total_protected:+d}"
            f"{blocked_part}"
            f" • Время: {meta.duration_sec:.1f} с"
            f" • Seed: {meta.seed}"
        )

        incomplete_run = bool(getattr(meta, "incomplete_run", False))
        proxy_route_verified = bool(getattr(meta, "proxy_route_verified", True))
        is_incomplete = incomplete_run or not proxy_route_verified
        leftover_rules = list(getattr(meta, "unremovable_temp_rules", None) or [])
        rollback_err = str(getattr(meta, "config_rollback_error", "") or "").strip()
        has_config_rollback_err = bool(leftover_rules or rollback_err)

        if meta.total_leaks > 0:
            code = meta.exit_code if meta.exit_code else 2
            all_leaks = [lk for r in results for lk in r.leaks]
            total_confirmations = sum(
                max(1, int(getattr(lk, "confirmations", 1) or 1), len(lk.sources or []))
                for lk in all_leaks
            )
            if total_confirmations > meta.total_leaks:
                leaks_phrase = (
                    f"НАЙДЕНО {meta.total_leaks} УНИКАЛЬНЫХ УТЕЧЕК "
                    f"(подтверждений: {total_confirmations})"
                )
            else:
                leaks_phrase = f"НАЙДЕНО {meta.total_leaks} УНИКАЛЬНЫХ УТЕЧЕК"
            verdict_str = self._mask(
                f"ВЕРДИКТ: {leaks_phrase} • Код выхода: {code} • {details}"
            )
            verdict_style = "bold red"
            border_style = "bold red"
        elif is_incomplete:
            raw_verdict = self._mask(str(getattr(meta, "verdict", "") or "").strip())
            if not raw_verdict or "УТЕЧЕК НЕТ" in raw_verdict.upper():
                if has_fail:
                    raw_verdict = (
                        "ПРОГОН НЕПОЛНЫЙ И ЕСТЬ ОШИБКИ СЦЕНАРИЕВ — "
                        "маршрут клиента через прокси не установлен"
                    )
                else:
                    raw_verdict = (
                        "ПРОГОН НЕПОЛНЫЙ — маршрут клиента через прокси не установлен, "
                        "утечки РФ не проверялись"
                    )
            if has_config_rollback_err and "ОТКАТ" not in raw_verdict.upper():
                raw_verdict = f"{raw_verdict} • ОШИБКА ОТКАТА ВРЕМЕННЫХ ПРАВИЛ"
            verdict_head = (
                raw_verdict
                if raw_verdict.upper().startswith("ВЕРДИКТ:")
                else f"ВЕРДИКТ: {raw_verdict}"
            )
            code = meta.exit_code if meta.exit_code else (1 if has_config_rollback_err else 0)
            verdict_str = self._mask(
                f"{verdict_head} • Код выхода: {code} • {details}"
            )
            verdict_style = "bold yellow"
            border_style = "bold yellow"
        elif has_config_rollback_err:
            code = meta.exit_code if meta.exit_code else 1
            head = (
                "ВЕРДИКТ: УТЕЧЕК НЕТ, НО ЕСТЬ ОШИБКИ СЦЕНАРИЕВ И ОТКАТА ВРЕМЕННЫХ ПРАВИЛ"
                if has_fail
                else "ВЕРДИКТ: УТЕЧЕК НЕТ, НО ОШИБКА ОТКАТА ВРЕМЕННЫХ ПРАВИЛ"
            )
            verdict_str = self._mask(f"{head} • Код выхода: {code} • {details}")
            verdict_style = "bold red"
            border_style = "bold red"
        elif meta.policy_rollback_ok is False:
            code = meta.exit_code if meta.exit_code else 1
            verdict_str = self._mask(
                f"ВЕРДИКТ: УТЕЧЕК НЕТ, НО ОШИБКА ОТКАТА ПОЛИТИКИ HKLM • Код выхода: {code} • {details}"
            )
            verdict_style = "bold red"
            border_style = "bold red"
        elif has_fail or meta.exit_code != 0:
            code = meta.exit_code if meta.exit_code else 1
            verdict_str = self._mask(
                f"ВЕРДИКТ: УТЕЧЕК НЕТ, НО ЕСТЬ ОШИБКИ СЦЕНАРИЕВ • Код выхода: {code} • {details}"
            )
            verdict_style = "bold yellow"
            border_style = "bold yellow"
        else:
            verdict_str = self._mask(
                f"ВЕРДИКТ: УТЕЧЕК НЕТ • Код выхода: {meta.exit_code} • {details}"
            )
            verdict_style = "bold green"
            border_style = "bold green"

        self.console.print(
            Panel(
                Text(verdict_str, style=verdict_style),
                box=box.ROUNDED,
                border_style=border_style,
                padding=(0, 2),
            )
        )

        if report_html_path is not None:
            path_line = Text()
            path_line.append("HTML-отчёт: ", style="bold cyan")
            path_line.append(self._mask(str(report_html_path)))
            self.console.print(path_line)

        if meta.policy_rollback_ok is not None:
            rollback_line = Text()
            rollback_line.append("Откат политик HKLM (--launch): ", style="bold")
            if meta.policy_rollback_ok:
                rollback_line.append(
                    self._mask("чисто, остатки политик не обнаружены."),
                    style="bold green",
                )
            else:
                rollback_line.append(
                    self._mask("ОШИБКА — обнаружены незачищенные политики!"),
                    style="bold red",
                )
            self.console.print(rollback_line)

        if leftover_rules or rollback_err:
            self.console.print(
                "[bold red]ВНИМАНИЕ: Откат временных правил Ashgate не выполнен — удалите вручную в UI (Приложения / Правила):[/bold red]"
            )
            for item in leftover_rules:
                proc_txt = self._mask(str(item.get("process") or ""))
                proxy_txt = self._mask(str(item.get("proxy") or ""))
                suffix = f" (прокси «{proxy_txt}»)" if proxy_txt else ""
                self.console.print(f"  [red]• {proc_txt}{suffix}[/red]")
            if rollback_err:
                self.console.print(f"  [yellow]Причина: {self._mask(rollback_err)}[/yellow]")
