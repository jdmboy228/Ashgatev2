"""Сборщик автономных отчётов (HTML, JSON, срезы логов) для Ashgate Stress Harness."""

from __future__ import annotations

from datetime import datetime
from html import escape
import json
from pathlib import Path
from typing import Any

from .logs_watcher import LogWatcher
from .models import (
    AnomalyFinding,
    LeakFinding,
    PerfSample,
    RunMetadata,
    ScenarioResult,
    Status,
    VisitRecord,
)
from .report_assets import REPORT_CSS, render_latency_svg, render_timeseries_svg
from .sanitizer import SecretMasker

__all__ = ["ReportBuilder"]


def _fmt_bool_ru(value: bool | None) -> str:
    if value is True:
        return "Да"
    if value is False:
        return "Нет"
    return "—"


def _fmt_ms(value: float | None) -> str:
    if value is None:
        return "—"
    return f"{value:.1f}"


def _fmt_bytes_ru(value: int | None) -> str:
    if value is None:
        return "н/д"
    if value < 1024:
        return f"{value} Б"
    if value < 1024 * 1024:
        return f"{value} Б ({value / 1024:.1f} КиБ)"
    return f"{value} Б ({value / (1024 * 1024):.2f} МиБ)"


_SUMMARY_SKIP_METRIC_KEYS = frozenset(
    {
        "conn_snapshots_sample",
        "growth_summary",
        "errors_sample",
        "echo_checks",
        "xhttp_rotations",
        "xhttp_scales",
        "xhttp_rotate_total",
        "blocked_by_protection",
        "blocked_by_protection_count",
        "failure_breakdown",
    }
)


def _scenario_xhttp_stats(result: ScenarioResult) -> tuple[int, int, int]:
    rot = int(getattr(result, "xhttp_rotations", 0) or 0)
    scl = int(getattr(result, "xhttp_scales", 0) or 0)
    tot = int(getattr(result, "xhttp_rotate_total", 0) or 0)
    metrics = result.metrics if isinstance(result.metrics, dict) else {}
    if not rot and metrics.get("xhttp_rotations"):
        rot = int(metrics.get("xhttp_rotations") or 0)
    if not scl and metrics.get("xhttp_scales"):
        scl = int(metrics.get("xhttp_scales") or 0)
    if not tot and metrics.get("xhttp_rotate_total"):
        tot = int(metrics.get("xhttp_rotate_total") or 0)
    if tot == 0 and (rot > 0 or scl > 0):
        tot = rot + scl
    return rot, scl, tot


def _fmt_metric_value(val: Any) -> str:
    """Format a scenario metric value cleanly without raw Python repr()."""
    if val is None:
        return "—"
    if isinstance(val, bool):
        return "да" if val else "нет"
    if isinstance(val, (int, float)):
        return str(val)
    if isinstance(val, str):
        return val
    if isinstance(val, (list, tuple)):
        if not val:
            return "—"
        if all(isinstance(x, (str, int, float, bool)) for x in val):
            joined = ", ".join(_fmt_metric_value(x) for x in val[:6])
            if len(val) > 6:
                joined += f" (+{len(val) - 6})"
            return joined
        return f"{len(val)} записей"
    if isinstance(val, dict):
        if not val:
            return "—"
        parts: list[str] = []
        for k, v in list(val.items())[:4]:
            if isinstance(v, dict):
                if "ok" in v:
                    obs = v.get("observed_ip_masked")
                    status_s = "ok" if v.get("ok") else "ошибка"
                    parts.append(f"{k}: {status_s}" + (f" ({obs})" if obs else ""))
                else:
                    parts.append(f"{k}: {len(v)} полей")
            else:
                parts.append(f"{k}={_fmt_metric_value(v)}")
        if len(val) > 4:
            parts.append(f"+{len(val) - 4}")
        return "; ".join(parts)
    return str(val)


class ReportBuilder:
    """Формирует self-contained HTML-отчёт, results.json и маскированные срезы логов."""

    def __init__(self, reports_root: Path | str, masker: SecretMasker) -> None:
        self.reports_root = Path(reports_root)
        self.masker = masker

    def _m(self, value: Any) -> str:
        if value is None:
            return ""
        return self.masker.mask_text(str(value))

    def _h(self, value: Any) -> str:
        return escape(self._m(value), quote=True)

    def _collect_anomalies(
        self,
        results: list[ScenarioResult],
        fuzz_anomalies: list[AnomalyFinding] | None,
    ) -> list[AnomalyFinding]:
        combined: list[AnomalyFinding] = []
        seen_from_results: set[tuple[Any, ...]] = set()

        def _full_key(an: AnomalyFinding) -> tuple[Any, ...]:
            try:
                details_sig = json.dumps(an.details, sort_keys=True, ensure_ascii=False, default=str)
            except Exception:
                details_sig = str(an.details)
            return (
                an.scenario,
                an.kind,
                an.severity,
                an.message,
                an.ts,
                an.seed,
                an.step,
                an.event,
                details_sig,
            )

        # Preserve every anomaly recorded by scenarios (even if multiple
        # distinct events share the same millisecond timestamp).
        for r in results:
            for an in r.anomalies:
                combined.append(an)
                seen_from_results.add(_full_key(an))

        # Only deduplicate fuzz_anomalies that were already attached to results.
        for an in list(fuzz_anomalies or []):
            key = _full_key(an)
            if key in seen_from_results:
                continue
            seen_from_results.add(key)
            combined.append(an)
        return combined

    @staticmethod
    def _is_incomplete(meta: RunMetadata) -> bool:
        return bool(getattr(meta, "incomplete_run", False)) or not bool(
            getattr(meta, "proxy_route_verified", True)
        )

    @staticmethod
    def _resolve_active_proxy(meta: RunMetadata) -> tuple[str, str]:
        caps = meta.capabilities if isinstance(meta.capabilities, dict) else {}
        name = str(
            getattr(meta, "active_proxy_name", "") or caps.get("active_proxy_name") or ""
        ).strip()
        reason = str(
            getattr(meta, "active_proxy_reason", "")
            or caps.get("active_proxy_reason")
            or ""
        ).strip()
        return name, reason

    def _verdict_banner(
        self, meta: RunMetadata, results: list[ScenarioResult]
    ) -> tuple[str, str]:
        has_fail = any(r.status == Status.FAIL for r in results)
        has_config_rollback_err = bool(
            getattr(meta, "unremovable_temp_rules", None)
            or getattr(meta, "config_rollback_error", "")
        )
        if meta.total_leaks > 0:
            code = meta.exit_code if meta.exit_code else 2
            return (
                "fail",
                f"НАЙДЕНО {meta.total_leaks} УТЕЧЕК РФ ЧЕРЕЗ МОСТ • Код выхода: {code}",
            )
        if self._is_incomplete(meta):
            raw_verdict = self._m(str(getattr(meta, "verdict", "") or "").strip())
            if not raw_verdict or "УТЕЧЕК НЕТ" in raw_verdict.upper():
                if has_fail or meta.exit_code != 0:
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
            if raw_verdict.upper().startswith("ВЕРДИКТ:"):
                raw_verdict = raw_verdict[len("ВЕРДИКТ:") :].strip()
            code = meta.exit_code if meta.exit_code else (1 if has_config_rollback_err else 0)
            return ("warn", f"{raw_verdict} • Код выхода: {code}")
        if has_config_rollback_err:
            code = meta.exit_code if meta.exit_code else 1
            if has_fail:
                return (
                    "fail",
                    f"УТЕЧЕК НЕТ, НО ЕСТЬ ОШИБКИ СЦЕНАРИЕВ И ОТКАТА ВРЕМЕННЫХ ПРАВИЛ • Код выхода: {code}",
                )
            return (
                "fail",
                f"УТЕЧЕК НЕТ, НО ОШИБКА ОТКАТА ВРЕМЕННЫХ ПРАВИЛ • Код выхода: {code}",
            )
        if meta.policy_rollback_ok is False:
            code = meta.exit_code if meta.exit_code else 1
            return (
                "fail",
                f"УТЕЧЕК НЕТ, НО ОШИБКА ОТКАТА ПОЛИТИКИ HKLM • Код выхода: {code}",
            )
        if has_fail or meta.exit_code != 0:
            code = meta.exit_code if meta.exit_code else 1
            return (
                "warn",
                f"УТЕЧЕК НЕТ, НО ЕСТЬ ОШИБКИ СЦЕНАРИЕВ • Код выхода: {code}",
            )
        return ("pass", f"УТЕЧЕК НЕТ • Код выхода: {meta.exit_code}")

    def _render_capabilities_summary(self, capabilities: dict[str, Any]) -> str:
        if not capabilities:
            return ""
        masked_caps = self.masker.mask_value(capabilities)
        if not isinstance(masked_caps, dict):
            return ""
        parts: list[str] = []
        if "running" in masked_caps:
            parts.append(f"перехват={'ВКЛ' if masked_caps.get('running') else 'ВЫКЛ'}")
        if "ru_protection" in masked_caps:
            parts.append(f"ru_protection={'ВКЛ' if masked_caps.get('ru_protection') else 'ВЫКЛ'}")
        if "driver" in masked_caps:
            parts.append(f"драйвер={'OK' if masked_caps.get('driver') else 'НЕТ'}")
        if masked_caps.get("active_proxy_name"):
            parts.append(f"прокси_имя={masked_caps['active_proxy_name']}")
        if masked_caps.get("active_proxy_type"):
            parts.append(f"прокси={masked_caps['active_proxy_type']}")
        if masked_caps.get("bridge_ip_masked"):
            parts.append(f"мост={masked_caps['bridge_ip_masked']}")
        if not parts:
            return ""
        return (
            '<p class="muted small" style="margin: 10px 0 0;">'
            f"Параметры среды: {self._h(' • '.join(parts))}</p>"
        )

    def _render_header_card(
        self,
        meta: RunMetadata,
        results: list[ScenarioResult],
        total_protected_delta: int,
        xhttp_stats: dict[str, int] | None = None,
        total_blocked_by_protection: int = 0,
    ) -> str:
        verdict_cls, verdict_title = self._verdict_banner(meta, results)
        if meta.policy_rollback_ok is True:
            rollback_html = '<span class="pill pass">Чисто</span>'
        elif meta.policy_rollback_ok is False:
            rollback_html = '<span class="pill fail">Ошибка отката</span>'
        else:
            rollback_html = '<span class="pill skip">Не применялось</span>'

        all_leaks = [lk for r in results for lk in r.leaks]
        total_confirmations = sum(
            max(1, int(getattr(lk, "confirmations", 1) or 1), len(lk.sources or []))
            for lk in all_leaks
        )
        is_incomplete = self._is_incomplete(meta)
        if meta.total_leaks > 0:
            leaks_style = "color: var(--fail);"
            conf_val = max(total_confirmations, meta.total_leaks)
            leaks_note = f"уникальных: {meta.total_leaks} • подтверждений: {conf_val}"
        elif is_incomplete:
            leaks_style = "color: var(--warn);"
            leaks_note = "проверка неполная"
        else:
            leaks_style = "color: var(--pass);"
            leaks_note = "целевой порог: 0"

        proxy_name, proxy_reason = self._resolve_active_proxy(meta)
        proxy_type = ""
        if isinstance(meta.capabilities, dict):
            proxy_type = str(meta.capabilities.get("active_proxy_type") or "").strip()
        if proxy_name:
            proxy_value_html = self._h(proxy_name)
            sub_parts = [p for p in (proxy_reason, proxy_type) if p]
            proxy_sub_html = (
                self._h(" • ".join(sub_parts)) if sub_parts else "активный выход"
            )
        else:
            proxy_value_html = '<span style="color: var(--warn);">не выбран</span>'
            proxy_sub_html = (
                self._h(proxy_reason) if proxy_reason else "прокси не определён"
            )

        prot_str = f"{total_protected_delta:+d}" if total_protected_delta else "0"
        caps_html = self._render_capabilities_summary(meta.capabilities)
        xhttp_html = ""
        if xhttp_stats and int(xhttp_stats.get("xhttp_rotate_total") or 0) > 0:
            xhttp_html = (
                '<p class="muted small" style="margin: 6px 0 0;">'
                f"XHTTP-ротации (vless.xhttp.rotate): всего {int(xhttp_stats['xhttp_rotate_total'])} "
                f"(rotate={int(xhttp_stats.get('xhttp_rotations') or 0)}, "
                f"scale={int(xhttp_stats.get('xhttp_scales') or 0)})</p>"
            )
        blocked_html = ""
        if total_blocked_by_protection > 0:
            blocked_html = (
                '<p class="small" style="margin: 6px 0 0; color: var(--pass);">'
                f"✓ Заблокировано защитой Ashgate: {total_blocked_by_protection} "
                "(позитивный сигнал, не утечка)</p>"
            )
        leftover_html = ""
        leftover_rules = list(getattr(meta, "unremovable_temp_rules", None) or [])
        rollback_err = str(getattr(meta, "config_rollback_error", "") or "").strip()
        if leftover_rules or rollback_err:
            rule_lis = "".join(
                "<li><span class='mono'>"
                + self._h(str(r.get("process") or ""))
                + "</span>"
                + (
                    f" (прокси «{self._h(str(r.get('proxy')))}»)"
                    if r.get("proxy")
                    else ""
                )
                + "</li>"
                for r in leftover_rules
            )
            err_p = (
                f"<div class='small' style='margin-top:6px;'>{self._h(rollback_err)}</div>"
                if rollback_err
                else ""
            )
            leftover_html = (
                '<div style="margin-top: 12px; padding: 12px 14px; border-radius: 10px; '
                'border: 1px solid var(--fail); background: rgba(239, 68, 68, 0.12);">'
                '<strong style="color: var(--fail);">'
                "Требуется ручная очистка в Ashgate UI (Приложения / Правила):"
                "</strong>"
                + (f"<ul style='margin:6px 0 0 18px;'>{rule_lis}</ul>" if rule_lis else "")
                + err_p
                + "</div>"
            )

        return f"""
<section class="card">
  <h1>Отчёт стресс-теста и проверки утечек Ashgate</h1>
  <p class="subtitle" style="margin: 0 0 14px;">
    Прогон <span class="mono">{self._h(meta.run_id)}</span> •
    Режим: <strong>{self._h(meta.mode)}</strong> •
    Сценариев: <strong>{len(results)}</strong>
  </p>
  <div class="verdict {verdict_cls} verdict-{verdict_cls}">ВЕРДИКТ: {self._h(verdict_title)}</div>
  <div class="grid" style="margin-top: 16px;">
    <div class="metric">
      <div class="label">Версия Ashgate</div>
      <div class="value" style="font-size: 20px;">{self._h(meta.ashgate_version or '—')}</div>
      <div class="muted small">сборка {self._h(meta.ashgate_build or '—')}</div>
    </div>
    <div class="metric">
      <div class="label">Выбранный прокси</div>
      <div class="value" style="font-size: 20px;">{proxy_value_html}</div>
      <div class="muted small">{proxy_sub_html}</div>
    </div>
    <div class="metric">
      <div class="label">Длительность</div>
      <div class="value" style="font-size: 20px;">{meta.duration_sec:.2f} с</div>
      <div class="muted small mono">{self._h(meta.started_at)} → {self._h(meta.finished_at)}</div>
    </div>
    <div class="metric">
      <div class="label">Утечки РФ через мост</div>
      <div class="value" style="{leaks_style}">{meta.total_leaks}</div>
      <div class="muted small">{leaks_note}</div>
    </div>
    <div class="metric">
      <div class="label">Прирост protectedCount</div>
      <div class="value">{self._h(prot_str)}</div>
      <div class="muted small">сумма по сценариям</div>
    </div>
    <div class="metric">
      <div class="label">Seed</div>
      <div class="value" style="font-size: 20px;">{self._h(meta.seed)}</div>
      <div class="muted small">воспроизводимость</div>
    </div>
    <div class="metric">
      <div class="label">Откат политик HKLM</div>
      <div class="value" style="font-size: 18px; margin-top: 4px;">{rollback_html}</div>
      <div class="muted small">проверка после --launch</div>
    </div>
  </div>
  <div style="margin-top: 14px;">
    <span class="muted small">Команда повтора:</span>
    <pre class="log" style="margin-top: 6px; padding: 8px 12px;">{self._h(meta.replay_cmd)}</pre>
  </div>
  {caps_html}
  {xhttp_html}
  {blocked_html}
  {leftover_html}
</section>
""".strip()

    def _render_incomplete_alert(self, meta: RunMetadata) -> str:
        if not self._is_incomplete(meta):
            return ""
        reason = str(getattr(meta, "incomplete_reason", "") or "").strip()
        if not reason:
            reason = (
                "Маршрут тестового клиента через прокси не установлен — "
                "проверка утечек РФ неполная"
            )
        return f"""
<section class="card" style="border-color: rgba(240, 180, 41, 0.7);">
  <div class="verdict warn verdict-warn" style="margin: 0;">
    ⚠ ПРОГОН НЕПОЛНЫЙ: {self._h(reason)}
  </div>
</section>
""".strip()

    def _format_metrics_summary(self, result: ScenarioResult) -> str:
        parts: list[str] = []
        if result.apply_ms is not None:
            parts.append(f"apply={result.apply_ms} мс")
        if getattr(result, "probe_noise_count", 0) > 0:
            parts.append(f"шум проб={result.probe_noise_count}")
        blocked_n = int(
            getattr(result, "blocked_by_protection_count", 0)
            or result.metrics.get("blocked_by_protection_count")
            or 0
        )
        if blocked_n > 0:
            parts.append(f"заблокировано защитой={blocked_n}")
        if getattr(result, "quic_fallback_used", False):
            parts.append("QUIC=fallback")
        x_rot, x_scl, x_tot = _scenario_xhttp_stats(result)
        if x_tot > 0:
            parts.append(f"xhttp_rotate={x_tot} (rotate={x_rot}, scale={x_scl})")
        shown = 0
        for k, v in result.metrics.items():
            if k in _SUMMARY_SKIP_METRIC_KEYS or k in ("probe_noise_count", "quic_fallback_used"):
                continue
            if v is None or v == "" or v == []:
                continue
            parts.append(f"{k}={_fmt_metric_value(v)}")
            shown += 1
            if shown >= 5:
                break
        return self._m(", ".join(parts)) if parts else "—"

    def _render_scenarios_table(self, results: list[ScenarioResult]) -> str:
        rows: list[str] = []
        for r in results:
            cls = r.status.value.lower()
            lat = f"{_fmt_ms(r.p50_ms)} / {_fmt_ms(r.p95_ms)} / {_fmt_ms(r.p99_ms)}"
            prot = f"{r.protected_delta:+d}" if r.protected_delta else "0"
            ru_cls = ' style="color: var(--fail); font-weight: 700;"' if r.ru_via_proxy_delta > 0 else ""
            err_cls = ' style="color: var(--fail); font-weight: 700;"' if r.errors_count > 0 else ""
            noise_n = int(getattr(r, "probe_noise_count", 0) or 0)
            err_display = str(r.errors_count)
            if noise_n > 0:
                err_display += f' <span class="muted small">(+{noise_n} шум)</span>'
            rows.append(
                "<tr>"
                f"<td><strong>{self._h(r.title_ru or r.name)}</strong>"
                f'<div class="muted small mono">{self._h(r.name)}</div></td>'
                f'<td><span class="pill {cls}">{self._h(r.status.value)}</span></td>'
                f"<td>{r.duration_sec:.2f} с</td>"
                f"<td{ru_cls}>{r.ru_via_proxy_delta}</td>"
                f"<td>{self._h(prot)}</td>"
                f'<td class="mono">{self._h(lat)}</td>'
                f"<td{err_cls}>{err_display}</td>"
                f'<td class="small">{self._h(self._format_metrics_summary(r))}</td>'
                "</tr>"
            )
        body = "\n".join(rows) if rows else '<tr><td colspan="8" class="muted">Сценарии не запускались.</td></tr>'
        return f"""
<section class="card">
  <h2>Сводка по сценариям</h2>
  <div style="overflow-x: auto;">
    <table>
      <thead>
        <tr>
          <th>Сценарий</th>
          <th>Статус</th>
          <th>Время</th>
          <th>ruViaProxy</th>
          <th>protected</th>
          <th>p50 / p95 / p99 (мс)</th>
          <th>Ошибки</th>
          <th>Ключевые цифры / apply_ms</th>
        </tr>
      </thead>
      <tbody>
        {body}
      </tbody>
    </table>
  </div>
</section>
""".strip()

    def _render_leaks_section(
        self, leaks: list[LeakFinding], meta: RunMetadata | None = None
    ) -> str:
        if not leaks:
            if meta is not None and self._is_incomplete(meta):
                return """
<section class="card" style="border-color: rgba(240, 180, 41, 0.7);">
  <h2>Обнаруженные утечки РФ</h2>
  <div class="verdict warn verdict-warn">⚠ Утечки не проверялись полноценно: маршрут тестового клиента через прокси не был установлен.</div>
</section>
""".strip()
            return """
<section class="card">
  <h2>Обнаруженные утечки РФ</h2>
  <div class="verdict pass verdict-pass">Утечек российского трафика через зарубежный мост не обнаружено.</div>
</section>
""".strip()

        total_confirmations = sum(
            max(1, int(getattr(lk, "confirmations", 1) or 1), len(lk.sources or []))
            for lk in leaks
        )
        cards: list[str] = []
        for lk in leaks:
            where = lk.domain
            if lk.dest and lk.dest != lk.domain:
                where = f"{lk.domain} ({lk.dest})" if lk.domain else lk.dest
            where_display = where or "неизвестно"
            proto_str = (lk.proto or "").strip().upper() or "н/д"
            pid_str = str(lk.process_pid) if getattr(lk, "process_pid", 0) > 0 else "—"
            if lk.bytes_up is not None or lk.bytes_down is not None:
                traffic_str = f"↑ {_fmt_bytes_ru(lk.bytes_up)} / ↓ {_fmt_bytes_ru(lk.bytes_down)}"
            else:
                traffic_str = "н/д"
            conf_count = max(
                1,
                int(getattr(lk, "confirmations", 1) or 1),
                len(lk.sources or []),
            )
            src_items = list(lk.sources or []) or ([lk.source] if lk.source else [])
            conf_str = (
                f"{conf_count} источн.: {', '.join(src_items)}"
                if src_items
                else f"{conf_count} источн."
            )
            first_seen_html = ""
            if getattr(lk, "first_seen", ""):
                first_seen_html = (
                    f'<div><span class="muted">first_seen:</span> '
                    f'<span class="mono">{self._h(lk.first_seen)}</span></div>'
                )
            raw_html = ""
            if lk.raw_line:
                raw_html = (
                    '<div style="margin-top: 10px;">'
                    '<div class="muted small" style="margin-bottom: 4px;">Сырая строка:</div>'
                    f'<pre class="log">{self._h(lk.raw_line)}</pre>'
                    "</div>"
                )
            cards.append(
                '<article class="card" style="margin-top: 12px; border-color: rgba(229, 83, 75, 0.55);">'
                '<div style="display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 10px;">'
                f'<span class="pill fail">{self._h(lk.scenario or "unknown")}</span>'
                f'<span class="mono" style="font-weight: 700;">{self._h(where_display)}</span>'
                f'<span class="pill warn">Протокол: {self._h(proto_str)}</span>'
                f'<span class="pill skip">Подтверждения: {self._h(conf_count)}</span>'
                "</div>"
                '<div class="grid small" style="gap: 8px 16px;">'
                f'<div><span class="muted">Процесс:</span> <span class="mono">{self._h(lk.process or "—")}</span></div>'
                f'<div><span class="muted">PID:</span> <span class="mono">{self._h(pid_str)}</span></div>'
                f'<div><span class="muted">Протокол:</span> <span class="mono">{self._h(proto_str)}</span></div>'
                f'<div><span class="muted">Трафик:</span> <span class="mono">{self._h(traffic_str)}</span></div>'
                f'<div><span class="muted">Прокси:</span> <span class="mono">{self._h(lk.proxy or "—")}</span></div>'
                f'<div><span class="muted">Подтверждения:</span> <span class="mono">{self._h(conf_str)}</span></div>'
                f'<div><span class="muted">Причина:</span> {self._h(lk.reason or "—")}</div>'
                f"{first_seen_html}"
                f'<div><span class="muted">Время (UTC):</span> <span class="mono">{self._h(lk.ts)}</span></div>'
                "</div>"
                f"{raw_html}"
                "</article>"
            )
        return f"""
<section class="card" style="border-color: rgba(229, 83, 75, 0.7);">
  <h2>Обнаруженные утечки РФ ({len(leaks)})</h2>
  <p class="small" style="margin: 0 0 12px;">
    <strong>Уникальных соединений с утечкой: {len(leaks)}</strong> •
    <strong>Подтверждений из источников: {total_confirmations}</strong>
  </p>
  <div class="verdict fail" style="margin-bottom: 14px;">
    ⚠ Зафиксирован выход российского трафика через мост! ТСПУ видит обращение зарубежного IP моста к российскому ресурсу — высокий риск блокировки IP моста.
  </div>
  {"".join(cards)}
</section>
""".strip()

    def _render_blocked_section(self, blocked_items: list[dict[str, Any]]) -> str:
        if not blocked_items:
            return ""
        rows: list[str] = []
        for item in blocked_items:
            dest_s = str(item.get("dest") or item.get("domain") or "—")
            proc_s = str(item.get("process") or "—")
            pid_v = int(item.get("process_pid") or 0)
            pid_s = str(pid_v) if pid_v > 0 else "—"
            proto_s = str(item.get("proto") or "—")
            reason_s = str(item.get("reason") or "—")
            srcs = [str(s) for s in (item.get("sources") or []) if s]
            src_s = ", ".join(srcs) if srcs else "—"
            ts_s = str(item.get("ts") or "—")
            rows.append(
                "<tr>"
                f'<td class="mono small">{self._h(item.get("scenario") or "ru_traffic")}</td>'
                f'<td class="mono small">{self._h(dest_s)}</td>'
                f'<td class="mono small">{self._h(proc_s)} (PID {self._h(pid_s)})</td>'
                f'<td class="mono small">{self._h(proto_s)}</td>'
                f"<td>{self._h(reason_s)}</td>"
                f'<td class="mono small">{self._h(src_s)}</td>'
                f'<td class="mono small">{self._h(ts_s)}</td>'
                "</tr>"
            )
        return f"""
<section class="card" style="border-color: rgba(46, 160, 67, 0.55);">
  <h2>Заблокировано защитой ({len(blocked_items)})</h2>
  <div class="verdict pass verdict-pass" style="margin-bottom: 12px;">
    ✓ Защита Ashgate заблокировала нежелательные соединения (0 Б передано через мост) — это позитивный сигнал, не утечка.
  </div>
  <div style="overflow-x: auto;">
    <table>
      <thead>
        <tr>
          <th>Сценарий</th>
          <th>Назначение</th>
          <th>Процесс</th>
          <th>Протокол</th>
          <th>Причина / статус</th>
          <th>Источники</th>
          <th>Время (UTC)</th>
        </tr>
      </thead>
      <tbody>
        {"".join(rows)}
      </tbody>
    </table>
  </div>
</section>
""".strip()

    def _render_anomalies_section(self, anomalies: list[AnomalyFinding]) -> str:
        if not anomalies:
            return """
<section class="card">
  <h2>Расхождения классификации и аномалии</h2>
  <p class="muted" style="margin: 0;">Расхождений классификации и аномалий не зафиксировано.</p>
</section>
""".strip()

        rows: list[str] = []
        for an in anomalies:
            sev_upper = (an.severity or "WARN").upper()
            pill_cls = "fail" if sev_upper in ("FAIL", "ERROR") else "warn"
            seed_step = []
            if an.seed is not None:
                seed_step.append(f"seed={an.seed}")
            if an.step is not None:
                seed_step.append(f"шаг={an.step}")
            seed_step_str = ", ".join(seed_step) if seed_step else "—"
            details_str = (
                self.masker.mask_json(an.details, ensure_ascii=False)
                if an.details
                else "—"
            )
            rows.append(
                "<tr>"
                f'<td><span class="pill {pill_cls}">{self._h(sev_upper)}</span></td>'
                f"<td>{self._h(an.scenario)}</td>"
                f'<td class="mono small">{self._h(an.kind)}</td>'
                f'<td class="mono small">{self._h(seed_step_str)}</td>'
                f'<td class="mono small">{self._h(an.event or "—")}</td>'
                f"<td>{self._h(an.message)}</td>"
                f'<td class="mono small">{escape(details_str, quote=True)}</td>'
                f'<td class="mono small">{self._h(an.ts)}</td>'
                "</tr>"
            )

        return f"""
<section class="card">
  <h2>Расхождения классификации и аномалии ({len(anomalies)})</h2>
  <div style="overflow-x: auto;">
    <table>
      <thead>
        <tr>
          <th>Уровень</th>
          <th>Сценарий</th>
          <th>Тип</th>
          <th>Seed / Шаг</th>
          <th>Событие</th>
          <th>Сообщение</th>
          <th>Детали</th>
          <th>Время (UTC)</th>
        </tr>
      </thead>
      <tbody>
        {"".join(rows)}
      </tbody>
    </table>
  </div>
</section>
""".strip()

    def _render_charts_section(
        self, results: list[ScenarioResult], perf_samples: list[PerfSample]
    ) -> str:
        latency_series = [
            {
                "scenario": self._m(r.title_ru or r.name),
                "p50_ms": r.p50_ms,
                "p95_ms": r.p95_ms,
                "p99_ms": r.p99_ms,
            }
            for r in results
        ]
        latency_svg = render_latency_svg(latency_series)

        masked_samples = [
            self.masker.mask_value(ps.to_dict()) for ps in perf_samples
        ]
        ts_svg = render_timeseries_svg(masked_samples)

        return f"""
<section class="card">
  <h2>Графики производительности и ресурсов</h2>
  <div class="chart">{latency_svg}</div>
  <div class="chart" style="margin-top: 18px;">{ts_svg}</div>
</section>
""".strip()

    def _render_scenario_cards(self, results: list[ScenarioResult]) -> str:
        if not results:
            return ""
        cards: list[str] = []
        for r in results:
            cls = r.status.value.lower()
            is_issue = r.status in (Status.FAIL, Status.WARN)
            open_attr = " open" if is_issue else ""

            pills: list[str] = [
                f'<span class="pill {"fail" if r.ru_via_proxy_delta > 0 else "pass"}">ruViaProxy Δ: {r.ru_via_proxy_delta}</span>',
                f'<span class="pill skip">protected Δ: {r.protected_delta:+d}</span>',
                f'<span class="pill {"fail" if r.errors_count > 0 else "skip"}">Ошибки: {r.errors_count}</span>',
            ]
            noise_n = int(getattr(r, "probe_noise_count", 0) or 0)
            if noise_n > 0:
                pills.append(f'<span class="pill skip">Шум проб: {noise_n}</span>')
            blocked_n = int(
                getattr(r, "blocked_by_protection_count", 0)
                or r.metrics.get("blocked_by_protection_count")
                or 0
            )
            if blocked_n > 0:
                pills.append(
                    f'<span class="pill pass">Заблокировано защитой: {blocked_n}</span>'
                )
            if getattr(r, "quic_fallback_used", False):
                pills.append('<span class="pill warn">QUIC: fallback (без aioquic)</span>')
            x_rot, x_scl, x_tot = _scenario_xhttp_stats(r)
            if x_tot > 0:
                pills.append(
                    f'<span class="pill skip">XHTTP rotate: {x_tot} (rotate={x_rot}, scale={x_scl})</span>'
                )
            if r.p50_ms is not None or r.p95_ms is not None or r.p99_ms is not None:
                pills.append(
                    f'<span class="pill skip">p50/p95/p99: {self._h(_fmt_ms(r.p50_ms))}/'
                    f'{self._h(_fmt_ms(r.p95_ms))}/{self._h(_fmt_ms(r.p99_ms))} мс</span>'
                )
            if r.apply_ms is not None:
                pills.append(f'<span class="pill skip">apply_ms: {r.apply_ms} мс</span>')
            for mk, mv in r.metrics.items():
                if mk in _SUMMARY_SKIP_METRIC_KEYS or mk in ("probe_noise_count", "quic_fallback_used"):
                    continue
                if mv is None or mv == "" or mv == []:
                    continue
                pills.append(f'<span class="pill skip">{self._h(mk)}: {self._h(_fmt_metric_value(mv))}</span>')

            breakdown_block = ""
            fb = r.metrics.get("failure_breakdown") if isinstance(r.metrics, dict) else None
            if isinstance(fb, dict):
                by_tgt = fb.get("by_target_type") or {}
                by_kind = fb.get("errors_by_kind") or {}
                tgt_rows: list[str] = []
                for key, label in (
                    ("ru_direct", "RU напрямую"),
                    ("foreign_bridge", "Зарубежные через мост"),
                ):
                    tb = by_tgt.get(key)
                    if isinstance(tb, dict):
                        ek = tb.get("errors_by_kind") or {}
                        ek_s = ", ".join(
                            f"{k}={int(v)}" for k, v in ek.items() if int(v or 0) > 0
                        ) or "—"
                        tgt_rows.append(
                            "<tr>"
                            f"<td>{self._h(label)}</td>"
                            f'<td class="mono">{int(tb.get("ok") or 0)}</td>'
                            f'<td class="mono">{int(tb.get("error") or 0)}</td>'
                            f'<td class="mono">{int(tb.get("timeout") or 0)}</td>'
                            f'<td class="mono">{float(tb.get("error_rate_pct") or 0.0):.1f}%</td>'
                            f'<td class="mono small">{self._h(ek_s)}</td>'
                            "</tr>"
                        )
                kind_pills = " ".join(
                    f'<span class="pill {"warn" if int(v or 0) > 0 else "skip"}">'
                    f'{self._h(k)}: {int(v or 0)}</span>'
                    for k, v in by_kind.items()
                )
                if tgt_rows or kind_pills:
                    tgt_table = ""
                    if tgt_rows:
                        tgt_table = (
                            '<div style="overflow-x: auto; margin-top: 8px;">'
                            "<table><thead><tr>"
                            "<th>Тип цели</th><th>OK</th><th>Сбои</th><th>Timeout</th><th>Доля сбоев</th><th>По типам ошибок</th>"
                            "</tr></thead><tbody>"
                            + "".join(tgt_rows)
                            + "</tbody></table></div>"
                        )
                    breakdown_block = (
                        '<div style="margin-top: 12px;">'
                        '<div class="muted small" style="margin-bottom: 6px;">Разбивка сбоев нагрузки:</div>'
                        f'<div style="display: flex; flex-wrap: wrap; gap: 6px;">{kind_pills}</div>'
                        f"{tgt_table}"
                        "</div>"
                    )

            log_block = ""
            if is_issue or r.log_excerpt:
                if r.log_excerpt:
                    log_lines = "\n".join(self._m(line) for line in r.log_excerpt)
                    log_block = (
                        '<div style="margin-top: 12px;">'
                        '<div class="muted small" style="margin-bottom: 6px;">Фрагмент лога Ashgate:</div>'
                        f'<pre class="log">{escape(log_lines, quote=True)}</pre>'
                        "</div>"
                    )
                else:
                    log_block = (
                        '<p class="muted small" style="margin: 12px 0 0;">'
                        "Фрагмент лога Ashgate для этого сценария отсутствует.</p>"
                    )

            cards.append(
                f'<details class="scenario"{open_attr}>'
                "<summary>"
                '<span class="chevron">▸</span>'
                f'<span class="pill {cls}">{self._h(r.status.value)}</span>'
                f'<span class="summary-title">{self._h(r.title_ru or r.name)} '
                f'<span class="muted mono small">({self._h(r.name)})</span></span>'
                f'<span class="summary-meta">{r.duration_sec:.2f} с • утечек: {len(r.leaks)} • ошибок: {r.errors_count}</span>'
                "</summary>"
                '<div class="scenario-body">'
                f"<p><strong>Что делали:</strong> {self._h(r.what_done)}</p>"
                f"<p><strong>Что ожидали:</strong> {self._h(r.expected)}</p>"
                f"<p><strong>Что получили:</strong> {self._h(r.actual)}</p>"
                f'<div style="display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px;">{"".join(pills)}</div>'
                f"{breakdown_block}"
                f"{log_block}"
                "</div>"
                "</details>"
            )

        return f"""
<section class="card">
  <h2>Детали по сценариям</h2>
  {"".join(cards)}
</section>
""".strip()

    def _render_visits_table(self, visits: list[tuple[str, VisitRecord]]) -> str:
        if not visits:
            return """
<section class="card">
  <h2>Проверенные цели</h2>
  <p class="muted" style="margin: 0;">Записи посещённых целей отсутствуют.</p>
</section>
""".strip()

        rows: list[str] = []
        for _, v in visits:
            target_label = self._h(v.target)
            if v.ip_masked:
                target_label += f' <span class="muted mono small">({self._h(v.ip_masked)})</span>'
            if v.error:
                if v.actual_route == "blocked":
                    target_label += (
                        f'<div class="small" style="color: var(--pass);">'
                        f'<span class="pill pass">заблокировано защитой</span> '
                        f'{self._h(v.error)}</div>'
                    )
                elif getattr(v, "is_noise", False):
                    reason_tag = f" ({self._h(v.noise_reason)})" if getattr(v, "noise_reason", "") else ""
                    target_label += (
                        f'<div class="small muted"><span class="pill skip">шум</span> '
                        f'{self._h(v.error)}{reason_tag}</div>'
                    )
                else:
                    target_label += f'<div class="small" style="color: var(--fail);">{self._h(v.error)}</div>'

            disc_html = (
                '<span class="pill warn">Да</span>'
                if v.discrepancy
                else '<span class="muted">Нет</span>'
            )
            code_str = str(v.status_code) if v.status_code is not None else "—"
            lat_str = f"{v.latency_ms:.1f}" if v.latency_ms is not None else "—"

            rows.append(
                "<tr>"
                f'<td class="mono small">{target_label}</td>'
                f"<td>{self._h(v.source)}</td>"
                f'<td class="mono small">{self._h(v.protocol)}</td>'
                f"<td>{self._h(_fmt_bool_ru(v.expected_ru))}</td>"
                f"<td>{self._h(_fmt_bool_ru(v.api_ru))}</td>"
                f"<td>{self._h(_fmt_bool_ru(v.local_ru))}</td>"
                f'<td class="mono small">{self._h(v.actual_route)}</td>'
                f'<td class="mono">{self._h(code_str)}</td>'
                f'<td class="mono">{self._h(lat_str)}</td>'
                f"<td>{disc_html}</td>"
                "</tr>"
            )

        return f"""
<section class="card">
  <h2>Проверенные цели ({len(visits)})</h2>
  <div style="overflow-x: auto;">
    <table>
      <thead>
        <tr>
          <th>Домен / IP</th>
          <th>Источник</th>
          <th>Протокол</th>
          <th>Ожидалось РФ</th>
          <th>API /api/ru/classify</th>
          <th>Локальный rubypass</th>
          <th>Факт. маршрут</th>
          <th>HTTP-код</th>
          <th>Задержка мс</th>
          <th>Расхождение</th>
        </tr>
      </thead>
      <tbody>
        {"".join(rows)}
      </tbody>
    </table>
  </div>
</section>
""".strip()

    def _render_html(
        self,
        *,
        meta: RunMetadata,
        results: list[ScenarioResult],
        leaks: list[LeakFinding],
        anomalies: list[AnomalyFinding],
        perf_samples: list[PerfSample],
        visits: list[tuple[str, VisitRecord]],
        xhttp_stats: dict[str, int] | None = None,
        blocked_items: list[dict[str, Any]] | None = None,
    ) -> str:
        total_protected_delta = sum(r.protected_delta for r in results)
        total_blocked = len(blocked_items or []) or sum(
            int(
                getattr(r, "blocked_by_protection_count", 0)
                or (r.metrics.get("blocked_by_protection_count") if isinstance(r.metrics, dict) else 0)
                or 0
            )
            for r in results
        )
        sections = [
            self._render_header_card(
                meta,
                results,
                total_protected_delta,
                xhttp_stats=xhttp_stats,
                total_blocked_by_protection=total_blocked,
            ),
            self._render_incomplete_alert(meta),
            self._render_scenarios_table(results),
            self._render_leaks_section(leaks, meta=meta),
            self._render_blocked_section(blocked_items or []),
            self._render_anomalies_section(anomalies),
            self._render_charts_section(results, perf_samples),
            self._render_scenario_cards(results),
            self._render_visits_table(visits),
        ]
        html_doc = (
            "<!DOCTYPE html>\n"
            '<html lang="ru">\n'
            "<head>\n"
            '  <meta charset="utf-8">\n'
            '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
            f"  <title>Ashgate Stress &amp; Leak Report — {self._h(meta.run_id)}</title>\n"
            f"  <style>\n{REPORT_CSS}\n  </style>\n"
            "</head>\n"
            "<body>\n"
            '  <main class="layout">\n'
            + "\n".join(s for s in sections if s)
            + "\n  </main>\n"
            "</body>\n"
            "</html>\n"
        )
        # Финальная страховка от случайного попадания зарегистрированных секретов/IP моста.
        html_doc = self.masker._mask_registered_bridge_hosts(html_doc)
        html_doc = self.masker._mask_registered_secrets(html_doc)
        return html_doc

    def build_report(
        self,
        *,
        meta: RunMetadata,
        results: list[ScenarioResult],
        perf_samples: list[PerfSample],
        action_log: list[str],
        log_watcher: LogWatcher | None = None,
        fuzz_anomalies: list[AnomalyFinding] | None = None,
        run_dir_name: str | None = None,
    ) -> dict[str, Path]:
        """Создаёт каталог прогона и записывает 5 маскированных файлов отчёта."""
        folder_name = run_dir_name or datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        out_dir = self.reports_root / folder_name
        out_dir.mkdir(parents=True, exist_ok=True)

        all_leaks = [lk for r in results for lk in r.leaks]
        all_blocked: list[dict[str, Any]] = []
        for r in results:
            if isinstance(r.metrics, dict):
                for b_item in r.metrics.get("blocked_by_protection") or []:
                    if isinstance(b_item, dict):
                        entry = dict(b_item)
                        entry.setdefault("scenario", r.name)
                        all_blocked.append(entry)
        all_anomalies = self._collect_anomalies(results, fuzz_anomalies)
        all_visits = [(r.title_ru or r.name, v) for r in results for v in r.visits]

        agg_rot = sum(_scenario_xhttp_stats(r)[0] for r in results)
        agg_scl = sum(_scenario_xhttp_stats(r)[1] for r in results)
        agg_tot = sum(_scenario_xhttp_stats(r)[2] for r in results)
        xhttp_stats = {
            "xhttp_rotations": agg_rot,
            "xhttp_scales": agg_scl,
            "xhttp_rotate_total": agg_tot,
        }
        if log_watcher is not None:
            lw_stats = log_watcher.read_xhttp_rotation_stats()
            if lw_stats["xhttp_rotate_total"] >= xhttp_stats["xhttp_rotate_total"]:
                xhttp_stats = lw_stats

        html_path = out_dir / "report.html"
        html_content = self._render_html(
            meta=meta,
            results=results,
            leaks=all_leaks,
            anomalies=all_anomalies,
            perf_samples=perf_samples,
            visits=all_visits,
            xhttp_stats=xhttp_stats,
            blocked_items=all_blocked,
        )
        html_path.write_text(html_content, encoding="utf-8")

        actions_path = out_dir / "actions.log"
        masked_actions = [self._m(line) for line in action_log]
        actions_path.write_text(
            ("\n".join(masked_actions) + "\n") if masked_actions else "",
            encoding="utf-8",
        )

        if log_watcher is not None:
            jsonl_path, legacy_path = log_watcher.export_masked_slices(
                out_dir, self.masker
            )
        else:
            jsonl_path = out_dir / "ashgate-slice.jsonl"
            legacy_path = out_dir / "ashgate-slice.log"
            jsonl_path.write_text("", encoding="utf-8")
            legacy_path.write_text(
                self._m("# Автономный режим: срез ashgate.log не прикреплён.\n"),
                encoding="utf-8",
            )

        json_path = out_dir / "results.json"
        payload = {
            "meta": meta.to_dict(),
            "scenarios": [r.to_dict() for r in results],
            "leaks": [lk.to_dict() for lk in all_leaks],
            "blocked_by_protection": all_blocked,
            "anomalies": [an.to_dict() for an in all_anomalies],
            "perf_samples": [ps.to_dict() for ps in perf_samples],
            "visits": [v.to_dict() for _, v in all_visits],
            "xhttp_rotation_stats": xhttp_stats,
        }
        json_text = self.masker.mask_json(payload, indent=2) + "\n"
        json_path.write_text(json_text, encoding="utf-8")

        return {
            "dir": out_dir,
            "html": html_path,
            "actions_log": actions_path,
            "jsonl_slice": jsonl_path,
            "legacy_slice": legacy_path,
            "results_json": json_path,
        }
