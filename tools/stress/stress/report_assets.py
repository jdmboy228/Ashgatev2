"""CSS и offline-визуализации для HTML-отчёта стресс-теста.

Всё встроено: ни одного внешнего шрифта, скрипта или CDN-ссылки. Отчёт
открывается двойным щелчком без сети, остаётся читаемым на тёмном фоне и
нормально печатается.

Публичный API:

* :data:`REPORT_CSS` — стили отчёта (карточки, вердикты, статус-пилюли,
  раскрывающиеся сценарии, блоки логов, таблицы, печать);
* :func:`render_latency_svg` — сгруппированная столбчатая диаграмма
  p50/p95/p99 по сценариям;
* :func:`render_timeseries_svg` — панели CPU/RAM/handles/goroutines
  во времени с подписями min/max/peak.
"""

from __future__ import annotations

import math
from html import escape

__all__ = ["REPORT_CSS", "render_latency_svg", "render_timeseries_svg"]

# ---------------------------------------------------------------------------
# Палитра и шрифты (совпадают с CSS отчёта)
# ---------------------------------------------------------------------------

_CHART_FONT = "Segoe UI, Roboto, Arial, sans-serif"
_BG = "#0b0f14"
_PANEL = "#111823"
_PANEL_ALT = "#101823"
_BORDER = "#253243"
_TEXT = "#e6edf3"
_MUTED = "#8aa0b6"
_GRID = "#223040"
_ACCENT = "#4da3ff"
_PASS = "#2ea043"
_WARN = "#f0b429"
_FAIL = "#e5534b"

# ---------------------------------------------------------------------------
# CSS
# ---------------------------------------------------------------------------

REPORT_CSS: str = """
*, *::before, *::after { box-sizing: border-box; }

:root {
  color-scheme: dark;
  --bg: #0b0f14;
  --panel: #111823;
  --panel-2: #16202d;
  --border: #253243;
  --text: #e6edf3;
  --muted: #8aa0b6;
  --accent: #4da3ff;
  --pass: #2ea043;
  --pass-soft: rgba(46, 160, 67, 0.14);
  --warn: #f0b429;
  --warn-soft: rgba(240, 180, 41, 0.14);
  --fail: #e5534b;
  --fail-soft: rgba(229, 83, 75, 0.14);
  --skip: #8aa0b6;
  --skip-soft: rgba(138, 160, 182, 0.12);
  --radius: 14px;
  --mono: "Cascadia Mono", "Consolas", "SFMono-Regular", monospace;
}

html { background: var(--bg); }

body {
  margin: 0;
  padding: 28px clamp(12px, 4vw, 48px) 72px;
  background:
    radial-gradient(1200px 600px at 15% -10%, rgba(77, 163, 255, 0.10), transparent 60%),
    radial-gradient(900px 500px at 95% 0%, rgba(46, 160, 67, 0.07), transparent 55%),
    var(--bg);
  color: var(--text);
  font: 15px/1.55 "Segoe UI", Roboto, Arial, sans-serif;
  -webkit-font-smoothing: antialiased;
}

a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }

h1, h2, h3 { line-height: 1.25; margin: 0 0 0.5em; }
h1 { font-size: clamp(22px, 3vw, 32px); letter-spacing: -0.01em; }
h2 { font-size: 20px; }
h3 { font-size: 16px; }

.subtitle, .muted { color: var(--muted); }
.mono { font-family: var(--mono); }
.small { font-size: 13px; }

.layout {
  max-width: 1180px;
  margin: 0 auto;
  display: flex;
  flex-direction: column;
  gap: 18px;
}

.card {
  background: linear-gradient(180deg, var(--panel), var(--panel-2));
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 18px 20px;
  box-shadow: 0 12px 32px rgba(0, 0, 0, 0.28);
  break-inside: avoid;
}

.grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 14px;
}

.metric .value {
  font-size: 26px;
  font-weight: 650;
  font-variant-numeric: tabular-nums;
  letter-spacing: -0.01em;
}

.metric .label {
  color: var(--muted);
  font-size: 12px;
  text-transform: uppercase;
  letter-spacing: 0.06em;
}

/* Вердикт прогона */
.verdict {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 10px 16px;
  padding: 16px 20px;
  border-radius: 12px;
  border: 1px solid var(--border);
  font-weight: 600;
  font-size: 17px;
}
.verdict.pass { background: var(--pass-soft); border-color: rgba(46, 160, 67, 0.55); color: #7ee2a0; }
.verdict.fail { background: var(--fail-soft); border-color: rgba(229, 83, 75, 0.55); color: #ff9d96; }
.verdict.warn { background: var(--warn-soft); border-color: rgba(240, 180, 41, 0.55); color: #ffd479; }
.verdict.skip,
.verdict.unknown { background: var(--skip-soft); border-color: rgba(138, 160, 182, 0.45); color: var(--muted); }

/* Статус-пилюли PASS/FAIL/WARN/SKIP */
.pill {
  display: inline-block;
  padding: 2px 10px;
  border-radius: 999px;
  border: 1px solid var(--border);
  font-size: 12px;
  font-weight: 700;
  letter-spacing: 0.06em;
  line-height: 1.6;
  white-space: nowrap;
}
.pill.pass { color: #7ee2a0; background: var(--pass-soft); border-color: rgba(46, 160, 67, 0.55); }
.pill.fail { color: #ff9d96; background: var(--fail-soft); border-color: rgba(229, 83, 75, 0.55); }
.pill.warn { color: #ffd479; background: var(--warn-soft); border-color: rgba(240, 180, 41, 0.55); }
.pill.skip,
.pill.unknown { color: var(--muted); background: var(--skip-soft); border-color: rgba(138, 160, 182, 0.45); }

/* Раскрывающиеся карточки сценариев */
details.scenario {
  border: 1px solid var(--border);
  border-radius: 12px;
  background: var(--panel);
  overflow: hidden;
}
details.scenario + details.scenario { margin-top: 10px; }
details.scenario > summary {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 12px 16px;
  cursor: pointer;
  list-style: none;
  font-weight: 600;
}
details.scenario > summary::-webkit-details-marker { display: none; }
details.scenario > summary:hover { background: rgba(77, 163, 255, 0.06); }
details.scenario[open] > summary { border-bottom: 1px solid var(--border); }
.summary-title { flex: 1 1 auto; }
.summary-meta { color: var(--muted); font-weight: 400; font-size: 13px; }
.chevron { color: var(--muted); transition: transform 0.15s ease; }
details[open] .chevron { transform: rotate(90deg); }
.scenario-body { padding: 14px 16px 16px; }

/* Логи и вывод команд */
pre.log, .log {
  margin: 0;
  padding: 12px 14px;
  max-height: 420px;
  overflow: auto;
  background: #080d13;
  border: 1px solid var(--border);
  border-radius: 10px;
  color: #c9d7e4;
  font: 12.5px/1.5 var(--mono);
  white-space: pre-wrap;
  word-break: break-word;
  tab-size: 3;
}

/* Таблицы */
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 14px;
  font-variant-numeric: tabular-nums;
}
th, td {
  padding: 8px 10px;
  border-bottom: 1px solid var(--border);
  text-align: left;
  vertical-align: top;
}
th {
  color: var(--muted);
  font-size: 12px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.05em;
}
tbody tr:hover { background: rgba(77, 163, 255, 0.06); }
tbody tr:last-child td { border-bottom: none; }

/* Графики */
.chart { margin-top: 12px; }
.chart svg { display: block; width: 100%; height: auto; }

/* Печать */
@media (max-width: 640px) {
  body { padding: 16px 10px 40px; }
  .card { padding: 14px; }
  .verdict { font-size: 15px; }
}

@media print {
  :root { color-scheme: light; }
  html, body {
    background: #ffffff;
    color: #111111;
    padding: 0;
    font-size: 11pt;
  }
  .card, details.scenario {
    background: #ffffff;
    color: #111111;
    border-color: #c4c4c4;
    box-shadow: none;
  }
  .muted, .subtitle, .summary-meta, th { color: #555555; }
  pre.log, .log {
    background: #f5f5f5;
    color: #111111;
    border-color: #cccccc;
    max-height: none;
  }
  details.scenario { break-inside: avoid; }
  details.scenario .scenario-body { display: block; }
  a { color: #111111; text-decoration: underline; }
}
""".strip()

# ---------------------------------------------------------------------------
# Общие помощники
# ---------------------------------------------------------------------------


def _as_float(value: object) -> float | None:
    """Аккуратно приводит число/строку к ``float``; иначе ``None``."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip().replace(",", "."))
        except ValueError:
            return None
    return None


def _fmt(value: float, digits: int | None = None) -> str:
    """Короткое число для осей и подписей: ``12.5``, ``45``, ``4096``."""
    if digits is None:
        digits = 1 if abs(value) < 100 else 0
    text = f"{value:.{digits}f}"
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return text or "0"


def _nice_ceiling(value: float) -> float:
    """Округляет верхнюю границу оси до «красивого» значения."""
    if value <= 0:
        return 1.0
    exponent = math.floor(math.log10(value))
    base = 10.0 ** exponent
    for multiplier in (1.0, 2.0, 2.5, 5.0, 10.0):
        if value <= multiplier * base:
            return multiplier * base
    return 10.0 * base


def _text(
    x: float,
    y: float,
    text: str,
    *,
    size: int = 12,
    fill: str = _TEXT,
    anchor: str = "start",
    weight: str = "400",
    transform: str = "",
) -> str:
    """Элемент ``<text>`` с экранированным содержимым."""
    extra = f' transform="{transform}"' if transform else ""
    return (
        f'<text x="{x:.1f}" y="{y:.1f}" text-anchor="{anchor}" '
        f'fill="{fill}" font-family="{_CHART_FONT}" font-size="{size}" '
        f'font-weight="{weight}"{extra}>{escape(text)}</text>'
    )


def _empty_chart(title: str, hint: str, height: int = 220) -> str:
    """Пустое состояние диаграммы вместо падения отчёта."""
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 {height}" '
        f'role="img" aria-label="{escape(title)}">'
        f'<rect width="960" height="{height}" rx="14" fill="{_PANEL}"/>'
        f"{_text(480, height / 2 - 8, title, size=18, weight='600', anchor='middle')}"
        f"{_text(480, height / 2 + 22, hint, size=14, fill=_MUTED, anchor='middle')}"
        f"</svg>"
    )


# ---------------------------------------------------------------------------
# Задержки: p50 / p95 / p99
# ---------------------------------------------------------------------------

_LATENCY_KEYS: tuple[tuple[str, str], ...] = (
    ("p50", _ACCENT),
    ("p95", _WARN),
    ("p99", _FAIL),
)


def _scenario_label(item: dict) -> str:
    scenario = item.get("scenario") or item.get("name") or item.get("label")
    phase = item.get("phase")
    if scenario and phase:
        return f"{scenario} · {phase}"
    text = scenario if scenario else phase
    return str(text).strip() if text else "—"


def _first_value(item: dict, *keys: str) -> float | None:
    for key in keys:
        if key in item:
            number = _as_float(item[key])
            if number is not None:
                return number
    return None


def _latency_value(item: dict, key: str) -> float | None:
    """Ищет ``p50``/``p50_ms`` в самой записи или во вложенном словаре."""
    direct = _first_value(item, key, key + "_ms")
    if direct is not None:
        return direct
    for nested_key in ("latency", "latency_ms", "latencies"):
        nested = item.get(nested_key)
        if isinstance(nested, dict):
            number = _first_value(nested, key, key + "_ms")
            if number is not None:
                return number
    return None


def render_latency_svg(
    series: list[dict], title: str = "Задержки по сценариям (мс)"
) -> str:
    """Сгруппированная столбчатая диаграмма p50/p95/p99 по сценариям.

    Каждый элемент ``series`` — словарь с ``scenario``/``phase`` (или
    ``name``/``label``) и значениями ``p50``, ``p95``, ``p99`` (допускаются
    суффиксы ``_ms`` и вложенный ``latency``). Пустой список даёт аккуратную
    заглушку вместо исключения.
    """
    groups: list[tuple[str, dict[str, float | None]]] = []
    for item in series or []:
        if not isinstance(item, dict):
            continue
        values = {key: _latency_value(item, key) for key, _ in _LATENCY_KEYS}
        if all(value is None for value in values.values()):
            continue
        groups.append((_scenario_label(item), values))

    if not groups:
        return _empty_chart(title, "Нет данных о задержках.")

    peak = max(
        (
            value
            for _, values in groups
            for value in values.values()
            if value is not None
        ),
        default=0.0,
    )
    y_max = _nice_ceiling(peak)

    width = 960
    left, right, top = 74, 24, 74
    plot_h = 300
    bottom = 92
    height = top + plot_h + bottom
    plot_w = width - left - right
    group_w = plot_w / len(groups)
    inner_w = group_w * 0.74
    bar_gap = max(2.0, inner_w * 0.07)
    bar_w = min(48.0, max(4.0, (inner_w - 2.0 * bar_gap) / 3.0))

    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'role="img" aria-label="{escape(title)}">',
        f'<rect width="{width}" height="{height}" rx="14" fill="{_PANEL}"/>',
        _text(24, 34, title, size=18, weight="600"),
    ]

    # Легенда справа сверху.
    legend_x = width - right
    for key, color in reversed(_LATENCY_KEYS):
        item_width = len(key) * 7 + 24
        legend_x -= item_width
        parts.append(
            f'<rect x="{legend_x:.1f}" y="18" width="12" height="12" rx="3" fill="{color}"/>'
        )
        parts.append(_text(legend_x + 18, 28, key, size=12, fill=_MUTED))
        legend_x -= 16

    # Сетка и подписи оси Y.
    for step in range(5):
        grid_value = y_max * step / 4.0
        y = top + plot_h - plot_h * step / 4.0
        parts.append(
            f'<line x1="{left}" y1="{y:.1f}" x2="{left + plot_w}" y2="{y:.1f}" '
            f'stroke="{_GRID}" stroke-width="1"/>'
        )
        parts.append(
            _text(
                left - 10,
                y + 4,
                _fmt(grid_value),
                size=11,
                fill=_MUTED,
                anchor="end",
            )
        )

    parts.append(
        f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top + plot_h}" '
        f'stroke="{_BORDER}" stroke-width="1"/>'
    )
    parts.append(
        f'<line x1="{left}" y1="{top + plot_h}" x2="{left + plot_w}" '
        f'y2="{top + plot_h}" stroke="{_BORDER}" stroke-width="1"/>'
    )

    axis_mid = top + plot_h / 2.0
    parts.append(
        _text(
            20,
            axis_mid,
            "мс",
            size=12,
            fill=_MUTED,
            anchor="middle",
            transform=f"rotate(-90 20 {axis_mid:.1f})",
        )
    )

    rotate_labels = group_w < 96.0
    for index, (label, values) in enumerate(groups):
        group_x = left + group_w * index
        offset = (group_w - (3.0 * bar_w + 2.0 * bar_gap)) / 2.0
        for bar_index, (key, color) in enumerate(_LATENCY_KEYS):
            value = values[key]
            if value is None:
                continue
            bar_h = plot_h * (value / y_max) if y_max > 0 else 0.0
            if value > 0 and bar_h < 1.0:
                bar_h = 1.0
            x = group_x + offset + bar_index * (bar_w + bar_gap)
            y = top + plot_h - bar_h
            tooltip = f"{label} — {key}: {_fmt(value)} мс"
            parts.append(
                f"<g><title>{escape(tooltip)}</title>"
                f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_w:.1f}" '
                f'height="{bar_h:.1f}" rx="2" fill="{color}" opacity="0.92"/></g>'
            )

        center_x = group_x + group_w / 2.0
        short_label = label if len(label) <= 22 else label[:21] + "…"
        label_y = top + plot_h + 18
        if rotate_labels:
            parts.append(
                _text(
                    center_x,
                    label_y,
                    short_label,
                    size=11,
                    fill=_MUTED,
                    anchor="end",
                    transform=f"rotate(-30 {center_x:.1f} {label_y:.1f})",
                )
            )
        else:
            parts.append(
                _text(
                    center_x, label_y, short_label, size=11, fill=_MUTED, anchor="middle"
                )
            )

    parts.append("</svg>")
    return "".join(parts)


# ---------------------------------------------------------------------------
# Ресурсы процесса: CPU / RAM / handles / goroutines
# ---------------------------------------------------------------------------

_TS_METRICS: tuple[tuple[str, str, str, str], ...] = (
    ("cpu_pct", "CPU, %", _ACCENT, "%"),
    ("rss_mb", "RAM, МБ", _PASS, " МБ"),
    ("handles", "Хэндлы", _WARN, ""),
    ("goroutines", "Горутины", "#b07cff", ""),
)


def render_timeseries_svg(
    samples: list[dict],
    title: str = "Ресурсы ashgate.exe (CPU / RAM / Handles / Горутины)",
) -> str:
    """Панели CPU/RAM/handles/goroutines во времени.

    Каждый срез — словарь с ``t_sec`` и любыми из ``cpu_pct``, ``rss_mb``,
    ``handles``, ``goroutines``. Для каждой непустой метрики рисуется своя
    панель с полилинией, заливкой, подписями минимума и пика, а также
    подсказками точек. Меньше двух срезов — аккуратная заглушка.
    """
    rows = [sample for sample in (samples or []) if isinstance(sample, dict)]
    if len(rows) < 2:
        return _empty_chart(title, "Нужно минимум два среза ресурсов.", height=240)

    times: list[float] = []
    for index, sample in enumerate(rows):
        value = _as_float(sample.get("t_sec"))
        times.append(value if value is not None else float(index))

    t_start = min(times)
    t_end = max(times)
    if t_end <= t_start:
        t_end = t_start + 1.0

    has_data = any(
        _as_float(sample.get(key)) is not None
        for sample in rows
        for key, _, _, _ in _TS_METRICS
    )
    if not has_data:
        return _empty_chart(title, "В срезах нет метрик ресурсов.", height=240)

    width = 960
    left, right = 96, 28
    top = 56
    panel_h = 104
    panel_gap = 28
    panel_count = len(_TS_METRICS)
    height = top + panel_count * panel_h + (panel_count - 1) * panel_gap + 22
    plot_w = width - left - right

    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'role="img" aria-label="{escape(title)}">',
        f'<rect width="{width}" height="{height}" rx="14" fill="{_BG}"/>',
        _text(24, 34, title, size=18, weight="600"),
    ]

    for metric_index, (key, label, color, unit) in enumerate(_TS_METRICS):
        panel_y = top + metric_index * (panel_h + panel_gap)
        inner_top = panel_y + 26
        inner_bottom = panel_y + panel_h - 18
        inner_h = inner_bottom - inner_top

        parts.append(
            f'<rect x="14" y="{panel_y:.1f}" width="{width - 28}" '
            f'height="{panel_h}" rx="10" fill="{_PANEL_ALT}" stroke="{_BORDER}"/>'
        )
        parts.append(_text(28, panel_y + 19, label, size=13, weight="600"))

        points: list[tuple[float, float]] = []
        for index, sample in enumerate(rows):
            value = _as_float(sample.get(key))
            if value is not None:
                points.append((times[index], value))

        if len(points) < 2:
            parts.append(
                _text(
                    left + plot_w / 2.0,
                    (inner_top + inner_bottom) / 2.0 + 4,
                    "нет данных",
                    size=12,
                    fill=_MUTED,
                    anchor="middle",
                )
            )
            continue

        raw_min = min(value for _, value in points)
        raw_max = max(value for _, value in points)
        spread = raw_max - raw_min
        pad = spread * 0.15 if spread > 0 else (abs(raw_max) * 0.08 or 1.0)
        low = raw_min - pad
        high = raw_max + pad
        if raw_min >= 0.0 and low < 0.0:
            low = 0.0
        if high <= low:
            high = low + 1.0

        def x_of(t: float) -> float:
            return left + (t - t_start) / (t_end - t_start) * plot_w

        def y_of(value: float) -> float:
            return inner_bottom - (value - low) / (high - low) * inner_h

        for fraction in (0.0, 0.5, 1.0):
            grid_value = low + (high - low) * fraction
            y = y_of(grid_value)
            dash = ' stroke-dasharray="4 4"' if fraction == 0.5 else ""
            parts.append(
                f'<line x1="{left}" y1="{y:.1f}" x2="{left + plot_w}" '
                f'y2="{y:.1f}" stroke="{_GRID}" stroke-width="1"{dash}/>'
            )
            parts.append(
                _text(left - 8, y + 4, _fmt(grid_value), size=10, fill=_MUTED, anchor="end")
            )

        coords = [(x_of(t), y_of(value)) for t, value in points]
        polyline = " ".join(f"{x:.1f},{y:.1f}" for x, y in coords)
        area = (
            f"{coords[0][0]:.1f},{inner_bottom:.1f} {polyline} "
            f"{coords[-1][0]:.1f},{inner_bottom:.1f}"
        )
        parts.append(f'<polygon points="{area}" fill="{color}" opacity="0.10"/>')
        parts.append(
            f'<polyline points="{polyline}" fill="none" stroke="{color}" '
            f'stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>'
        )

        # Подсказки точек (прорежено, чтобы не раздувать отчёт).
        marker_step = max(1, len(coords) // 120)
        for point_index in range(0, len(coords), marker_step):
            point_t, point_value = points[point_index]
            point_x, point_y = coords[point_index]
            tooltip = f"{label}: {_fmt(point_value)}{unit} @ {point_t:.1f} с"
            parts.append(
                f'<circle cx="{point_x:.1f}" cy="{point_y:.1f}" r="2.4" '
                f'fill="{color}" opacity="0.9"><title>{escape(tooltip)}</title></circle>'
            )

        peak_index = max(range(len(points)), key=lambda i: points[i][1])
        low_index = min(range(len(points)), key=lambda i: points[i][1])
        peak_t, peak_value = points[peak_index]
        low_t, low_value = points[low_index]
        peak_x, peak_y = coords[peak_index]
        low_x, low_y = coords[low_index]

        peak_text = f"пик {_fmt(peak_value)}{unit} @ {peak_t:.0f} с"
        peak_label_y = max(peak_y - 8.0, inner_top + 10.0)
        if peak_x > left + plot_w - 150.0:
            parts.append(
                _text(
                    peak_x - 8.0,
                    peak_label_y,
                    peak_text,
                    size=10,
                    fill=color,
                    anchor="end",
                    weight="600",
                )
            )
        else:
            parts.append(
                _text(
                    peak_x + 8.0,
                    peak_label_y,
                    peak_text,
                    size=10,
                    fill=color,
                    weight="600",
                )
            )

        min_text = f"мин {_fmt(low_value)}{unit} @ {low_t:.0f} с"
        min_label_x = min(low_x + 8.0, left + plot_w - 60.0)
        min_label_y = min(low_y + 14.0, inner_bottom - 2.0)
        parts.append(
            _text(min_label_x, min_label_y, min_text, size=10, fill=_MUTED)
        )

        parts.append(
            _text(
                left,
                panel_y + panel_h - 4,
                f"{t_start:.0f} с",
                size=10,
                fill=_MUTED,
            )
        )
        parts.append(
            _text(
                left + plot_w,
                panel_y + panel_h - 4,
                f"{t_end:.0f} с",
                size=10,
                fill=_MUTED,
                anchor="end",
            )
        )

    parts.append("</svg>")
    return "".join(parts)
