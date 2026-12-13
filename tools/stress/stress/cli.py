"""Точка входа CLI для Python-стенда стресс-теста и проверки утечек Ashgate."""

from __future__ import annotations

import argparse
import os
import random
import re
import shlex
import sys
import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

from .api_client import APIError, AshgateAPIClient, verify_debug_policy_cleaned
from .config_backup import ConfigGuard
from .console_ui import ConsoleUI
from .fuzz import run_fuzz
from .leak_detector import LeakDetector, _parse_iso_ts, deduplicate_leaks
from .logs_watcher import LogWatcher
from .models import (
    AnomalyFinding,
    Capabilities,
    LeakFinding,
    PerfSample,
    RunMetadata,
    ScenarioResult,
    Status,
    VisitRecord,
    utc_now_iso,
)
from .report_builder import ReportBuilder
from .rubypass_local import RuBypassLocal
from .sanitizer import SecretMasker
from .scenarios import ALL_SCENARIOS, SCENARIO_ORDER, get_scenarios
from .scenarios.base import RunContext
from .state_store import StateStore
from .target_discovery import TargetDiscovery
from .worker_client import WorkerClient

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REPORTS_DIR = PACKAGE_ROOT / "reports"
DEFAULT_STATE_DIR = PACKAGE_ROOT / "state"
DEFAULT_RUNTIME_DIR = PACKAGE_ROOT / ".runtime"


def _parse_scenarios_arg(raw: str) -> list[str]:
    parts = [p.strip().lower() for p in (raw or "all").split(",") if p.strip()]
    return parts or ["all"]


def _generate_seed(seed_arg: int | None) -> int:
    if seed_arg is not None:
        return int(seed_arg)
    return random.SystemRandom().randint(100_000_000, 9_999_999_999)


def _build_replay_cmd(args: argparse.Namespace, seed: int) -> str:
    if args.command == "fuzz":
        parts = ["python -m stress fuzz", f"--minutes {args.minutes}", f"--seed {seed}"]
    else:
        parts = [
            "python -m stress run",
            f"--scenarios {args.scenarios}",
            f"--seed {seed}",
        ]
        if getattr(args, "no_shuffle", False):
            parts.append("--no-shuffle")
        if getattr(args, "killswitch", False):
            parts.append("--killswitch")
    if getattr(args, "concurrency", 120) != 120:
        parts.append(f"--concurrency {int(args.concurrency)}")
    if getattr(args, "long_conns", 15) != 15:
        parts.append(f"--long-conns {int(args.long_conns)}")
    if getattr(args, "reconnects", 40) != 40:
        parts.append(f"--reconnects {int(args.reconnects)}")
    if getattr(args, "launch", False):
        parts.append("--launch")
    if getattr(args, "log_only", False):
        parts.append("--log-only")
    if getattr(args, "proxy", None):
        parts.append(f"--proxy {shlex.quote(str(args.proxy))}")
    return " ".join(parts)


def reattribute_deferred_leaks(
    results: list[ScenarioResult],
    deferred: list[LeakFinding],
    *,
    tolerance_sec: float = 2.0,
) -> list[LeakFinding]:
    """Match deferred routing.decision.summary leaks by first_seen to their origin ScenarioResult."""
    if not deferred:
        return []

    windows: list[tuple[ScenarioResult, datetime, datetime]] = []
    for res in results:
        s_dt = _parse_iso_ts(res.started_at)
        f_dt = _parse_iso_ts(res.finished_at)
        if s_dt is not None and f_dt is not None:
            if f_dt < s_dt:
                s_dt, f_dt = f_dt, s_dt
            windows.append((res, s_dt, f_dt))

    unmatched: list[LeakFinding] = []
    tol = timedelta(seconds=max(0.0, tolerance_sec))
    for leak in deferred:
        leak_dt = _parse_iso_ts(leak.first_seen or leak.ts)
        target_res: ScenarioResult | None = None
        if leak_dt is not None and windows:
            best_rank: tuple[int, float] | None = None
            for res, s_dt, f_dt in windows:
                exact = s_dt <= leak_dt <= f_dt
                if exact:
                    dist = 0.0
                elif (s_dt - tol) <= leak_dt <= (f_dt + tol):
                    dist = (
                        (s_dt - leak_dt).total_seconds()
                        if leak_dt < s_dt
                        else (leak_dt - f_dt).total_seconds()
                    )
                else:
                    continue
                rank = (0 if exact else 1, dist)
                if best_rank is None or rank < best_rank:
                    best_rank = rank
                    target_res = res

        if target_res is None:
            unmatched.append(leak)
            continue

        prev_len = len(target_res.leaks)
        attributed = replace(leak, scenario=target_res.name)
        target_res.leaks = deduplicate_leaks(
            list(target_res.leaks) + [attributed],
            window_sec=15.0,
        )
        new_len = len(target_res.leaks)
        if target_res.status in (Status.PASS, Status.WARN):
            target_res.status = Status.FAIL
        if new_len > prev_len:
            if re.search(r"утечек=\d+", target_res.actual or ""):
                target_res.actual = re.sub(
                    r"утечек=\d+",
                    f"утечек={new_len}",
                    target_res.actual,
                )
            elif target_res.actual:
                target_res.actual = (
                    f"{target_res.actual} (доатрибутировано по first_seen: утечек={new_len})"
                )
            else:
                target_res.actual = f"Доатрибутировано по first_seen: утечек={new_len}."

    return unmatched


def _compute_verdict(
    results: list[ScenarioResult],
    extra_leaks: list[LeakFinding] | None = None,
    policy_rollback_ok: bool | None = None,
    *,
    proxy_route_verified: bool = True,
    incomplete_run: bool = False,
    incomplete_reason: str = "",
    config_rollback_ok: bool = True,
) -> tuple[str, int, int]:
    all_leaks: list[LeakFinding] = list(extra_leaks or [])
    for r in results:
        all_leaks.extend(r.leaks)
    total_leaks = len(all_leaks)
    has_fail = any(r.status == Status.FAIL for r in results)

    if total_leaks > 0:
        return f"НАЙДЕНО УТЕЧЕК: {total_leaks}", total_leaks, 2
    if policy_rollback_ok is False and not config_rollback_ok:
        return "УТЕЧЕК НЕТ, НО ОШИБКА ОТКАТА ПРАВИЛ И ПОЛИТИКИ HKLM", 0, 1
    if policy_rollback_ok is False:
        return "УТЕЧЕК НЕТ, НО ОШИБКА ОТКАТА ПОЛИТИКИ HKLM", 0, 1
    if not config_rollback_ok:
        if incomplete_run or not proxy_route_verified:
            return "ПРОГОН НЕПОЛНЫЙ И ОШИБКА ОТКАТА ВРЕМЕННЫХ ПРАВИЛ", 0, 1
        if has_fail:
            return (
                "УТЕЧЕК НЕТ, НО ЕСТЬ ПРОВАЛЕННЫЕ СЦЕНАРИИ И ОШИБКА ОТКАТА ВРЕМЕННЫХ ПРАВИЛ",
                0,
                1,
            )
        return "УТЕЧЕК НЕТ, НО ОШИБКА ОТКАТА ВРЕМЕННЫХ ПРАВИЛ", 0, 1
    if has_fail:
        if incomplete_run:
            return "ПРОГОН НЕПОЛНЫЙ, ЕСТЬ ПРОВАЛЕННЫЕ СЦЕНАРИИ", 0, 1
        return "УТЕЧЕК НЕТ, НО ЕСТЬ ПРОВАЛЕННЫЕ СЦЕНАРИИ", 0, 1
    if incomplete_run or not proxy_route_verified:
        return (
            "ПРОГОН НЕПОЛНЫЙ: маршрут тестового клиента через прокси не установлен (утечки не проверялись)",
            0,
            1,
        )
    return "УТЕЧЕК НЕТ", 0, 0


def _add_common_connection_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--seed",
        type=int,
        default=None,
        help="Seed генератора случайности для точного воспроизведения прогона",
    )
    parser.add_argument(
        "--test-api-file",
        type=str,
        default=None,
        help="Путь к test-api.json (по умолчанию %%ProgramData%%\\Ashgate\\test-api.json, резерв %%LOCALAPPDATA%%\\Ashgate\\test-api.json)",
    )
    parser.add_argument(
        "--cdp-port",
        type=int,
        default=9222,
        help="Порт WebView2 remote debugging для автоподключения к API (по умолчанию 9222)",
    )
    parser.add_argument(
        "--api-url",
        type=str,
        default=None,
        help="Явный URL локального API Ashgate (или переменная ASHGATE_API_URL)",
    )
    parser.add_argument(
        "--api-token",
        type=str,
        default=None,
        help="Явный X-Ashgate-Token (или переменная ASHGATE_API_TOKEN)",
    )
    parser.add_argument(
        "--launch",
        action="store_true",
        help="Запустить Ashgate с WebView2 remote debugging (требуются права администратора; временная HKLM-политика откатывается в finally)",
    )
    parser.add_argument(
        "--ashgate-exe",
        type=str,
        default=None,
        help="Путь к ashgate.exe (используется с --launch и --killswitch)",
    )
    parser.add_argument(
        "--log-only",
        action="store_true",
        help="Работать без локального API (только анализ ashgate.jsonl / ashgate.log; API-сценарии будут SKIP)",
    )
    parser.add_argument(
        "--use-existing-rule",
        type=str,
        default=None,
        help="Не добавлять временное правило — использовать существующий путь/exe в конфиге",
    )
    parser.add_argument(
        "--proxy",
        type=str,
        default=None,
        help="Имя прокси из конфигурации Ashgate для тестовых правил (по умолчанию — прокси первого включённого правила)",
    )
    parser.add_argument(
        "--ru-count",
        type=int,
        default=18,
        help="Количество случайных живых РФ-целей в прогоне (по умолчанию 18)",
    )
    parser.add_argument(
        "--foreign-count",
        type=int,
        default=6,
        help="Количество зарубежных целей в контрольной группе (по умолчанию 6)",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=120,
        help="Параллельность нагрузочного сценария (по умолчанию 120)",
    )
    parser.add_argument(
        "--long-conns",
        type=int,
        default=15,
        help="Количество долгих keep-alive соединений в нагрузке (по умолчанию 15)",
    )
    parser.add_argument(
        "--reconnects",
        type=int,
        default=40,
        help="Количество быстрых переподключений в нагрузке (по умолчанию 40)",
    )
    parser.add_argument(
        "--reports-dir",
        type=str,
        default=str(DEFAULT_REPORTS_DIR),
        help="Каталог для сохранения отчётов (по умолчанию tools/stress/reports)",
    )
    parser.add_argument(
        "--state-dir",
        type=str,
        default=str(DEFAULT_STATE_DIR),
        help="Каталог памяти между прогонами (по умолчанию tools/stress/state)",
    )
    parser.add_argument(
        "--no-network",
        action="store_true",
        help="Не обращаться к внешним спискам (Tranco) — использовать кэш и встроенный резервный список",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m stress",
        description="Стенд автоматического стресс-теста и проверки утечек Ashgate (Windows)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="Запустить сценарии стресс-теста и проверки утечек")
    p_run.add_argument(
        "--scenarios",
        type=str,
        default="all",
        help="Список сценариев через запятую или 'all' (см. list-scenarios)",
    )
    p_run.add_argument(
        "--no-shuffle",
        action="store_true",
        help="Не перемешивать порядок средних сценариев",
    )
    p_run.add_argument(
        "--killswitch",
        action="store_true",
        help="Включить деструктивную проверку Kill Switch (требуются права администратора)",
    )
    _add_common_connection_args(p_run)

    p_fuzz = sub.add_parser("fuzz", help="Длительный случайный поиск проблем и утечек")
    p_fuzz.add_argument(
        "--minutes",
        type=float,
        default=10.0,
        help="Длительность fuzz-прогона в минутах (по умолчанию 10)",
    )
    _add_common_connection_args(p_fuzz)

    sub.add_parser("list-scenarios", help="Показать список доступных сценариев")

    p_sample = sub.add_parser(
        "sample-report",
        help="Сгенерировать демонстрационный отчёт с замаскированными тестовыми данными",
    )
    p_sample.add_argument(
        "--out-dir",
        type=str,
        default=str(DEFAULT_REPORTS_DIR),
        help="Корневой каталог для примера отчёта",
    )
    p_sample.add_argument(
        "--run-dir-name",
        type=str,
        default="sample-masked-demo",
        help="Имя подкаталога отчёта",
    )
    return parser


def _cmd_list_scenarios() -> int:
    console = Console()
    table = Table(title="Доступные сценарии Ashgate Stress Harness", show_lines=True)
    table.add_column("#", style="cyan", width=3)
    table.add_column("Код", style="bold")
    table.add_column("Описание")
    for idx, name in enumerate(SCENARIO_ORDER, start=1):
        sc = ALL_SCENARIOS[name]
        table.add_row(str(idx), sc.name, sc.title_ru)
    console.print(table)
    return 0


def generate_sample_report(out_dir: Path, run_dir_name: str = "sample-masked-demo") -> dict[str, Path]:
    """Создаёт самодостаточный пример отчёта с гарантированно замаскированными данными."""
    masker = SecretMasker()
    # Регистрируем демонстрационные "секреты", чтобы убедиться, что в вывод попадают только маски
    masker.register_bridge_ip("198.51.100.42:443")
    masker.register_secret("demo-ephemeral-token-0123456789abcdef")
    masker.register_secret("demo-local-socks-pass-9876")

    seed = 2026120199
    caps = Capabilities(
        api_available=True,
        version="0.9.19",
        build="73c7243",
        running=True,
        admin=True,
        driver=True,
        has_ru_stats=True,
        has_ru_classify_process=True,
        has_ru_classify_domain_ip=True,
        ru_protection=True,
        ru_protect_published=True,
        kill_switch_on=True,
        log_dir=r"%LOCALAPPDATA%\Ashgate\logs",
        config_path=r"C:\ProgramData\Ashgate\config.json",
        active_proxy_name="vless-main",
        active_proxy_type="vless",
        published_socks="127.0.0.1:18080",
        published_http="127.0.0.1:18081",
        bridge_ip_masked="198.51.*.*:443",
        hklm_policy_verified_clean=True,
        active_proxy_reason="из первого включённого правила (chrome.exe)",
    )

    sample_visits = [
        VisitRecord(
            target="ya.ru",
            ip_masked="77.88.*.*",
            source="control",
            protocol="h2",
            expected_ru=True,
            api_ru=True,
            local_ru=True,
            actual_route="direct",
            status_code=200,
            latency_ms=34.2,
            error=None,
            discrepancy=False,
            ts="2026-12-01T17:10:02.110Z",
        ),
        VisitRecord(
            target="yastatic.net",
            ip_masked="213.180.*.*",
            source="control",
            protocol="h3",
            expected_ru=True,
            api_ru=True,
            local_ru=True,
            actual_route="direct",
            status_code=200,
            latency_ms=28.7,
            error=None,
            discrepancy=False,
            ts="2026-12-01T17:10:03.400Z",
        ),
        VisitRecord(
            target="cdn-edge.example-runet.org",
            ip_masked="185.71.*.*",
            source="non_ru_cdn",
            protocol="h2",
            expected_ru=True,
            api_ru=True,
            local_ru=True,
            actual_route="direct",
            status_code=200,
            latency_ms=41.5,
            error=None,
            discrepancy=False,
            ts="2026-12-01T17:10:05.120Z",
        ),
        VisitRecord(
            target="77.88.8.8:443",
            ip_masked="77.88.*.*",
            source="control",
            protocol="doh",
            expected_ru=True,
            api_ru=True,
            local_ru=True,
            actual_route="direct",
            status_code=200,
            latency_ms=19.8,
            error=None,
            discrepancy=False,
            ts="2026-12-01T17:10:06.005Z",
        ),
        VisitRecord(
            target="mail.com",
            ip_masked="74.208.*.*",
            source="control",
            protocol="h2",
            expected_ru=False,
            api_ru=False,
            local_ru=False,
            actual_route="proxy",
            status_code=200,
            latency_ms=112.4,
            error=None,
            discrepancy=False,
            ts="2026-12-01T17:10:12.880Z",
        ),
        VisitRecord(
            target="example.com",
            ip_masked="93.184.*.*",
            source="control",
            protocol="h2",
            expected_ru=False,
            api_ru=False,
            local_ru=False,
            actual_route="proxy",
            status_code=200,
            latency_ms=98.3,
            error=None,
            discrepancy=False,
            ts="2026-12-01T17:10:14.210Z",
        ),
    ]

    results = [
        ScenarioResult(
            name="preflight",
            title_ru="Предпроверка окружения и Ashgate",
            status=Status.PASS,
            duration_sec=1.4,
            what_done="Проверены процесс ashgate.exe, локальный API /api/state, драйвер WinDivert, журналы и активные правила.",
            expected="Ashgate запущен, перехват активен, API отвечает, ruProtection включена.",
            actual="Версия 0.9.19, перехват ВКЛ, RU-защита ВКЛ (140 доменов, 7427 IPv4 и 2159 IPv6 диапазонов), мост 198.51.*.*:443.",
        ),
        ScenarioResult(
            name="ru_traffic",
            title_ru="РФ-трафик через перехватываемое приложение",
            status=Status.PASS,
            duration_sec=18.6,
            what_done="Через перехватываемый ashgate_stress_client.exe отправлены запросы к контрольным и случайным РФ-целям (HTTP/1.1, HTTP/2, HTTP/3/QUIC, raw TCP без SNI, UDP, Яндекс DoH 77.88.8.8/77.88.8.1).",
            expected="ΔruViaProxy == 0, нет WARN routing.ru_via_proxy, внешний IP на RU-эхо не совпадает с IP моста.",
            actual="Все 24 РФ-цели пошли напрямую: ΔruViaProxy = 0, ΔprotectedCount = +29, WARN routing.ru_via_proxy = 0.",
            ru_via_proxy_delta=0,
            protected_delta=29,
            p50_ms=34.2,
            p95_ms=79.5,
            p99_ms=118.4,
            visits=sample_visits[:4],
        ),
        ScenarioResult(
            name="foreign_control",
            title_ru="Контрольная группа: зарубежный трафик через мост",
            status=Status.PASS,
            duration_sec=4.2,
            what_done="Через тот же перехватываемый клиент запрошены зарубежные сайты и сервисы определения IP.",
            expected="Внешний IP совпадает с IP моста (198.51.*.*), зарубежные ресурсы доступны.",
            actual="Внешний IP совпал с IP моста 198.51.*.* (сравнение в памяти), 6/6 зарубежных целей ответили.",
            p50_ms=98.3,
            p95_ms=145.0,
            p99_ms=162.1,
            visits=sample_visits[5:],
        ),
        ScenarioResult(
            name="published_proxy",
            title_ru="Опубликованный порт SOCKS5 / HTTP",
            status=Status.PASS,
            duration_sec=9.1,
            what_done="Прогнаны РФ-домены, не-.ru CDN, сырой RU IP и зарубежный IP-эхо через SOCKS5 (127.0.0.1:18080) и HTTP (127.0.0.1:18081).",
            expected="РФ-запросы через published/published-http обходят туннель (ΔruViaProxy == 0), зарубежный IP-эхо идёт через мост.",
            actual="SOCKS5 и HTTP: ΔruViaProxy = 0, ΔprotectedCount = +12, зарубежный IP совпал с мостом.",
            ru_via_proxy_delta=0,
            protected_delta=12,
            p50_ms=42.0,
            p95_ms=95.6,
            p99_ms=131.0,
        ),
        ScenarioResult(
            name="child_inherit",
            title_ru="Наследование правил: Downloads / Temp",
            status=Status.PASS,
            duration_sec=3.5,
            what_done="Запущен имитатор браузера chromium.exe с proxy-правилом (children=true), породивший дочерний процесс dl_child.exe из %TEMP%.",
            expected="Событие INFO routing.rule.child_download_skip в ashgate.jsonl, внешний IP дочернего процесса не равен IP моста.",
            actual="Зафиксировано событие routing.rule.child_download_skip; дочерний процесс вышел напрямую.",
        ),
        ScenarioResult(
            name="ru_classify",
            title_ru="Классификация /api/ru/classify и однофамильцы",
            status=Status.PASS,
            duration_sec=2.9,
            what_done="Проверен GET /api/ru/classify (?process=, ?domain=, ?ip=), сверен с локальным rubypass_local; проверены однофамильцы mail.com, tele2.com, rbc.com, mts.com, beeline.com.",
            expected="100% совпадение с ожиданиями и отсутствие расхождений между API и rubypass_local; однофамильцы идут через мост.",
            actual="12/12 процессов, 12/12 доменов и 7/7 IP совпали; расхождений классификации 0; однофамильцы маршрутизированы через прокси.",
            p50_ms=112.4,
            p95_ms=156.2,
            p99_ms=178.0,
            visits=[sample_visits[4]],
        ),
        ScenarioResult(
            name="load_stress",
            title_ru="Нагрузка: параллельные и долгие соединения, ресурсы",
            status=Status.PASS,
            duration_sec=24.8,
            what_done="120 параллельных соединений + 15 долгих keep-alive (6 с) + 40 быстрых переподключений (микс RU и зарубежных целей) со снятием CPU/RAM/handles/goroutines.",
            expected="Отсутствие утечек РФ, паник, perf.anomaly и неконтролируемого роста памяти/хэндлов после остывания.",
            actual="175 запросов: 0 утечек, 0 ошибок, p50=64.0 мс, p95=184.5 мс, p99=241.0 мс; RAM Δ=+3.4 МБ, handles Δ=+6, goroutines Δ=+2.",
            ru_via_proxy_delta=0,
            protected_delta=60,
            p50_ms=64.0,
            p95_ms=184.5,
            p99_ms=241.0,
            errors_count=0,
        ),
        ScenarioResult(
            name="killswitch",
            title_ru="Kill Switch (WFP и сторожевой процесс)",
            status=Status.PASS,
            duration_sec=11.3,
            what_done="Убит сторож (проверка killswitch.guard.died + перезапуск), затем убит главный ashgate.exe (проверка блокировки трафика и apply_ms из killswitch.guard.triggered), далее восстановление.",
            expected="Сторож перезапущен автоматически, после убийства главного процесса трафик перехватываемого клиента заблокирован, apply_ms < 200 мс.",
            actual="Сторож перезапущен за 1.2 с; трафик полностью заблокирован (0 просочившихся пакетов), apply_ms = 28 мс; Ashgate и конфиг восстановлены.",
            apply_ms=28,
        ),
    ]

    perf_samples = [
        PerfSample(t_sec=0.0, ts="2026-12-01T17:10:20Z", cpu_pct=1.8, rss_mb=58.2, vms_mb=120.0, handles=412, goroutines=48, active_tcp=4, active_udp=1),
        PerfSample(t_sec=4.0, ts="2026-12-01T17:10:24Z", cpu_pct=14.6, rss_mb=69.5, vms_mb=134.0, handles=568, goroutines=192, active_tcp=86, active_udp=12),
        PerfSample(t_sec=8.0, ts="2026-12-01T17:10:28Z", cpu_pct=18.2, rss_mb=74.1, vms_mb=141.0, handles=610, goroutines=224, active_tcp=112, active_udp=14),
        PerfSample(t_sec=12.0, ts="2026-12-01T17:10:32Z", cpu_pct=9.4, rss_mb=71.0, vms_mb=138.0, handles=510, goroutines=134, active_tcp=45, active_udp=6),
        PerfSample(t_sec=18.0, ts="2026-12-01T17:10:38Z", cpu_pct=3.1, rss_mb=64.8, vms_mb=129.0, handles=436, goroutines=62, active_tcp=12, active_udp=2),
        PerfSample(t_sec=24.0, ts="2026-12-01T17:10:44Z", cpu_pct=1.4, rss_mb=61.6, vms_mb=125.0, handles=418, goroutines=50, active_tcp=3, active_udp=1),
    ]

    action_log = [
        "2026-12-01T17:10:00.000Z [INFO] Старт демонстрационного прогона seed=2026120199",
        "2026-12-01T17:10:01.200Z [INFO] Подключение к API Ashgate 0.9.19, мост 198.51.100.42:443 (будет замаскирован)",
        "2026-12-01T17:10:02.000Z [INFO] Добавлено временное proxy-правило для ashgate_stress_client.exe",
        "2026-12-01T17:10:45.000Z [INFO] Откат временных правил и проверка HKLM-политики WebView2: чисто",
    ]

    meta = RunMetadata(
        run_id="demo-0919",
        started_at="2026-12-01T17:10:00.000Z",
        finished_at="2026-12-01T17:11:15.000Z",
        duration_sec=75.0,
        mode="run (all)",
        seed=seed,
        replay_cmd=f"python -m stress run --scenarios all --seed {seed}",
        scenarios_requested=list(SCENARIO_ORDER),
        ashgate_version="0.9.19",
        ashgate_build="73c7243",
        capabilities=caps.to_dict(),
        verdict="УТЕЧЕК НЕТ",
        total_leaks=0,
        exit_code=0,
        policy_rollback_ok=True,
        active_proxy_name=caps.active_proxy_name,
        active_proxy_reason=caps.active_proxy_reason,
    )

    builder = ReportBuilder(reports_root=out_dir, masker=masker)
    return builder.build_report(
        meta=meta,
        results=results,
        perf_samples=perf_samples,
        action_log=action_log,
        log_watcher=None,
        fuzz_anomalies=[],
        run_dir_name=run_dir_name,
    )


def _execute_run_or_fuzz(args: argparse.Namespace) -> int:
    started_mono = time.monotonic()
    started_at = utc_now_iso()
    run_id = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    seed = _generate_seed(args.seed)
    rng = random.Random(seed)
    replay_cmd = _build_replay_cmd(args, seed)

    masker = SecretMasker()
    ui = ConsoleUI(masker=masker)

    reports_dir = Path(args.reports_dir)
    state_dir = Path(args.state_dir)
    runtime_dir = DEFAULT_RUNTIME_DIR
    state_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)
    runtime_dir.mkdir(parents=True, exist_ok=True)

    action_log: list[str] = []

    def record_action(msg: str) -> None:
        line = f"{utc_now_iso()} {masker.mask_text(msg)}"
        action_log.append(line)

    record_action(f"Старт стенда: mode={args.command}, seed={seed}")

    api_client: AshgateAPIClient | None = None
    config_guard: ConfigGuard | None = None
    worker: WorkerClient | None = None
    log_watcher: LogWatcher | None = None
    state_store = StateStore(state_dir=state_dir, masker=masker)
    state_store.load()
    rubypass = RuBypassLocal()

    results: list[ScenarioResult] = []
    fuzz_anomalies: list[AnomalyFinding] = []
    fuzz_leaks: list[LeakFinding] = []
    perf_samples: list[PerfSample] = []
    caps: Capabilities | None = None
    policy_rollback_ok: bool | None = None
    used_launch = bool(getattr(args, "launch", False))
    preferred_proxy = getattr(args, "proxy", None)
    ctx: RunContext | None = None
    requested_names: list[str] = []

    try:
        try:
            api_client = AshgateAPIClient(
                api_url=args.api_url,
                api_token=args.api_token,
                test_api_file=getattr(args, "test_api_file", None),
                cdp_port=args.cdp_port,
                launch=used_launch,
                ashgate_exe=args.ashgate_exe,
                log_only=bool(args.log_only),
                masker=masker,
            )
            record_action(
                f"Клиент API инициализирован: available={api_client.available}, mechanism={api_client.mechanism}"
            )
        except Exception as exc:
            masked_exc = masker.mask_text(str(exc))
            record_action(f"Не удалось подключиться к локальному API Ashgate: {masked_exc}")
            ui.print_api_unavailable_error(masked_exc)
            return 1

        initial_state: dict[str, Any] | None = None
        if api_client.available:
            try:
                initial_state = api_client.get_state()
                caps = api_client.probe_capabilities(preferred_proxy=preferred_proxy)
            except ValueError as exc:
                masked_exc = masker.mask_text(str(exc))
                record_action(f"Ошибка выбора прокси (--proxy): {masked_exc}")
                ui.console.print(f"[bold red]Ошибка выбора прокси:[/bold red] {masked_exc}")
                return 1
            except Exception as exc:
                record_action(f"Ошибка первичного опроса /api/state: {exc}")

        if caps is None:
            caps = api_client.probe_capabilities(preferred_proxy=preferred_proxy)

        log_watcher = LogWatcher(state=initial_state)
        log_watcher.mark_start()

        config_guard = ConfigGuard(
            api_client=api_client,
            backup_dir=runtime_dir,
            masker=masker,
            install_signal_hook=True,
        )
        if api_client.available:
            try:
                config_guard.backup()
                record_action(
                    "Инициализирован обратимый контроль временных правил (без копии конфига на диск)"
                )
            except Exception as exc:
                record_action(
                    f"Не удалось инициализировать контроль временных правил: {masker.mask_text(str(exc))}"
                )

        bridge_ips = (
            api_client.extract_bridge_ips(
                initial_state, preferred_proxy=caps.active_proxy_name
            )
            if initial_state
            else []
        )
        leak_detector = LeakDetector(
            api_client=api_client if api_client.available else None,
            log_watcher=log_watcher,
            rubypass_local=rubypass,
            masker=masker,
            bridge_ips=bridge_ips,
        )
        discovery = TargetDiscovery(
            rng=rng,
            rubypass=rubypass,
            state_store=state_store,
            state_dir=state_dir,
            api_client=api_client if api_client.available else None,
            masker=masker,
            allow_network=not bool(args.no_network),
        )
        worker = WorkerClient(runtime_dir=runtime_dir, masker=masker)

        options: dict[str, Any] = {
            "ru_count": args.ru_count,
            "foreign_count": args.foreign_count,
            "concurrency": args.concurrency,
            "long_conns": args.long_conns,
            "reconnects": args.reconnects,
            "killswitch": bool(getattr(args, "killswitch", False)),
            "use_existing_rule": args.use_existing_rule,
            "ashgate_exe": args.ashgate_exe,
            "cdp_port": args.cdp_port,
            "allow_network": not bool(args.no_network),
            "proxy": preferred_proxy,
        }

        ctx = RunContext(
            seed=seed,
            rng=rng,
            api_client=api_client,
            config_guard=config_guard,
            log_watcher=log_watcher,
            rubypass=rubypass,
            leak_detector=leak_detector,
            state_store=state_store,
            discovery=discovery,
            worker=worker,
            masker=masker,
            capabilities=caps,
            options=options,
            bridge_ips=bridge_ips,
            perf_samples=perf_samples,
            action_log=action_log,
            on_leak=ui.print_leak_alert,
            on_incomplete_banner=lambda reason, skipped: ui.print_incomplete_run_banner(
                reason=reason, skipped_scenarios=skipped
            ),
        )

        targets_summary = (
            f"контрольные РФ + {args.ru_count} случайных РФ + {args.foreign_count} зарубежных"
            if args.command == "run"
            else f"fuzz {args.minutes:g} мин (непрерывный случайный выбор)"
        )
        mode_label = (
            f"run ({args.scenarios})"
            if args.command == "run"
            else f"fuzz ({args.minutes:g} мин)"
        )
        ui.print_header(
            version=caps.version or "неизвестно",
            build=caps.build or "-",
            mode=mode_label,
            seed=seed,
            replay_cmd=replay_cmd,
            running=caps.running,
            ru_protection=caps.ru_protection if caps.has_ru_stats else None,
            bridge_ip_masked=caps.bridge_ip_masked or "не определён",
            targets_summary=targets_summary,
            active_proxy_name=caps.active_proxy_name,
            active_proxy_reason=caps.active_proxy_reason,
        )

        if args.command == "run":
            req_names = _parse_scenarios_arg(args.scenarios)
            scenarios = get_scenarios(
                req_names,
                rng=rng,
                randomize_order=not bool(args.no_shuffle),
            )
            requested_names = [s.name for s in scenarios]
            total = len(scenarios)
            with ui.progress_context(total) as progress:
                for idx, sc in enumerate(scenarios, start=1):
                    ctx.on_step = lambda msg, i=idx, t=total: progress.update(i, t, msg)
                    progress.update(idx, total, f"{sc.title_ru}...")
                    sc_started_at = utc_now_iso()
                    try:
                        res = sc.run(ctx)
                    except KeyboardInterrupt:
                        record_action("Прогон прерван пользователем (Ctrl+C)")
                        raise
                    except APIError as exc:
                        if exc.is_forbidden:
                            msg = (
                                "Сервер Ashgate отклонил запрос (HTTP 403 forbidden — "
                                "ограничение тестового токена): "
                                f"{masker.mask_text(exc.message)}"
                            )
                        else:
                            msg = f"Ошибка API Ashgate: {masker.mask_text(str(exc))}"
                        record_action(f"Ошибка API в сценарии {sc.name}: {msg}")
                        res = ScenarioResult(
                            name=sc.name,
                            title_ru=sc.title_ru,
                            status=Status.FAIL,
                            duration_sec=0.0,
                            what_done=f"Запуск сценария {sc.name}",
                            expected="Корректное завершение сценария без ошибок доступа API",
                            actual=msg,
                            errors_count=1,
                            anomalies=[
                                AnomalyFinding(
                                    scenario=sc.name,
                                    kind="api_forbidden" if exc.is_forbidden else "api_error",
                                    severity="FAIL",
                                    message=msg,
                                    ts=utc_now_iso(),
                                )
                            ],
                        )
                    except Exception as exc:
                        record_action(f"Необработанная ошибка в сценарии {sc.name}: {exc}")
                        res = ScenarioResult(
                            name=sc.name,
                            title_ru=sc.title_ru,
                            status=Status.FAIL,
                            duration_sec=0.0,
                            what_done=f"Запуск сценария {sc.name}",
                            expected="Корректное завершение сценария без исключений",
                            actual=f"Исключение: {masker.mask_text(str(exc))}",
                            errors_count=1,
                        )
                    sc_finished_at = utc_now_iso()
                    if not res.started_at:
                        res.started_at = sc_started_at
                    if not res.finished_at:
                        res.finished_at = sc_finished_at
                    results.append(res)
                    progress.print_scenario_status(res)
                    for anomaly in res.anomalies:
                        ui.print_anomaly_notice(anomaly)
                    progress.advance(1)
        else:
            # Fuzz mode: first run preflight so client_exe & temp proxy rule are ready
            preflight_sc = ALL_SCENARIOS["preflight"]
            pre_started_at = utc_now_iso()
            pre_res = preflight_sc.run(ctx)
            pre_finished_at = utc_now_iso()
            if not pre_res.started_at:
                pre_res.started_at = pre_started_at
            if not pre_res.finished_at:
                pre_res.finished_at = pre_finished_at
            results.append(pre_res)
            with ui.progress_context(1) as progress:
                progress.print_scenario_status(pre_res)
                ctx.on_step = lambda msg: progress.update(1, 1, msg)
                fuzz_results, fuzz_anomalies, fuzz_leaks = run_fuzz(
                    ctx,
                    minutes=float(args.minutes),
                    on_round=lambda rnum, desc: progress.update(
                        1, 1, f"Fuzz раунд #{rnum}: {desc}"
                    ),
                )
                results.extend(fuzz_results)
                for anomaly in fuzz_anomalies:
                    ui.print_anomaly_notice(anomaly)
                progress.advance(1)

        # Re-attribute delayed routing.decision.summary leaks by first_seen
        deferred_all: list[LeakFinding] = leak_detector.drain_deferred_leaks()
        for r in results:
            if isinstance(r.metrics, dict) and "_deferred_leaks" in r.metrics:
                extra_def = r.metrics.pop("_deferred_leaks")
                if isinstance(extra_def, list):
                    deferred_all.extend(x for x in extra_def if isinstance(x, LeakFinding))
        if deferred_all:
            before_counts = {id(r): len(r.leaks) for r in results}
            unmatched_deferred = reattribute_deferred_leaks(results, deferred_all)
            for r in results:
                prev = before_counts.get(id(r), 0)
                if len(r.leaks) > prev:
                    for new_lk in r.leaks[prev:]:
                        ui.print_leak_alert(new_lk)
            if unmatched_deferred:
                for ulk in unmatched_deferred:
                    ui.print_leak_alert(ulk)
                fuzz_leaks.extend(unmatched_deferred)

    except KeyboardInterrupt:
        record_action("Выполнение прервано пользователем, выполняется откат...")
    finally:
        # 1. Restore config guard (removes only harness temporary rules)
        unremovable_temp_rules: list[dict[str, str]] = []
        config_rollback_error = ""
        if config_guard is not None:
            prev_restore_res = getattr(config_guard, "last_restore_result", None)
            ever_added = bool(getattr(config_guard, "ever_added_temp_rules", False))
            had_temp_rules = config_guard.has_temp_rules() or config_guard.has_orphan_temp_rules()
            restore_detailed_fn = getattr(config_guard, "restore_detailed", None)
            try:
                if callable(restore_detailed_fn):
                    res = restore_detailed_fn(retries=3)
                    if res.ok:
                        if res.had_rules or had_temp_rules:
                            if res.restored_prior:
                                restored_list = ", ".join(
                                    masker.mask_text(str(item.get("process") or ""))
                                    for item in res.restored_prior
                                    if item.get("process")
                                )
                                record_action(
                                    "Временные правила стенда удалены из конфигурации Ashgate"
                                    + (
                                        f"; восстановлены исходные правила: {restored_list}"
                                        if restored_list
                                        else ""
                                    )
                                )
                            else:
                                record_action(
                                    "Временные правила стенда удалены из конфигурации Ashgate"
                                )
                        elif ever_added or (
                            prev_restore_res is not None and prev_restore_res.had_rules
                        ):
                            if prev_restore_res is not None and not prev_restore_res.ok:
                                unremovable_temp_rules = (
                                    list(prev_restore_res.remaining)
                                    or config_guard.remaining_temp_rules()
                                )
                                config_rollback_error = masker.mask_text(
                                    prev_restore_res.error
                                    or config_guard.rollback_error
                                    or "Предыдущий откат временных правил завершился с ошибкой"
                                )
                                record_action(
                                    f"ОШИБКА отката временных правил: {config_rollback_error}"
                                )
                                ui.console.print(
                                    f"[bold red]ОШИБКА отката временных правил:[/bold red] {config_rollback_error}"
                                )
                            else:
                                record_action(
                                    "Временные правила стенда уже были откачены ранее в этом запуске"
                                )
                        else:
                            record_action(
                                "Временные правила не добавлялись — откат конфигурации не требуется"
                            )
                    else:
                        unremovable_temp_rules = (
                            list(res.remaining) or config_guard.remaining_temp_rules()
                        )
                        config_rollback_error = masker.mask_text(
                            res.error
                            or config_guard.rollback_error
                            or "Откат временных правил не подтверждён"
                        )
                        leftover_str = ", ".join(
                            masker.mask_text(str(item.get("process") or ""))
                            for item in unremovable_temp_rules
                            if item.get("process")
                        )
                        record_action(
                            f"ОШИБКА отката временных правил: {config_rollback_error}"
                            + (f" (остались: {leftover_str})" if leftover_str else "")
                        )
                        ui.console.print(
                            f"[bold red]ОШИБКА отката временных правил:[/bold red] {config_rollback_error}"
                        )
                else:
                    ok = bool(config_guard.restore(retries=3))
                    if not ok:
                        unremovable_temp_rules = config_guard.remaining_temp_rules()
                        config_rollback_error = masker.mask_text(
                            config_guard.rollback_error
                            or "Откат временных правил вернул False"
                        )
                        record_action(
                            f"ОШИБКА отката временных правил: {config_rollback_error}"
                        )
                        ui.console.print(
                            f"[bold red]ОШИБКА отката временных правил:[/bold red] {config_rollback_error}"
                        )
                    elif had_temp_rules or ever_added:
                        record_action(
                            "Временные правила стенда удалены из конфигурации Ashgate"
                        )
                    else:
                        record_action(
                            "Временные правила не добавлялись — откат конфигурации не требуется"
                        )
            except APIError as exc:
                unremovable_temp_rules = config_guard.remaining_temp_rules()
                config_rollback_error = masker.mask_text(
                    config_guard.rollback_error or str(exc)
                )
                record_action(
                    f"Откат временных правил отклонён сервером Ashgate (HTTP {exc.status}): "
                    f"{config_rollback_error}"
                )
                ui.console.print(
                    f"[bold red]ОШИБКА отката временных правил (HTTP {exc.status}):[/bold red] {config_rollback_error}"
                )
            except Exception as exc:
                unremovable_temp_rules = config_guard.remaining_temp_rules()
                config_rollback_error = masker.mask_text(
                    config_guard.rollback_error or str(exc)
                )
                record_action(
                    f"Ошибка при откате временных правил: {config_rollback_error}"
                )
                ui.console.print(
                    f"[bold red]ОШИБКА отката временных правил:[/bold red] {config_rollback_error}"
                )

        # 2. Cleanup worker processes & temp binaries
        if worker is not None:
            try:
                worker.cleanup()
                record_action("Временные воркеры и файлы очищены")
            except Exception as exc:
                record_action(f"Предупреждение при очистке воркеров: {exc}")

        # 3. Close API client (rolls back temporary HKLM policy) AND explicitly verify rollback
        if api_client is not None:
            try:
                api_client.close()
            except Exception as exc:
                record_action(f"Ошибка при закрытии API-клиента: {exc}")
            if used_launch or api_client.policy_rollback_ok is not None:
                ok_clean, detail = verify_debug_policy_cleaned()
                policy_rollback_ok = ok_clean and (api_client.policy_rollback_ok is not False)
                record_action(
                    f"Проверка отката HKLM-политики WebView2: ok={policy_rollback_ok} ({detail})"
                )
                if caps is not None:
                    caps.hklm_policy_verified_clean = policy_rollback_ok

        # 4. Save cross-run state memory
        try:
            state_store.save()
            record_action(f"Память между прогонами сохранена: {state_store.stats()}")
        except Exception as exc:
            record_action(f"Не удалось сохранить state_store: {exc}")

    finished_at = utc_now_iso()
    duration_sec = round(time.monotonic() - started_mono, 2)

    routed_via_proxy = bool(ctx.client_routed_via_proxy) if ctx is not None else False
    leak_testing_requested = args.command == "fuzz" or any(
        name in ("ru_traffic", "foreign_control") for name in requested_names
    )
    if bool(args.log_only) and not routed_via_proxy:
        incomplete_run = True
        proxy_route_verified = False
        incomplete_reason = (
            "Режим --log-only без локального API: тестовый клиент не добавлен в прокси-правило Ashgate, "
            "утечки РФ не проверялись."
        )
    elif leak_testing_requested and not routed_via_proxy:
        incomplete_run = True
        proxy_route_verified = False
        incomplete_reason = "Маршрут тестового клиента через прокси Ashgate не был установлен."
    else:
        proxy_route_verified = True
        incomplete_run = False
        incomplete_reason = ""

    config_rollback_ok = not (bool(unremovable_temp_rules) or bool(config_rollback_error))
    verdict, total_leaks, exit_code = _compute_verdict(
        results,
        extra_leaks=fuzz_leaks,
        policy_rollback_ok=policy_rollback_ok,
        proxy_route_verified=proxy_route_verified,
        incomplete_run=incomplete_run,
        incomplete_reason=incomplete_reason,
        config_rollback_ok=config_rollback_ok,
    )

    meta = RunMetadata(
        run_id=run_id,
        started_at=started_at,
        finished_at=finished_at,
        duration_sec=duration_sec,
        mode=f"run ({args.scenarios})" if args.command == "run" else f"fuzz ({args.minutes:g}m)",
        seed=seed,
        replay_cmd=replay_cmd,
        scenarios_requested=(
            _parse_scenarios_arg(args.scenarios) if args.command == "run" else ["fuzz"]
        ),
        ashgate_version=(caps.version if caps else ""),
        ashgate_build=(caps.build if caps else ""),
        capabilities=(caps.to_dict() if caps else {}),
        verdict=verdict,
        total_leaks=total_leaks,
        exit_code=exit_code,
        policy_rollback_ok=policy_rollback_ok,
        proxy_route_verified=proxy_route_verified,
        incomplete_run=incomplete_run,
        incomplete_reason=incomplete_reason,
        active_proxy_name=(caps.active_proxy_name if caps else ""),
        active_proxy_reason=(caps.active_proxy_reason if caps else ""),
        unremovable_temp_rules=unremovable_temp_rules,
        config_rollback_error=config_rollback_error,
    )

    builder = ReportBuilder(reports_root=reports_dir, masker=masker)
    report_paths = builder.build_report(
        meta=meta,
        results=results,
        perf_samples=perf_samples,
        action_log=action_log,
        log_watcher=log_watcher,
        fuzz_anomalies=fuzz_anomalies,
    )
    ui.print_summary(results, meta, report_html_path=report_paths.get("html"))
    return exit_code


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "list-scenarios":
        return _cmd_list_scenarios()
    if args.command == "sample-report":
        paths = generate_sample_report(
            out_dir=Path(args.out_dir),
            run_dir_name=args.run_dir_name,
        )
        console = Console()
        console.print(f"[bold green]Пример отчёта создан:[/bold green] {paths['html']}")
        return 0
    return _execute_run_or_fuzz(args)


if __name__ == "__main__":
    raise SystemExit(main())
