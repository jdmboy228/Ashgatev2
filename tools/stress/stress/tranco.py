"""Загрузка и кэширование списка Tranco Top-1M.

Tranco (https://tranco-list.eu) — публичный рейтинг доменов, обновляемый
ежедневно. Харнесс скачивает архив ``top-1m.csv.zip``, разбирает CSV
``rank,domain`` и кэширует его рядом с ``state_dir`` на 7 дней.

Никаких секретов модуль не использует. Любая сетевая или парсинговая
ошибка не роняет харнесс: вместо Tranco возвращается безопасный
:data:`stress.fixtures.FALLBACK_RUNET_DOMAINS` и фиксированный набор
иностранных контрольных доменов.
"""

from __future__ import annotations

import io
import logging
import random
import time
import urllib.request
import zipfile
from pathlib import Path

from .fixtures import (
    FALLBACK_RUNET_DOMAINS,
    FIXED_FOREIGN_CONTROL_DOMAINS,
    is_stop_listed,
)

__all__ = [
    "CACHE_FILENAME",
    "CACHE_MAX_AGE_SECONDS",
    "TRANCO_ZIP_URL",
    "load_tranco_domains",
    "parse_tranco_csv",
]

log = logging.getLogger(__name__)

TRANCO_ZIP_URL = "https://tranco-list.eu/top-1m.csv.zip"
CACHE_FILENAME = "tranco_top1m.csv"
CACHE_MAX_AGE_SECONDS = 7 * 24 * 60 * 60
_USER_AGENT = "ashgate-stress-harness/0.1"
# Зона ``.рф`` в punycode, на случай если CSV отдаёт ASCII-форму.
_RU_TLDS: tuple[str, ...] = (".ru", ".рф", ".su", ".xn--p1ai")


# ---------------------------------------------------------------------------
# Парсинг
# ---------------------------------------------------------------------------


def _is_ru_domain(domain: str) -> bool:
    return domain.endswith(_RU_TLDS)


def parse_tranco_csv(csv_text: str) -> tuple[list[str], list[str]]:
    """Разбирает CSV Tranco в ``(ru_tld_domains, other_domains)``.

    Понимает строки ``rank,domain`` (упорядоченные и не очень), пропускает
    заголовок/комментарии, дубликаты и всё, что попало в стоп-лист.
    Порядок внутри каждой части сохраняется как в CSV.
    """
    ru: list[str] = []
    other: list[str] = []
    seen: set[str] = set()

    for raw_line in csv_text.splitlines():
        line = raw_line.strip().lstrip("﻿")
        if not line or line.startswith("#"):
            continue
        rank, _, rest = line.partition(",")
        if not rest or not rank.strip().isdigit():
            continue  # заголовок "rank,domain" или мусорная строка
        domain = rest.split(",", 1)[0].strip().strip('"').lower().rstrip(".")
        if not domain or " " in domain or "/" in domain:
            continue
        if domain in seen or is_stop_listed(domain):
            continue
        seen.add(domain)
        (ru if _is_ru_domain(domain) else other).append(domain)
    return ru, other


# ---------------------------------------------------------------------------
# Кэш
# ---------------------------------------------------------------------------


def _read_cache(cache_path: Path, max_age_seconds: float) -> str | None:
    """Читает кэш, если он не старше ``max_age_seconds``; иначе ``None``."""
    try:
        stat = cache_path.stat()
        if time.time() - stat.st_mtime > max_age_seconds:
            return None
        return cache_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _read_cache_any_age(cache_path: Path) -> str | None:
    try:
        return cache_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _write_cache(cache_path: Path, csv_text: str) -> None:
    """Пишет кэш атомарно; ошибка записи не должна ронять прогон."""
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = cache_path.with_name(cache_path.name + ".tmp")
        tmp_path.write_text(csv_text, encoding="utf-8")
        tmp_path.replace(cache_path)
    except OSError as exc:  # noqa: BLE001 - кэш необязателен
        log.warning("не удалось записать кэш Tranco %s: %s", cache_path, exc)


# ---------------------------------------------------------------------------
# Загрузка
# ---------------------------------------------------------------------------


def _download_csv(timeout: float) -> str:
    """Скачивает zip Tranco и возвращает текст единственного CSV внутри."""
    request = urllib.request.Request(
        TRANCO_ZIP_URL,
        headers={"User-Agent": _USER_AGENT, "Accept": "application/zip,*/*"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        archive = response.read()
    with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
        csv_name = next(
            (name for name in bundle.namelist() if name.lower().endswith(".csv")),
            None,
        )
        if csv_name is None:
            raise ValueError("в архиве Tranco нет CSV")
        return bundle.read(csv_name).decode("utf-8", errors="replace")


def _sample(domains: list[str], limit: int, rng: random.Random) -> list[str]:
    """Дедуплицирует и детерминированно сэмплирует не более ``limit``."""
    unique = list(dict.fromkeys(domains))
    if limit <= 0:
        return []
    if len(unique) <= limit:
        return unique
    return sorted(rng.sample(unique, limit))


def _fallback_lists(
    rng: random.Random, ru_limit: int, global_limit: int
) -> tuple[list[str], list[str]]:
    """Резервные списки на случай отсутствия сети/кэша."""
    ru = [domain for domain in FALLBACK_RUNET_DOMAINS if not is_stop_listed(domain)]
    other = [
        domain for domain in FIXED_FOREIGN_CONTROL_DOMAINS if not is_stop_listed(domain)
    ]
    return _sample(ru, ru_limit, rng), _sample(other, global_limit, rng)


def load_tranco_domains(
    state_dir: Path,
    rng: random.Random,
    *,
    ru_limit: int = 200,
    global_limit: int = 100,
    allow_network: bool = True,
    timeout: float = 10.0,
) -> tuple[list[str], list[str]]:
    """Возвращает ``(ru_tld_domains, other_domains)`` из Tranco Top-1M.

    * Свежий кэш (``state_dir/tranco_top1m.csv``, 7 дней) используется без сети.
    * При ``allow_network=True`` кэш при необходимости скачивается и обновляется.
    * При ``allow_network=False`` допускается устаревший кэш, а без него —
      :data:`~stress.fixtures.FALLBACK_RUNET_DOMAINS`.
    * Любая ошибка сети/архива/парсинга приводит к фолбэку, не к исключению.

    Сэмплирование детерминировано для заданного ``rng``.
    """
    state_dir = Path(state_dir)
    cache_path = state_dir / CACHE_FILENAME

    csv_text = _read_cache(cache_path, CACHE_MAX_AGE_SECONDS)

    if csv_text is None and allow_network:
        try:
            csv_text = _download_csv(timeout)
            _write_cache(cache_path, csv_text)
        except Exception as exc:  # noqa: BLE001 - сеть/архив не должны ронять прогон
            log.warning("Tranco недоступен (%s); использую fallback-список", exc)
            csv_text = None

    if csv_text is None and not allow_network:
        csv_text = _read_cache_any_age(cache_path)
        if csv_text is None:
            log.info("Tranco: сети нет и кэша нет; использую fallback-список")

    if csv_text is not None:
        try:
            ru, other = parse_tranco_csv(csv_text)
        except Exception as exc:  # noqa: BLE001 - парсер не должен ронять прогон
            log.warning("не удалось разобрать Tranco (%s); использую fallback", exc)
        else:
            if ru or other:
                return (
                    _sample(ru, ru_limit, rng),
                    _sample(other, global_limit, rng),
                )
            log.warning("Tranco не дал доменов (пустой/битый кэш); использую fallback")

    return _fallback_lists(rng, ru_limit, global_limit)
