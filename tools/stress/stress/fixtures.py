"""Несекретные статические фикстуры стресс-теста Ashgate.

Модуль не делает сетевых запросов и не читает файлы: только константы и
чистые предикаты. Сценарии и unit-тесты используют его как эталон:

* :func:`is_stop_listed` — домены, которые нельзя гонять через RU-bypass
  (госуслуги, банки, платёжные системы, страницы логина);
* списки RU/иностранных контрольных доменов и эхо-сервисов;
* ожидаемая классификация процессов (эталон — ``internal/rubypass/apps.go``);
* профили User-Agent и TLS для рандомизации проверок.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# Контрольные домены
# ---------------------------------------------------------------------------

# Стабильные российские сайты (не банки и не госуслуги) для проверки
# маршрутизации «напрямую» через RU-bypass. Один IDN, чтобы проверять
# punycode-путь (``яндекс.рф`` -> ``xn--d1acpjx3f.xn--p1ai``).
FIXED_RU_CONTROL_DOMAINS: list[str] = [
    "ya.ru",
    "yandex.ru",
    "habr.com",
    "yastatic.net",
    "userapi.com",
    "яндекс.рф",
]

# Лёгкие RU-эндпоинты, возвращающие IP клиента или короткий текст/JSON.
# Используются как fallback-цепочка, если первый не ответил.
FIXED_RU_ECHO_URLS: list[str] = [
    "https://yandex.ru/internet/api/v0/ip",
    "https://ip.mail.ru/",
    "https://2ip.ru/",
    "https://api.2ip.me/ip.txt",
]

# Должны классифицироваться как НЕ-RU и идти через прокси.
FIXED_FOREIGN_CONTROL_DOMAINS: list[str] = [
    "example.com",
    "cloudflare.com",
    "github.com",
    "wikipedia.org",
]

FOREIGN_IP_ECHO_URLS: list[str] = [
    "https://api.ipify.org?format=text",
    "https://ifconfig.me/ip",
    "https://1.1.1.1/cdn-cgi/trace",
]

# «Двойники» российских брендов в иностранных зонах. Намеренно отсутствуют
# в builtin-списке ``internal/rubypass/domains.go`` и обязаны идти через
# прокси, а не напрямую.
FOREIGN_LOOKALIKE_DOMAINS: list[str] = [
    "mail.com",
    "tele2.com",
    "rbc.com",
    "mts.com",
    "beeline.com",
]

# Публичные резолверы Yandex.DNS (IPv4/IPv6) — проверка DNS-пути.
YANDEX_DOH_IPS: list[str] = ["77.88.8.8", "77.88.8.1"]
YANDEX_DOH_IPV6: list[str] = [
    "2a02:6b8::feed:0ff",
    "2a02:6b8:0:1::feed:0ff",
]

# ---------------------------------------------------------------------------
# Классификация процессов
# ---------------------------------------------------------------------------

# Ожидаемые результаты для ``/api/ru/classify`` (process-часть), сверенные с
# ``internal/rubypass/apps.go``. ``browser.exe`` вне пути ``\Yandex\`` — не
# браузер и не российское приложение (защита от подмены имени).
PROCESS_CLASSIFY_CASES: list[dict[str, object]] = [
    {"process": "yandex.exe", "russian_app": True, "webview2": False, "browser": True},
    {
        "process": (
            r"C:\Users\u\AppData\Local\Yandex\YandexBrowser"
            r"\Application\browser.exe"
        ),
        "russian_app": True,
        "webview2": False,
        "browser": True,
    },
    {"process": "sberbank.exe", "russian_app": True, "webview2": False, "browser": False},
    {"process": "vkplay.exe", "russian_app": True, "webview2": False, "browser": False},
    {"process": "avp.exe", "russian_app": True, "webview2": False, "browser": False},
    {
        "process": "msedgewebview2.exe",
        "russian_app": True,
        "webview2": True,
        "browser": False,
    },
    {"process": "chrome.exe", "russian_app": False, "webview2": False, "browser": True},
    {"process": "firefox.exe", "russian_app": False, "webview2": False, "browser": True},
    {"process": "msedge.exe", "russian_app": False, "webview2": False, "browser": True},
    {"process": "discord.exe", "russian_app": False, "webview2": False, "browser": False},
    {"process": "spotify.exe", "russian_app": False, "webview2": False, "browser": False},
    {
        "process": r"C:\OtherApp\browser.exe",
        "russian_app": False,
        "webview2": False,
        "browser": False,
    },
]

# ---------------------------------------------------------------------------
# Стоп-лист: госуслуги, банки, платёжные системы, страницы входа
# ---------------------------------------------------------------------------

# Полные доменные суффиксы: блокируется сам домен и все поддомены.
STOP_LIST_SUFFIXES: tuple[str, ...] = (
    # Российские государственные сервисы.
    "gov.ru",
    "gosuslugi.ru",
    "gosuslugi.com",
    "госуслуги.рф",
    "xn--c1aay4a5d.xn--p1ai",
    "nalog.ru",
    "налог.рф",
    "xn--80ajghjn.xn--p1ai",
    "mil.ru",
    "kremlin.ru",
    "президент.рф",
    "xn--d1abbgf6aiiy.xn--p1ai",
    "правительство.рф",
    "xn--80aealotwbjpid2k.xn--p1ai",
    "mos.ru",
    "mvd.ru",
    "fsb.ru",
    "cbr.ru",
    "pfr.gov.ru",
    "sfr.gov.ru",
    "fssp.gov.ru",
    "customs.gov.ru",
    # Банки и платёжные системы с собственным доменом.
    "open.ru",
)

# Ключевые слова. Банковские/платёжные имена матчатся как префикс
# DNS-метки (``sber`` покрывает ``sber.ru``, ``online.sberbank.ru``,
# ``sberbank.com``); auth-метки (``login``, ``pay``, ...) — как точная
# метка в любом месте домена.
STOP_LIST_KEYWORDS: tuple[str, ...] = (
    # Банки и платёжные системы.
    "sberbank",
    "sber",
    "vtb",
    "tbank",
    "tinkoff",
    "alfabank",
    "gazprombank",
    "raiffeisen",
    "sovcombank",
    "pochtabank",
    "psbank",
    "rshb",
    "mkb",
    "nspk",
    "mirpay",
    "yoomoney",
    "yookassa",
    "cloudpayments",
    "qiwi",
    "robokassa",
    "paykeeper",
    "unitpay",
    # Поддомены логина, оплаты и банкинга.
    "login",
    "auth",
    "id",
    "oauth",
    "sso",
    "pay",
    "checkout",
    "bank",
    "online",
)

# Auth-метки проверяются как точная метка, чтобы ``ideal.ru`` или
# ``ident.ru`` не попадали в стоп-лист из-за префикса «id».
_AUTH_LABEL_KEYWORDS: frozenset[str] = frozenset(
    {"login", "auth", "id", "oauth", "sso", "pay", "checkout", "bank", "online"}
)
_BANK_LABEL_PREFIXES: tuple[str, ...] = tuple(
    keyword for keyword in STOP_LIST_KEYWORDS if keyword not in _AUTH_LABEL_KEYWORDS
)


def _normalize_domain(value: str) -> str:
    """Приводит URL/хост к нижнему регистру без схемы, порта и точки в конце."""
    domain = (value or "").strip().lower()
    if "://" in domain:
        domain = domain.split("://", 1)[1]
    domain = domain.split("/", 1)[0]
    if "@" in domain:
        domain = domain.rsplit("@", 1)[1]
    if domain.startswith("["):  # IPv6-литерал — не домен.
        return ""
    domain = domain.split(":", 1)[0]
    return domain.strip().rstrip(".")


def is_stop_listed(domain: str) -> bool:
    """True, если домен нельзя гонять напрямую (госуслуги/банк/логин).

    Принимает домен, хост или URL; регистр и завершающая точка не важны.
    """
    normalized = _normalize_domain(domain)
    if not normalized:
        return False

    for suffix in STOP_LIST_SUFFIXES:
        if normalized == suffix or normalized.endswith("." + suffix):
            return True

    for label in normalized.split("."):
        if label in _AUTH_LABEL_KEYWORDS:
            return True
        for prefix in _BANK_LABEL_PREFIXES:
            if label.startswith(prefix):
                return True
    return False


# ---------------------------------------------------------------------------
# Запасной список RuNet (без сети / ошибка Tranco)
# ---------------------------------------------------------------------------

# Безопасные, широко известные российские сайты и CDN: новости, техника,
# медиа, маркетплейсы, погода, порталы. Без госуслуг, банков и страниц входа.
FALLBACK_RUNET_DOMAINS: list[str] = [
    "habr.com",
    "rbc.ru",
    "lenta.ru",
    "kinopoisk.ru",
    "gismeteo.ru",
    "ozon.ru",
    "wildberries.ru",
    "avito.ru",
    "2gis.ru",
    "pikabu.ru",
    "vc.ru",
    "dtf.ru",
    "sports.ru",
    "championat.com",
    "rutube.ru",
    "rutube.tv",
    "ivi.ru",
    "ivi.tv",
    "okko.tv",
    "litres.ru",
    "litres.com",
    "hh.ru",
    "drom.ru",
    "auto.ru",
    "cian.ru",
    "dns-shop.ru",
    "mvideo.ru",
    "citilink.ru",
    "lamoda.ru",
    "eda.yandex",
    "yastatic.net",
    "userapi.com",
    "mycdn.me",
    "vk-cdn.net",
    "wbstatic.net",
    "wbbasket.net",
    "ozonusercontent.com",
    "avito.st",
    "habrastorage.org",
    "dzen.ru",
    "dzen.net",
    "rambler.ru",
    "mail.ru",
    "imgsmail.ru",
    "ok.ru",
    "vk.com",
    "lib.ru",
    "bash.im",
    "ixbt.com",
    "3dnews.ru",
    "4pda.to",
    "kp.ru",
    "kommersant.ru",
    "ria.ru",
    "tass.ru",
    "fontanka.ru",
    "ngs.ru",
    "e1.ru",
    "kudago.com",
    "afisha.ru",
]

# ---------------------------------------------------------------------------
# User-Agent'ы и TLS-профили
# ---------------------------------------------------------------------------

USER_AGENTS: list[str] = [
    # Chrome / Windows.
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    # Edge / Windows.
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    # Firefox / Windows.
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) "
    "Gecko/20100101 Firefox/133.0",
    # Safari / macOS.
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    # Яндекс.Браузер / Windows.
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/128.0.0.0 YaBrowser/24.10.0.0 Safari/537.36",
    # Chrome / Android.
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    # Safari / iOS.
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 "
    "Mobile/15E148 Safari/604.1",
    # Chrome / macOS.
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
]

_TLS12 = "TLSv1.2"
_TLS13 = "TLSv1.3"

_CHROMIUM_CIPHERS = (
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
    "ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:"
    "AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA"
)
_FIREFOX_CIPHERS = (
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:"
    "AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA"
)
_SAFARI_CIPHERS = (
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305:"
    "ECDHE-RSA-AES256-SHA384:ECDHE-RSA-AES128-SHA256:"
    "AES256-GCM-SHA384:AES128-GCM-SHA256"
)
_OPENSSL_CIPHERS = "DEFAULT:!aNULL:!eNULL:!MD5"

# Профили для рандомизации SSLContext/ClientHello. ``min_version`` и
# ``max_version`` — имена констант ``ssl.TLSVersion``, ``alpn`` — порядок
# протоколов, ``ciphers`` — строка для ``SSLContext.set_ciphers``.
TLS_PROFILES: list[dict[str, object]] = [
    {
        "name": "chrome_windows",
        "min_version": _TLS12,
        "max_version": _TLS13,
        "alpn": ["h2", "http/1.1"],
        "ciphers": _CHROMIUM_CIPHERS,
    },
    {
        "name": "chrome_macos",
        "min_version": _TLS12,
        "max_version": _TLS13,
        "alpn": ["h2", "http/1.1"],
        "ciphers": _CHROMIUM_CIPHERS,
    },
    {
        "name": "edge_windows",
        "min_version": _TLS12,
        "max_version": _TLS13,
        "alpn": ["h2", "http/1.1"],
        "ciphers": _CHROMIUM_CIPHERS,
    },
    {
        "name": "firefox_windows",
        "min_version": _TLS12,
        "max_version": _TLS13,
        "alpn": ["h2", "http/1.1"],
        "ciphers": _FIREFOX_CIPHERS,
    },
    {
        "name": "safari_macos",
        "min_version": _TLS12,
        "max_version": _TLS13,
        "alpn": ["h2", "http/1.1"],
        "ciphers": _SAFARI_CIPHERS,
    },
    {
        "name": "yandex_browser",
        "min_version": _TLS12,
        "max_version": _TLS13,
        "alpn": ["h2", "http/1.1"],
        "ciphers": _CHROMIUM_CIPHERS,
    },
    {
        "name": "chrome_android",
        "min_version": _TLS12,
        "max_version": _TLS13,
        "alpn": ["h2", "http/1.1"],
        "ciphers": _CHROMIUM_CIPHERS,
    },
    {
        "name": "openssl_default",
        "min_version": _TLS12,
        "max_version": _TLS13,
        "alpn": ["http/1.1"],
        "ciphers": _OPENSSL_CIPHERS,
    },
]
