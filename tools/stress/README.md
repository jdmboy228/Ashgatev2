# Ashgate Stress Harness

Автоматический стресс-тест и проверка утечек российского трафика через зарубежный мост Ashgate на Windows.

Стенд поднимает нагрузку, гоняет РФ-трафик через перехватываемое приложение и опубликованные порты, проверяет
маршрутизацию и классификацию, ищет утечки и аномалии и собирает самодостаточный HTML-отчёт. Поддерживается
**Ashgate 0.9.19**; на **0.9.18** фичи из PR #17 (защита РФ, `ruProtectPublished`, `/api/ru/classify`) мягко
помечаются `SKIP`, а не падают.

---

## Быстрый старт (без перезапуска Ashgate)

Рекомендуемый способ — через локальный файл автообнаружения `%ProgramData%\Ashgate\test-api.json` (доступ только Администраторам и SYSTEM; резерв для старых сборок — `%LOCALAPPDATA%\Ashgate\test-api.json`) и готовый UAC-лаунчер:

1. В уже запущенном Ashgate включите **Настройки → Разрешить локальные тесты** (Ashgate создаст `%ProgramData%\Ashgate\test-api.json` без перезапуска приложения).
2. Запустите двойным кликом **`Ashgate Stress Test.cmd`** в каталоге `tools/stress/` (скрипт сам запросит права администратора через UAC, при первом запуске создаст `.venv` и установит зависимости, прогонит `run --scenarios all` и предложит открыть свежий `report.html` в браузере; дополнительные аргументы командной строки, например `--killswitch` или `--scenarios preflight,ru_traffic`, пробрасываются внутрь).

---

## Установка (вручную)

Требуется **Python 3.11+** (Windows).

```bash
cd tools/stress
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

Полная поддержка HTTP/3 / QUIC (`aioquic>=1.2`) входит в `requirements.txt` и устанавливается автоматически:
- при первом запуске `Ashgate Stress Test.cmd` (или через `pip install -r requirements.txt`);
- при повторных запусках в существующем `.venv` скрипт проверяет `import aioquic` и при необходимости доустанавливает зависимости.

С `aioquic` пробы `h3` отправляют полноценный **RFC 9000 QUIC v1 Initial** с реальным **TLS 1.3 ClientHello** (SNI + ALPN `h3`) и выполняют QUIC-хендшейк / HTTP/3 `HEAD`. Если в нестандартном окружении `aioquic` отсутствует, стенд автоматически деградирует в заглушку `quic-initial-fallback` с пометкой `quic_fallback_used=True` в отчёте.

---

## Основные команды

Все команды выполняются из каталога `tools/stress`.

| Команда | Назначение |
| --- | --- |
| `Ashgate Stress Test.cmd` | Быстрый запуск полного прогона с UAC-повышением и автоустановкой `.venv` |
| `python -m stress list-scenarios` | Список всех сценариев с описаниями |
| `python -m stress run --scenarios all` | Полный прогон (автоподключение через `test-api.json`, резерв — CDP 9222) |
| `python -m stress run --scenarios preflight,ru_traffic,ru_classify` | Выбранные сценарии |
| `python -m stress run --scenarios all --seed <число>` | Точное воспроизведение прогона (порядок, цели) |
| `python -m stress run --scenarios all --proxy <имя>` | Явный выбор прокси из конфигурации Ashgate для тестовых правил |
| `python -m stress run --scenarios all --test-api-file <путь>` | Явный путь к `test-api.json` |
| `python -m stress run --scenarios all --launch` | Автозапуск Ashgate с WebView2 remote debugging |
| `python -m stress run --scenarios all --killswitch` | Деструктивная проверка Kill Switch |
| `python -m stress run --scenarios all --log-only` | Явный неполный режим без API — только анализ журналов (утечки не проверяются, код возврата `1`) |
| `python -m stress fuzz --minutes 15` | Длительный случайный поиск проблем, утечек и аномалий |
| `python -m stress sample-report` | Демонстрационный отчёт с замаскированными данными |

### Сценарии

Порядок фиксирован: `preflight` всегда первый, `killswitch` последний, средние перемешиваются по seed.

| Код | Что проверяет |
| --- | --- |
| `preflight` | Окружение, процесс `ashgate.exe`, API, драйвер, журналы, временное правило |
| `ru_traffic` | РФ-трафик (HTTP/1.1, HTTP/2, HTTP/3/QUIC, raw TCP, UDP, DoH) идёт напрямую |
| `foreign_control` | Зарубежный трафик совпадает по внешнему IP с мостом |
| `published_proxy` | РФ-защита через опубликованные SOCKS5 / HTTP порты |
| `child_inherit` | Наследование правил: дочерние процессы из Downloads/Temp (0.9.19+) |
| `ru_classify` | `/api/ru/classify` (`?process=`, `?domain=`, `?ip=`) и однофамильцы |
| `load_stress` | Параллельные, долгие и быстрые переподключения; CPU/RAM/handles |
| `killswitch` | WFP и сторожевой процесс (только с `--killswitch`) |

### Способы подключения к локальному API

По умолчанию (без `--launch` и `--api-url`/`--api-token`) стенд пробует подключиться в следующем порядке:

1. **`%ProgramData%\Ashgate\test-api.json`** (или `--test-api-file`; с резервом на `%LOCALAPPDATA%\Ashgate\test-api.json`) — включается в Ashgate через **Настройки → Разрешить локальные тесты** без перезапуска. Файл защищён ACL только для Администраторов и SYSTEM, а токен не имеет доступа к секретам прокси, QR и отключению Kill Switch. Проверяются локальность URL, живой PID `ashgate.exe` и совпадение версии с `/api/state`.
2. **WebView2 CDP (резервный вариант)** — если `test-api.json` отсутствует или устарел, стенд ищет уже запущенный Ashgate через remote debugging на порту **9222** (`--cdp-port`):

```bat
set WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9222
ashgate.exe
```

3. **Явные параметры / `--launch` / `--log-only`** — `--api-url` и `--api-token` (или переменные `ASHGATE_API_URL` / `ASHGATE_API_TOKEN`), либо `--launch` (запускает Ashgate с временной HKLM-политикой remote debugging и **гарантированно откатывает её в `finally`** с проверкой чистоты отката). Если локальный API недоступен, стенд **не** переходит молча в `--log-only`, а сразу завершается с кодом `1` и подсказкой включить **Настройки → Разрешить локальные тесты**. Неполный режим `--log-only` включается только явным флагом; маршрутизация через `--proxy <имя>` по умолчанию берёт прокси первого включённого правила.

### Таймауты воркера

Таймауты подпроцессов (`batch_requests`, `load_stress`, `external_ip`) вычисляются динамически (`estimate_job_timeout`) исходя из числа целей и параметров нагрузки. При превышении таймаута стенд сохраняет частичные результаты прогресса, фиксирует `ΔruViaProxy`, `ru_bypassed` и аномалию `worker_timeout` (`WARN`), а при утечке возвращает `FAIL`.

---

## Права администратора

| Режим | Администратор |
| --- | --- |
| `Ashgate Stress Test.cmd` | **Запрашивается автоматически через UAC** |
| `run` через `test-api.json` (`%ProgramData%\Ashgate\test-api.json`) | **Требуется** (файл доступен только Администраторам и SYSTEM) |
| `run` через уже поднятый CDP (`9222`) | **Не требуется** (но желателен для полного чтения системных процессов/ETW) |
| `run` с `--api-url` / `--api-token` | **Не требуется** |
| `run --log-only` | **Не требуется** |
| `run --launch` | **Требуется** |
| `run --killswitch` | **Требуется** |

Запускайте терминал **от имени администратора** для `--launch` и `--killswitch`.

---

## Длительность прогона

| Прогон | Ориентир |
| --- | --- |
| Быстрая проверка (`preflight,ru_classify,foreign_control`) | ~15–30 секунд |
| `run --scenarios all` без `--killswitch` | ~1.5–2.5 минуты |
| `run --scenarios all --killswitch` | ~2–3 минуты |
| `fuzz --minutes N` | задаётся параметром `N` |

---

## Артефакты отчёта

Каталог прогона: `tools/stress/reports/<дата-время>/` (формат `ГГГГ-ММ-ДД_ЧЧ-ММ-СС`). Каталог в `.gitignore`.

| Файл | Содержимое |
| --- | --- |
| `report.html` | Самодостаточный офлайн-отчёт с SVG-графиками; открывается двойным кликом |
| `actions.log` | Журнал действий стенда (с маскированием) |
| `ashgate-slice.jsonl` | Срез `ashgate.jsonl` за прогон |
| `ashgate-slice.log` | Срез `ashgate.log` за прогон |
| `results.json` | Машинно-читаемые результаты для CI и разбора |

---

## Память между прогонами

Файл `tools/stress/state/history.json` (в `.gitignore`) сохраняется после каждого прогона и даёт:

- **приоритет непроверенным целям** — реже посещённые и новые цели проверяются в первую очередь;
- **автоматическую регрессию** — прошлые утечки и расхождения классификации перепроверяются в следующих прогонах.

---

## Безопасность и коды возврата

Единый `SecretMasker` маскирует **все** артефакты и вывод консоли:

- IP моста → `A.B.*.*` (IPv6 → `x:y::*`), приватные/loopback-адреса остаются читаемыми;
- UUID, `vless://`-ссылки, `X-Ashgate-Token`;
- пароли и токены (`password`, `passwd`, `pwd`, `secret`, `token`, …);
- DPAPI-поля `sealed`.

Коды возврата процесса:

| Код | Значение |
| --- | --- |
| `0` | Утечек и сбоев нет |
| `1` | Сбой сценария или ошибка отката HKLM-политики (без утечки) |
| `2` | Обнаружена хотя бы одна утечка РФ через мост |

Код `2` имеет приоритет над `1`: если найдена утечка, возвращается `2` независимо от прочих ошибок.
