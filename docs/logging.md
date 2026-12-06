# Журналирование Ashgate: Schema v1

Единый стандарт диагностического журнала для **Ashgate Desktop (Windows)** и
**Ashgate Android**. Это не журнал соединений для вкладки «Подключения», а
машинно-читаемая запись всего, что делает приложение: запуск, конфигурация,
маршрутизация, туннели, failover, DNS, ошибки, зависания и паники. По нему
восстанавливается цепочка «действие пользователя → изменение конфига → попытка
соединения → ошибка» без чтения исходников.

> **Кросс-платформенный стандарт.** Schema v1 внедрена на обеих платформах.
> На Windows Desktop работают библиотека `internal/logging`, экспорт и CLI
> `internal/diag`, сетевой монитор `internal/netmon`, UI-мост и настройки.
> Android (0.1.3–0.1.4, каталог `android/`) пишет записи непосредственно в Schema v1:
> общий каталог и маскировку предоставляет `ashgate-src/internal/logging`,
> Go-мост — `ashgate-src/mobile`, а Kotlin-сторона (`AppLog`, `LogFormatter`,
> `LogExporter`) повторяет формат на устройстве (§1.5).

## 1. Схема v1

### 1.1. Общие правила

- Формат — **JSON Lines (JSONL)**: один JSON-объект на строку, UTF-8 без BOM,
  перевод строки `\n`. Объекты не переносятся на несколько строк.
- Все ключи — `snake_case`, плоские. Вложенных объектов в контексте нет: группа
  `slog` (`slog.Group("vless", ...)`) разворачивается в ключи с точкой —
  `vless.uuid`, `vless.network`.
- Поля схемы (`ts`, `level`, `event`, `component`, `msg`, `run_id`, `op_id`,
  `conn_id`, `parent_id`, `pid`, `goroutine`, `source`, `duration_ms`, `result`,
  `err`, `err_type`, `err_code`, `err_chain`, `stack`, `recovered`) зарезервированы.
  Если контекстное поле называется так же, оно сохраняется с префиксом:
  `msg` → `attr_msg`, `event` → `attr_event`, затем `attr_<ключ>_2`. Ни одно
  значение не теряется и не перезаписывает поле схемы.
- Читатель обязан игнорировать незнакомые поля: новые контекстные поля
  добавляются без смены версии схемы.
- Переименовать или переосмыслить поле схемы и код события можно только с
  версией схемы v2. Коды событий — стабильный контракт для дашбордов, тестов и
  поддержки.
- Время — всегда UTC в `ts` и локальное в `ts_local`. Миллисекунды всегда три
  цифры.
- Секреты в журнал не попадают: маскировка выполняется в момент записи, до
  попадания строки в очередь (§7).

### 1.2. Поля записи

| Поле | Тип | Когда есть | Описание |
| --- | --- | --- | --- |
| `ts` | string | всегда | Время события, RFC 3339 с миллисекундами, UTC, суффикс `Z`: `2026-11-29T09:14:02.118Z`. |
| `ts_local` | string | всегда | То же время с локальным смещением: `2026-11-29T12:14:02.118+03:00`. Нужен, чтобы сопоставлять журнал с действиями пользователя без пересчёта часовых поясов. |
| `level` | string | всегда | `DEBUG`, `INFO`, `WARN` или `ERROR`. Промежуточные значения `slog` относятся к ближайшему нижнему именованному уровню (`INFO+1` → `INFO`, `WARN+1` → `WARN`). |
| `event` | string | всегда | Стабильный код события из каталога `ashgate-src/internal/logging/events.go`. Если код не задан — `log.message`. |
| `component` | string | всегда | Подсистема: `app`, `config`, `ui`, `windivert`, `service`, `killswitch`, `update`, `process`, `routing`, `tunnel`, `vless`, `failover`, `subs`, `network`, `dns`, `diag`, `watchdog`, `perf`. Если не задан — `app`. |
| `msg` | string | всегда | Человеческое описание события на русском. Не содержит секретов и не используется для парсинга — для этого есть `event`. |
| `run_id` | string | всегда | 12 hex-символов, один на запуск процесса. По нему группируются все записи одного запуска; он же входит в имя crash-файла. |
| `pid` | int | всегда | PID процесса самого Ashgate. У службы — PID службы, а не пользовательского окна. PID целевого перехваченного приложения передаётся отдельным полем `process_pid` (и родителя — `ppid`), чтобы не пересекаться с `pid`. |
| `op_id` | string | условно | 12 hex, идентификатор логической операции. Один на всю цепочку: действие в UI, сохранение конфига, попытка соединения, ошибка. |
| `conn_id` | string | условно | 12 hex, идентификатор соединения или туннельной сессии. Позволяет отделить одно соединение от параллельных. |
| `parent_id` | string | условно | `op_id` родительской операции для вложенных операций (`StartSubOp`). По нему строится дерево. |
| `goroutine` | string | условно | Роль горутины, заданная при запуске (`logging.Go(ctx, "name", ...)`). На Android то же поле называется `thread`. |
| `source` | string | условно | Место вызова в коде: `файл:строка` от корня модуля, например `internal/gui/server.go:590`. У crash-записи может отсутствовать. |
| `duration_ms` | int | условно | Длительность операции в миллисекундах. Есть у `<event>.end`, у `watchdog.*` и у событий, где она измеряется явно. |
| `result` | string | условно | Итог операции: `ok`, `error`, `timeout`, `cancelled`. Классификация: `nil` → `ok`, `context.Canceled` → `cancelled`, `context.DeadlineExceeded` или таймаут сети → `timeout`, остальное → `error`. |
| `err` | string | условно | Текст ошибки после маскировки. |
| `err_type` | string | условно | Конкретный тип ошибки Go, без обёрток `fmt.Errorf`/`errors.Join`: `*net.OpError`, `*os.PathError`, `*json.SyntaxError`. |
| `err_code` | string | условно | Машинный код: `ctx:canceled`, `ctx:deadline`, `net:timeout`, `win32:<N>` для `syscall.Errno`. Может отсутствовать, если класс ошибки неизвестен. |
| `err_chain` | []string | условно | Все ошибки из дерева `Unwrap`, в порядке обхода, без дублей. Полезен, когда верхняя ошибка обёрнута, а причина находится глубже. |
| `stack` | string | условно | Полный стек горутины: `runtime.panic`, `watchdog.goroutine.stalled`, `ui.error.unhandled`. |
| `recovered` | string | условно | Значение `recover()` при панике. |
| произвольные ключи | любой | условно | Плоский контекст события: `server`, `proxy`, `process`, `bytes_in`, `revision` и т. п. Правила маскировки применяются по имени ключа. |

`duration_ms` в записи `<event>.end` вычисляется как `time.Since(start)` и не
может быть отрицательным. Уровень записи `.end` зависит от результата: `ok` —
уровень начала операции, `cancelled`/`timeout` — `WARN`, `error` — `ERROR`.

### 1.3. Корреляция

- `run_id` создаётся один раз на процесс и присутствует во всех записях.
- `op_id` создаётся на логическую операцию. `StartOp` сохраняет уже имеющийся
  `op_id` из контекста, `StartSubOp` создаёт новый и записывает старый в
  `parent_id`.
- `conn_id` передаётся через контекст (`WithConnID`) и объединяет записи одного
  соединения, даже если операций было несколько.
- Рекомендация для нового кода: одно действие пользователя — один `op_id`;
  вложенные шаги — через `StartSubOp`; транспортные записи — с `conn_id`.
- `run_id`, `op_id` и `conn_id` — 12 hex-символов из `crypto/rand`; при
  недоступности источника используется счётчик, смешанный с часами.
  `parent_id` — это прежний `op_id`, отдельного формата у него нет.

### 1.4. Пример связанной цепочки

Все пять записей ниже принадлежат одному действию пользователя и имеют общий
`op_id` (`9f3c1a7e2b40`). Ключи отсортированы так, как их пишет `encoding/json`.
Каждая запись — ровно одна строка; длинные строки прокручиваются по
горизонтали, переносов внутри JSON нет.

```jsonl
{"component":"ui","event":"ui.button.click","level":"DEBUG","msg":"Нажата кнопка «Сохранить»","op_id":"9f3c1a7e2b40","pid":14208,"run_id":"7c2e9d41ab03","source":"internal/gui/server.go:590","ts":"2026-11-29T09:14:02.118Z","ts_local":"2026-11-29T12:14:02.118+03:00"}
{"component":"config","event":"config.save.start","level":"INFO","msg":"Сохранение конфигурации","op_id":"9f3c1a7e2b40","pid":14208,"run_id":"7c2e9d41ab03","source":"internal/config/config.go:512","ts":"2026-11-29T09:14:02.121Z","ts_local":"2026-11-29T12:14:02.121+03:00"}
{"added":0,"changed":2,"component":"config","event":"config.diff","level":"INFO","msg":"Конфигурация изменена","op_id":"9f3c1a7e2b40","pid":14208,"removed":0,"revision":43,"run_id":"7c2e9d41ab03","source":"internal/config/config.go:470","ts":"2026-11-29T09:14:02.129Z","ts_local":"2026-11-29T12:14:02.129+03:00"}
{"component":"config","duration_ms":18,"event":"config.save.end","level":"INFO","msg":"Сохранение конфигурации","op_id":"9f3c1a7e2b40","pid":14208,"result":"ok","run_id":"7c2e9d41ab03","source":"internal/config/config.go:530","ts":"2026-11-29T09:14:02.139Z","ts_local":"2026-11-29T12:14:02.139+03:00"}
{"component":"tunnel","conn_id":"5b8e0c22d7a1","duration_ms":3502,"err":"VLESS: нет ответа от сервера (таймаут)","err_chain":["VLESS: нет ответа от сервера (таймаут)","dial tcp 203.0.113.10:443: i/o timeout"],"err_code":"net:timeout","err_type":"*net.OpError","event":"tunnel.connect.failed","level":"ERROR","msg":"Туннель не подключился","network":"xhttp","op_id":"9f3c1a7e2b40","pid":14208,"proxy":"aeza","result":"error","run_id":"7c2e9d41ab03","security":"reality","server":"203.0.*.*:443","source":"internal/engine/tcp.go:210","ts":"2026-11-29T09:14:05.640Z","ts_local":"2026-11-29T12:14:05.640+03:00"}
```

Что видно из цепочки:

1. Пользователь нажал «Сохранить» в настройках (`ui.button.click`, DEBUG).
2. Приложение начало сохранять конфиг (`config.save.start`).
3. Конфиг изменился: две правки, ревизия стала 43 (`config.diff`).
4. Сохранение заняло 18 мс и завершилось успешно (`config.save.end`).
5. Через 3,5 с в той же операции не поднялся туннель: таймаут `dial tcp`,
   сервер замаскирован (`tunnel.connect.failed`, ERROR, есть `conn_id`).

Обратите внимание: адрес в `server` замаскирован (`203.0.*.*:443`).
`err_chain` идёт в порядке обхода `Unwrap`: сначала внешняя ошибка
(объяснение), затем её причина. В desktop свободный текст `err` и `err_chain`
чистится от секретов, но не от адресов (в примере остался `203.0.113.10`);
поэтому адрес сервера всегда передавайте отдельным полем `server`, а не
склеивайте с текстом ошибки. В Android 0.1.4 Go-мост дополнительно прогоняет
`err` и `err_chain` через `MaskHostsInText`, и адреса там тоже замаскированы
(`203.0.*.*:443`, `[2001:db8:*:*]:443`, `v***.example.com:443`).

### 1.5. Соответствие полей на Android

Начиная с Android 0.1.3 приложение пишет записи непосредственно в Schema v1:
плоский JSONL без вложенного `ctx`, с теми же именами полей, что и desktop
(библиотека `ashgate-src/internal/logging`; Go-мост — `ashgate-src/mobile`).
Запись Android содержит все поля схемы: `ts`, `ts_local`, `level`, `event`,
`component`, `msg`, `run_id`, `pid`, `op_id`, `conn_id`, `parent_id`, `thread`,
`duration_ms`, `result`, `err`, `err_type`, `err_code`, `err_chain`, `stack`, а
также плоские атрибуты события. Атрибут, чьё имя совпадает с полем схемы,
получает приставку `attr_` (`msg` → `attr_msg`), затем `attr_<ключ>_2` — то же
правило `freeKey`, что и в Go-обработчике. Поле `goroutine` desktop-версии на
Android называется `thread` (имя потока или корутины); `source` необязательно.

Уровни — `DEBUG`, `INFO`, `WARN`, `ERROR`, промежуточных значений нет. В бете
уровень по умолчанию — `DEBUG` и в debug-, и в release-сборке, чтобы
скачанный журнал нёс полную картину; пользователь может поднять уровень на
экране «Логи». Сохранённый в 0.1.2 уровень `VERBOSE` читается как `DEBUG`;
алиасы `TRACE`, `V`, `INFORMATION`, `WARNING` и `ERR` принимаются так же, как
в ядре.

`err_code` на Android использует те же машинные классы, что и desktop-ядро,
кроме `win32:*`:

| `err_code` | Источник |
| --- | --- |
| `net:timeout` | `SocketTimeoutException`, `TimeoutException`, таймаут `net.Error` из Go-моста |
| `net:dns` | `UnknownHostException` |
| `net:refused` | `ConnectException` |
| `net:unreachable` | `NoRouteToHostException` |
| `net:tls` | `SSLException` |
| `net:socket` | прочие `SocketException` |
| `ctx:canceled` | `CancellationException`, `InterruptedException`, `context.Canceled` |
| `ctx:deadline` | `context.DeadlineExceeded` из Go-моста |
| `errno:<N>` | `syscall.Errno` из Go-моста (`errno:2`, `errno:111`, …) — аналог `win32:<N>` на Windows |
| `sys:oom` | `OutOfMemoryError` |
| `sec:denied` | `SecurityException`, `GeneralSecurityException` |
| `io:error` | прочие `IOException` |

`win32:*` на Android не используется: системные ошибки Go-моста приходят как
`errno:<N>`.

Цепочка ошибок. `err_chain` — обход `Unwrap` в прямом порядке: сначала
внешняя ошибка (объяснение `VLESS: …`), затем её причина. С 0.1.4
`ExplainedError` меняет только текст `err`, но `Unwrap`, `errors.Is/As`,
`err_type` и `err_code` по-прежнему видят исходную ошибку (`*net.OpError`,
`errno:<N>`, `ctx:canceled`, `ctx:deadline`, `net:timeout`). Go-мост
маскирует хосты в `err` и в каждом элементе `err_chain` (`MaskHostsInText`).
Нет сети (`ENETUNREACH`/`EHOSTUNREACH`) даёт отдельный текст «VLESS: нет
подключения к сети», а не «сервер отклонил соединение».

Сеть и DNS (0.1.4). `net.watch` (INFO) — регистрация или снятие монитора
физической сети и выбранная сеть; `net.vpn.ignored` (DEBUG) — колбэк
собственного TUN отброшен, чтобы не выглядеть сменой сети. Ошибка DNS из
DNS-пути (`DNSLog`) идёт событием `dns.query.failed` (component `dns`, WARN) и
несёт `status="error"`; общие Warning/Error Xray с префиксом `app/dns` тоже
идут как `dns.query.failed` (component `dns`, WARN), но без поля `status`.
Отменённый при остановке запрос не пишется. Сервер DNS из `DOH//…`, `TCP//…`
или `udp://…` логируется только хостом, а IPv6-назначение — как
`[2001:db8:*:*]:443`, без двойных скобок.

Агрегация DEBUG (0.1.4). `vless.xray.log` и `routing.decision` сворачиваются
в одну запись на ключ за 30-секундное окно (тот же `event` и `component`).
Поля сводки: `key`, `count`, `first_ts`, `last_ts`, `window_ms`. `count`
включает и события, подавленные ограничителем частоты (они вливаются в
счётчик); `suppressed` несёт только события ключей, вытесненных из окна при
переполнении (128 ключей), и появляется в первой записи окна.
`conn_id` остаётся пустым, если в окне были разные сессии. WARN и ERROR не
агрегируются и пишутся сразу; при уровне выше DEBUG сводки не выдаются.

`perf.snapshot` на Android (INFO, раз в 60 с во время сессии) содержит
`goroutines`, `heap_alloc_bytes`, `heap_sys_bytes`, `total_alloc_bytes`,
`num_gc`. Desktop-поля `active_tcp`, `active_udp`, `udp_queue_drops`,
`log_queue_len` и `log_dropped` на Android отсутствуют; при уровне выше INFO
снимок не пишется.

Причины старта и остановки. `tunnel.connect.start` (DEBUG) несёт `reason` и
`attempt`; успешный `tunnel.connect.end` (Kotlin) — `reason`, а отменённый
`tunnel.connect.end` из Go (`result="cancelled"`) причины не несёт.
`tunnel.disconnect` — `reason` и `was_up` (`true` только если состояние было
`ON`). Стартовые коды: `user_connect`, `profile_switch`, `rules_changed`,
`system_start`, `user_retry`, `blocked_retry`, `network_change`,
`network_change_unvalidated`, `network_validated`, `package_added`,
`package_removed`, `tun_dead`, `core_dead`, `doze_resume`, `health_check`.
Причины DEFER `no_physical`, `just_changed`, `not_validated` и `doze` до
`mobile.Start` не доходят: они пишутся в отложенной проверке. Коды
остановки: `user_disconnect`, `profile_switch`, `rules_changed`,
`vpn_revoked`, `no_vpn_permission`, `package_removed`, `start_failed`,
`tun_establish_failed`, `restart_failed`, `need_profile`, `need_apps`,
`store_unavailable`, `service_destroyed`.

`sys.memory.trim` пишется с уровнем по `trim_level`: INFO для `UI_HIDDEN`,
`RUNNING_MODERATE` и `BACKGROUND`, ERROR для `RUNNING_CRITICAL` и `COMPLETE`
(событие тогда `sys.memory.low`), WARN для остальных некритических уровней.
События `sys.power.idle` и `sys.power.save` пишутся только при изменении
режима, а не на каждый повторный broadcast.

Обратная совместимость чтения. Экран «Логи» и `summary.md` читают и
legacy-строки 0.1.2: `lvl` → `level`, `cat` → `component` (алиасы
`LIFECYCLE` → `app`, `VPN` → `tunnel`, `NET` → `network`, `ROUTE` → `routing`,
`SYSTEM`/`ERROR` → `diag`), `sid` → `run_id`, `cid` → `conn_id`, `thr` →
`thread`, вложенный `ctx` → плоские поля, вложенный `err: {}` → `err`,
`err_type`, `stack`. Отсутствующие необязательные поля считаются пустыми, а не
ошибкой формата.

Для архивов, собранных до Android 0.1.3, и для чтения legacy-строк
соответствие полей Schema v1 и Android — по таблице:

| Ashgate Desktop (Schema v1) | Ashgate Android | Примечание |
| --- | --- | --- |
| `ts` | `ts` | RFC 3339 с миллисекундами, UTC, `Z`. |
| `ts_local` | `ts_local` | Необязательно; если нет — использовать `ts`. |
| `level` | `level` | Те же четыре имени в верхнем регистре. |
| `event` | `event` | Тот же каталог кодов. Новые коды добавляются в общий список. |
| `component` | `component` | Те же имена подсистем. |
| `msg` | `msg` | Человеческое описание. |
| `run_id` | `run_id` | 12 hex; новый при каждом запуске процесса. |
| `op_id` | `op_id` | 12 hex; одна логическая операция. |
| `conn_id` | `conn_id` | 12 hex; одно соединение или сессия. |
| `parent_id` | `parent_id` | Необязательно; родительская операция. |
| `pid` | `pid` | PID процесса Android-приложения. |
| `goroutine` | `thread` | На Android — имя потока или корутины. |
| `duration_ms` | `duration_ms` | Целое число миллисекунд. |
| `result` | `result` | `ok`, `error`, `timeout`, `cancelled`. |
| `err`, `err_type`, `err_code` | `err` (при необходимости `err_type`, `err_code`) | `err_code` сохраняет тот же смысл; `win32:*` на Android не используется. |
| `err_chain` | `err_chain` | Массив строк, порядок от внешней ошибки к причине. |
| `stack` | `stack` | Стек потока при панике или зависании. |
| `source` | `source` | Необязательно; `файл:строка`. |

Пример реальной строки Android 0.1.3 (одна строка, ключи в порядке записи;
длинная строка прокручивается по горизонтали, переносов внутри JSON нет):

```jsonl
{"ts":"2026-11-29T09:14:02.118Z","ts_local":"2026-11-29T12:14:02.118+03:00","level":"INFO","event":"tunnel.state.change","component":"tunnel","msg":"туннель подключён","run_id":"7c2e9d41ab03","pid":14208,"op_id":"9f3c1a7e2b40","conn_id":"5b8e0c22d7a1","thread":"main","duration_ms":842,"result":"ok","server":"203.0.*.*:443","proxy":"aeza","network":"xhttp"}
```

Правило для инструментов (CLI-поиск, экспорт, дашборды): читать `goroutine` и
`thread` как одно поле, а отсутствующие необязательные поля считать пустыми, а
не ошибкой формата.

## 2. Каталог event-кодов

Полный машинный список — переменная `Catalog` в
`ashgate-src/internal/logging/events.go`. Android-специфичные коды добавляют
`ashgate-src/internal/logging/events_android_catalog.go` и
`events_android_net.go` (§2.7). Таблицы ниже — их человеческое описание; при
расхождении прав код. Общие коды живут в `events.go`, поэтому любой код
ищется по вызову одной командой:

```sh
rg "EventTunnelConnectFailed" ashgate-src
rg "tunnel.connect.failed" ashgate-src
```

Второй вариант находит и место объявления, и строковые совпадения. Ключевые
контекстные поля в таблицах — контракт для новых мест вызова; фактические поля
конкретной записи смотрите в коде рядом с `event`.

### 2.1. Жизненный цикл и конфигурация

| event | component | level | Описание | Ключевые поля |
| --- | --- | --- | --- | --- |
| `app.start` | `app` | INFO | Приложение запущено. | `version`, `commit`, `modified`, `mode`, `args`, `prev_run_unclean` |
| `app.stop` | `app` | INFO | Приложение завершается. | `reason` (`exit`, `signal` или `session_end`), `uptime_ms` |
| `app.single_instance.handoff` | `app` | INFO | Второй экземпляр передал управление запущенному. | `existing_pid` |
| `config.load.start` | `config` | INFO | Начата загрузка конфигурации. | `source` |
| `config.load.end` | `config` | INFO | Загрузка конфигурации завершена. | `revision`, `rules`, `proxies`, `duration_ms`, `result` |
| `config.save.start` | `config` | INFO | Начато сохранение конфигурации. | `revision` |
| `config.save.end` | `config` | INFO | Сохранение конфигурации завершено. | `revision`, `duration_ms`, `result` |
| `config.diff` | `config` | INFO | Конфигурация изменилась. | `added`, `changed`, `removed`, `revision` |
| `driver.start` | `windivert` | INFO | Драйвер WinDivert запущен. | `version`, `path` |
| `driver.stop` | `windivert` | INFO | Драйвер WinDivert остановлен. | `uptime_ms` |
| `driver.error` | `windivert` | ERROR | Сбой драйвера WinDivert. | `operation`, `err`, `err_code` |
| `service.start` | `service` | INFO | Служба Windows запущена. | `name`, `config` |
| `service.stop` | `service` | INFO | Служба Windows остановлена. | `reason` |
| `service.command` | `service` | INFO | Команда управления службой. | `command`, `arg` |
| `killswitch.enable` | `killswitch` | INFO | Kill switch включён. | `rules_count` |
| `killswitch.disable` | `killswitch` | INFO | Kill switch выключен. | `rules_count` |
| `killswitch.sync` | `killswitch` | INFO | Правила kill switch синхронизированы. | `added`, `removed`, `rules_count` |
| `killswitch.guard.start` | `killswitch` | INFO | Сторожевой процесс kill switch запущен. | `pid` |
| `killswitch.guard.stop` | `killswitch` | INFO | Сторожевой процесс kill switch остановлен. | `pid` |
| `killswitch.guard.triggered` | `killswitch` | WARN | Сторожевой процесс заблокировал трафик после аварийного завершения Ashgate. | `parent_pid`, `targets_count`, `apply_ms`, `result`, `err` |
| `killswitch.firewall.disabled` | `killswitch` | WARN | Брандмауэр Windows выключен или недоступен при включённом kill switch. | `service_running`, `disabled_profiles`, `warning` |
| `update.check.start` | `update` | INFO | Начата проверка обновлений. | `current_version` |
| `update.check.end` | `update` | INFO | Проверка обновлений завершена. | `latest_version`, `available`, `result` |
| `update.open` | `update` | INFO | Открыта страница обновления. | `version` |
| `test_api.enabled` | `app` | INFO | Локальный тестовый API включён, создан `test-api.json`. | `path`, `url`, `pid` |
| `test_api.disabled` | `app` | INFO | Локальный тестовый API выключен, `test-api.json` удалён. | `path`, `reason` |

`prev_run_unclean` в `app.start` — `true`, если предыдущий запуск того же режима
оставил после себя маркер `run-gui.marker` / `run-run.marker` (§3.5), то есть
завершился нештатно. При штатном выходе и завершении сеанса Windows маркер
удаляется и следующий запуск пишет `false`.

`config.diff` не считает изменением разницу между пустым
`dns.systemResolver` и `"tunnel"`: оба значения означают один режим, и запись о
ложном изменении не пишется.

### 2.2. Интерфейс

| event | component | level | Описание | Ключевые поля |
| --- | --- | --- | --- | --- |
| `ui.window.open` | `ui` | INFO | Окно открыто. | `page`, `width`, `height` |
| `ui.window.close` | `ui` | INFO | Окно закрыто. | `reason` (`exit` — обычное закрытие, `session_end` — завершение сеанса Windows) |
| `ui.window.hide` | `ui` | INFO | Окно скрыто в трей. | `reason` |
| `ui.window.show` | `ui` | INFO | Окно показано из трея. | `reason` |
| `ui.tab.switch` | `ui` | DEBUG | Переключена вкладка. | `tab` |
| `ui.dialog.open` | `ui` | INFO | Открыт диалог. | `dialog` |
| `ui.dialog.close` | `ui` | INFO | Диалог закрыт. | `dialog`, `result` |
| `ui.button.click` | `ui` | DEBUG | Нажата кнопка. | `button`, `page` |
| `ui.toggle.change` | `ui` | INFO | Переключён тумблер. | `toggle`, `old`, `new` |
| `ui.menu.click` | `ui` | DEBUG | Выбран пункт меню. | `item`, `page` |
| `ui.setting.change` | `ui` | INFO | Изменена настройка. | `setting`, `value` |
| `ui.rule.change` | `ui` | INFO | Изменено правило приложения. | `action`, `process`, `enabled` |
| `ui.proxy.change` | `ui` | INFO | Изменена запись прокси. | `action`, `proxy`, `type` |
| `ui.filter.change` | `ui` | DEBUG | Изменён фильтр списка. | `list`, `filter` |
| `ui.sort.change` | `ui` | DEBUG | Изменена сортировка списка. | `list`, `column`, `direction` |
| `ui.error.unhandled` | `ui` | ERROR | Необработанная ошибка интерфейса. | `err`, `stack` |

### 2.3. Маршрутизация и процессы

| event | component | level | Описание | Ключевые поля |
| --- | --- | --- | --- | --- |
| `process.discover` | `process` | DEBUG | Обнаружен процесс. | `process`, `pid`, `reason` |
| `process.unknown.drop` | `process` | INFO/WARN | Пакеты отброшены: процесс не определён. Меньше пяти пакетов за 10-секундное окно — `INFO` (обычный шум), пять и больше — `WARN`. | `dropped_count` |
| `routing.rule.match` | `routing` | DEBUG | Сработало правило маршрутизации. | `process`, `rule`, `action`, `proxy` |
| `routing.rule.auto_match` | `routing` | DEBUG | Сработало автоматическое правило. | `process`, `rule`, `action`, `reason` |
| `routing.rule.child_inherit` | `routing` | DEBUG | Дочерний процесс унаследовал правило. | `process`, `parent`, `rule` |
| `routing.rule.companion` | `routing` | DEBUG | Компаньон направлен по правилу родителя. | `process`, `rule`, `reason` |
| `routing.decision` | `routing` | DEBUG | Принято решение о маршруте пакета или потока. | `process`, `dst`, `action`, `proxy`, `rule_key` |
| `routing.decision.summary` | `routing` | INFO | Подавленные повторные решения по одной паре (процесс, правило, действие) сведены в одну запись. | `process`, `process_pid`, `proto`, `rule`, `action`, `proxy`, `dest`, `count`, `first_seen`, `last_seen` |
| `routing.config.apply` | `routing` | INFO | Конфигурация маршрутизации применена; повторное применение той же конфигурации не логируется. | `rules`, `proxies`, `groups`, `revision` |
| `routing.ru_via_proxy` | `routing` | WARN | Российский IP-адрес или домен направлен через прокси — вероятная утечка RU-трафика. | `process`, `process_pid`, `proto`, `dest`, `domain_if_known`, `proxy`, `reason` |
| `routing.ru_bypassed` | `routing` | DEBUG | Российский IP-адрес или домен направлен напрямую защитой RU-трафика. | `process`, `dest`, `domain_if_known`, `reason` |
| `routing.ru_ip_conflict` | `routing` | DEBUG | Один и тот же IP резолвился для RU-домена и зарубежного домена за время TTL (общий CDN); кэш RU-обхода для него отключён. | `ip`, `ru_domain`, `non_ru_domain` |
| `routing.rule.child_download_skip` | `routing` | INFO | Процесс, запущенный из Downloads/Temp, не унаследовал правило прокси браузера. | `process`, `path`, `parent`, `rule` |

`routing.decision.summary` заменяет подавленные повторы, но сохраняет их
контекст: `process`, `process_pid`, `rule` и `action` — идентичность пары,
`proxy` — выбранный прокси (пусто для `direct`/`block`), `dest` — **последний**
адрес назначения, которое видело подавленное решение. Отдельного поля `key` нет.

Трафик, который не покрыт ни одним правилом (системный DNS, собственный трафик
Ashgate, multicast, пропущенные адреса), получает решение без правила:
`RuleIndex = -1`. В `routing.decision` и `routing.decision.summary` у такого
решения `rule_key`/`rule` пусты, и оно не относится к статистике первого
правила.

### 2.4. Туннели, VLESS, failover и подписки

| event | component | level | Описание | Ключевые поля |
| --- | --- | --- | --- | --- |
| `tunnel.session.start` | `tunnel` | INFO | Туннельная сессия начата. | `proxy`, `network`, `security`, `server` |
| `tunnel.session.stop` | `tunnel` | INFO | Туннельная сессия завершена. | `proxy`, `uptime_ms`, `bytes_in`, `bytes_out` |
| `tunnel.connect.start` | `tunnel` | DEBUG | Начато подключение к серверу. | `proxy`, `network`, `server` |
| `tunnel.connect.end` | `tunnel` | INFO | Подключение завершено. | `proxy`, `duration_ms`, `result` |
| `tunnel.connect.failed` | `tunnel` | ERROR | Подключение не удалось. | `proxy`, `server`, `network`, `security`, `conn_id`, `err`, `err_chain` |
| `tunnel.handshake.end` | `tunnel` | DEBUG | Рукопожатие завершено. | `proxy`, `security`, `duration_ms`, `result` |
| `tunnel.disconnect` | `tunnel` | INFO | Туннель отключён. | `proxy`, `reason`, `bytes_in`, `bytes_out` |
| `tunnel.timeout` | `tunnel` | WARN | Операция туннеля истекла по таймауту. | `proxy`, `operation`, `threshold_ms` |
| `tunnel.traffic.stats` | `tunnel` | DEBUG | Статистика трафика туннеля. | `proxy`, `bytes_in`, `bytes_out`, `rate_bps` |
| `vless.bridge.start` | `vless` | INFO | Локальный мост VLESS запущен. | `proxy`, `listen`, `network` |
| `vless.bridge.stop` | `vless` | INFO | Локальный мост VLESS остановлен. | `proxy`, `uptime_ms` |
| `vless.bridge.restart` | `vless` | INFO | Локальный мост VLESS перезапущен из-за изменения его параметров. | `proxy`, `reason`, `changed_fields`, `mode`, `duration_ms`, `result` |
| `vless.bridge.failed` | `vless` | ERROR | Сбой локального моста VLESS. | `proxy`, `err`, `err_chain` |
| `vless.xhttp.rotate` | `vless` | DEBUG | Ротация или масштабирование соединения XHTTP-транспорта (XMUX). Поля строго не содержат IP, UUID, SNI, path и ключей. | `reason` (`rotate` \| `scale`), `trigger` (`closed` \| `reuse_limit` \| `request_limit` \| `max_age` \| `limit`, опционально), `running` (int), `pool_size` (int) |
| `failover.suspect` | `failover` | WARN | Сервер заподозрен в неработоспособности. | `proxy`, `reason` |
| `failover.check.start` | `failover` | DEBUG/INFO | Начата проверка через туннель. | `proxy`, `server`, `trigger` |
| `failover.check.end` | `failover` | DEBUG/INFO | Проверка завершена. | `proxy`, `result`, `duration_ms`, `trigger` |
| `failover.reconnect.attempt` | `failover` | WARN | Попытка переподключения. | `proxy`, `server`, `attempt`, `delay_ms` |
| `failover.server.switch` | `failover` | WARN | Переключение на другой сервер. | `proxy`, `from`, `to`, `reason` |
| `failover.probe.start` | `failover` | DEBUG | Начата проверка запасного или основного сервера. | `proxy`, `server` |
| `failover.probe.end` | `failover` | DEBUG | Проверка сервера завершена. | `proxy`, `server`, `result`, `duration_ms` |
| `failover.server.return` | `failover` | INFO | Возврат на предпочтительный сервер. | `proxy`, `server`, `after_ms` |
| `subs.fetch.start` | `subs` | DEBUG | Начата загрузка подписки. | `proxy`, `via` |
| `subs.fetch.end` | `subs` | DEBUG | Загрузка подписки завершена. | `proxy`, `servers`, `duration_ms`, `result` |
| `subs.update.applied` | `subs` | INFO | Обновление подписки применено. | `proxy`, `servers`, `active`, `changed` |

`via` у `subs.fetch.start` — `tunnel` или `direct`. Адрес подписки (в нём токен)
в поля не пишется, только имя прокси и хост после маскировки.

`trigger` у `failover.check.start/end` называет причину проверки: `suspect` —
проверка, вызванная подозрением по реальному трафику (после `failover.suspect`),
пишется на `INFO`, потому что её исход разрешает `WARN`-запись о подозрении;
`ready` — плановая проверка перед использованием туннеля, остаётся на `DEBUG`.
Оснований-таймера у failover нет: проверку запускает только трафик или
подготовка обновления (см. README «Подписка 3x-ui»).

### 2.5. Сеть, DNS и система

| event | component | level | Описание | Ключевые поля |
| --- | --- | --- | --- | --- |
| `net.adapter.change` | `network` | INFO | Сменился сетевой адаптер. | `adapter`, `change` |
| `net.route.change` | `network` | DEBUG | Изменился системный маршрут. | `destination`, `gateway`, `metric` |
| `dns.bootstrap.start` | `dns` | INFO | Начат bootstrap DNS. | `server`, `name` |
| `dns.bootstrap.end` | `dns` | INFO | Bootstrap DNS завершён. | `server`, `duration_ms`, `result` |
| `dns.query.proxy` | `dns` | DEBUG | DNS-запрос ушёл через туннель. | `process`, `name`, `server` |
| `dns.query.direct` | `dns` | DEBUG | DNS-запрос ушёл напрямую. | `process`, `name`, `server`, `reason` |
| `dns.query.failed` | `dns` | WARN | DNS-запрос не удался. | `process`, `name`, `server`, `err`, `err_code` |
| `dns.system.route` | `dns` | DEBUG | DNS-запрос пошёл системным путём. | `process`, `name`, `reason` |
| `dns.redirected` | `dns` | INFO | DNS-запрос к российскому резолверу перенаправлен на зарубежный резолвер через туннель. | `orig_dest`, `new_dest`, `proto`, `proxy`, `process`, `process_pid`, `reason` |
| `sys.power.suspend` | `diag` | INFO | Система переходит в сон. | `reason` |
| `sys.power.resume` | `diag` | INFO | Система проснулась. | `sleep_ms` |
| `sys.privilege.denied` | `diag` | WARN | Отказано в привилегии. | `operation`, `err`, `err_code` |
| `sys.winapi.error` | `diag` | WARN | Вызов Windows API завершился ошибкой. | `call`, `err`, `err_code` |

На Android Warning/Error Xray с префиксом `app/dns` маршрутизируются в
`dns.query.failed` (component `dns`, WARN) и не несут поля `status`.
`status="error"` ставит только DNS-путь `DNSLog` (даже если Xray пишет «got
answer:»). Отменённые при остановке DNS-запросы не пишутся.

### 2.6. Ошибки, watchdog, производительность, хранилище и диагностика

| event | component | level | Описание | Ключевые поля |
| --- | --- | --- | --- | --- |
| `runtime.panic` | `diag` | ERROR | Перехвачена паника. | `goroutine`, `recovered`, `stack` |
| `runtime.crash.written` | `diag` | INFO | Записан отдельный crash-файл. | `file` |
| `watchdog.op.slow` | `watchdog` | WARN | Операция идёт дольше порога. | `operation`, `elapsed_ms`, `threshold_ms`, `op_id` |
| `watchdog.goroutine.stalled` | `watchdog` | ERROR | Горутина или heartbeat зависли. | `operation`/`heartbeat`, `elapsed_ms`, `goroutines`, `stack` |
| `perf.snapshot` | `perf` | INFO | Периодический снимок ресурсов. | `goroutines`, `heap_alloc_bytes`, `heap_sys_bytes`, `total_alloc_bytes`, `num_gc`, `active_tcp`, `active_udp`, `udp_queue_drops`, `log_queue_len`, `log_dropped`, `handles` (только Windows) |
| `perf.anomaly` | `perf` | WARN | Аномалия расхода ресурсов. | `anomaly` + относящиеся к ней поля (`goroutines`, `goroutines_before`, `goroutines_limit`, `active_conns`, `conns_before`, `heap_alloc_bytes`, `log_dropped_delta`, …) |
| `log.level.change` | `diag` | INFO | Уровень журнала изменён. | `old`, `new`, `target` |
| `log.rotate` | `diag` | INFO | Файл журнала ротирован. | `file`, `size_bytes`, `archive` |
| `log.buffer.dropped` | `diag` | WARN | Записи потеряны из-за переполнения очереди. | `dropped_count` |
| `diag.export.start` | `diag` | INFO | Начат экспорт диагностики; ровно одна запись на экспорт. | `out`, `include_service` |
| `diag.export.end` | `diag` | INFO | Экспорт диагностики завершён; ровно одна запись на экспорт. | `out`, `files`, `size_bytes`, `result` |

`log.level.change` пишется в обход фильтра уровня: поднятие уровня не может
скрыть запись о том, что уровень поднят. `perf.snapshot` не пишется, если
глобальный уровень выше `INFO`.

Порог горутин в `perf.anomaly` зависит от нагрузки: `base + perConn ×
(active_tcp + active_udp)`, где `base` — допустимое число горутин простаивающего
процесса (по умолчанию 120), а `perConn` — запас на каждое открытое соединение
(по умолчанию 10), потому что каждое соединение владеет небольшим фиксированным
набором горутин. Когда порог превышен, `perf.anomaly` (`anomaly=goroutines`)
содержит `goroutines_limit` и `active_conns`; один эпизод пишет `WARN` не чаще
раза в 10 минут, а когда условие перестаёт выполняться, следующий эпизод
предупреждает сразу. Порог скачка горутин (`anomaly=goroutine_jump`) тоже
учитывает нагрузку: к `GoroutineJump` прибавляется `GoroutinePerConn ×`
прирост `active_tcp + active_udp` между снимками, поэтому открытие N соединений
само по себе не считается скачком; поля `active_conns` и `conns_before`
показывают число соединений в текущем и предыдущем снимках. Допуск
`perConn ×` живые соединения намеренно скрывает утечку примерно до `perConn`
горутин на соединение, пока эти соединения живы; после их закрытия порог
сжимается, и лишние горутины снова видны — это и проверяют e2e-тесты роста.
Поле `handles` в `perf.snapshot` — число открытых дескрипторов процесса, его
умеет отдавать только Windows.

На Android `perf.snapshot` содержит только поля, доступные Go-ядру:
`goroutines`, `heap_alloc_bytes`, `heap_sys_bytes`, `total_alloc_bytes`,
`num_gc`. Полей `active_tcp`, `active_udp`, `udp_queue_drops`, `log_queue_len` и
`log_dropped` там нет: на устройстве нет таблицы соединений в процессе, а
счётчики журнала ведёт Kotlin.

### 2.7. События Android

Android использует общий каталог `ashgate-src/internal/logging/events.go` и
дополнительные списки Android-специфичных кодов в
`ashgate-src/internal/logging/events_android_catalog.go` и
`events_android_net.go`. Их `init()` дописывает коды в общий `Catalog` и
`eventIndex`, поэтому поиск по коду, уровень по умолчанию и проверка схемы
работают одинаково на обеих платформах.
Kotlin-зеркало кодов — `android/app/src/main/java/io/ashgate/android/LogEvents.kt`.

Файлы названы без суффикса `_android.go` намеренно: в Go суффикс `_android.go`
означает build tag `GOOS=android`, и такой файл не попал бы в desktop-сборку и
в обычные тесты. Суффикс `_catalog`/`_net` оставляет их в общей сборке.

Таблица — все Android-специфичные коды каталога. Уровень — значение по
умолчанию из `AndroidCatalog` и `androidNetCatalog`, его можно переопределить
на месте вызова.

| event | component | level | Описание |
| --- | --- | --- | --- |
| `app.foreground` | `app` | INFO | Приложение вышло на передний план. |
| `app.background` | `app` | INFO | Приложение ушло в фон. |
| `app.config.change` | `app` | INFO | Изменилась конфигурация приложения (тема, локаль, настройки). |
| `app.exit.previous` | `app` | INFO | Предыдущий экземпляр приложения завершился (`ApplicationExitInfo`). |
| `config.store.unavailable` | `config` | WARN | Хранилище конфигурации недоступно. |
| `config.store.wiped` | `config` | ERROR | Хранилище конфигурации очищено системой. |
| `ui.screen.lifecycle` | `ui` | DEBUG | Жизненный цикл `Activity`/`Fragment`. |
| `ui.profile.import.start` | `ui` | INFO | Начат импорт профиля. |
| `ui.profile.import.end` | `ui` | INFO | Импорт профиля завершён. |
| `ui.profile.delete.start` | `ui` | INFO | Начато удаление профиля. |
| `ui.profile.delete.end` | `ui` | INFO | Удаление профиля завершено. |
| `ui.qr.scan.start` | `ui` | INFO | Начато сканирование QR-кода. |
| `ui.qr.scan.end` | `ui` | INFO | Сканирование QR-кода завершено. |
| `ui.qr.generate.start` | `ui` | DEBUG | Начата генерация QR-кода. |
| `ui.qr.generate.end` | `ui` | INFO | Генерация QR-кода завершена. |
| `tunnel.state.change` | `tunnel` | INFO | Состояние туннеля изменилось. |
| `tunnel.tun.establish` | `tunnel` | INFO | TUN-интерфейс установлен. |
| `tunnel.permission.result` | `tunnel` | INFO | Результат запроса разрешения VPN. |
| `tunnel.permission.revoke` | `tunnel` | WARN | Разрешение VPN отозвано. |
| `vless.xray.log` | `vless` | DEBUG | Сообщение журнала Xray. |
| `routing.package.change` | `routing` | INFO | Изменился набор приложений для маршрутизации. |
| `net.capabilities.change` | `network` | INFO | Изменились возможности сети. |
| `net.dns.change` | `network` | INFO | Изменились DNS-серверы сети. |
| `net.lost` | `network` | WARN | Сетевое соединение потеряно. |
| `net.watch` | `network` | INFO | Регистрация/снятие монитора физической сети, выбранная сеть. |
| `net.vpn.ignored` | `network` | DEBUG | Колбэк собственного VPN/TUN отброшен монитором физической сети. |
| `sys.memory.trim` | `diag` | WARN | Система запросила освобождение памяти (`trim_level`; уровень зависит от него — см. §1.5). |
| `sys.memory.low` | `diag` | ERROR | Системе не хватает памяти. |
| `sys.power.idle` | `diag` | INFO | Устройство перешло в режим ожидания (Doze). |
| `sys.power.save` | `diag` | INFO | Устройство перешло в режим энергосбережения. |
| `sys.permission.request` | `diag` | INFO | Запрошено runtime-разрешение. |
| `sys.permission.result` | `diag` | INFO | Результат запроса runtime-разрешения. |
| `sys.geodata.copy` | `diag` | INFO | Ассет geodata скопирован. |
| `sys.camera.error` | `diag` | ERROR | Ошибка камеры при сканировании QR-кода. |
| `log.clear.start` | `diag` | INFO | Начата очистка журнала. |
| `log.clear.end` | `diag` | INFO | Очистка журнала завершена. |

## 3. Хранение файлов и ротация

### 3.1. Каталоги

| Режим запуска | Каталог |
| --- | --- |
| Окно GUI или `ashgate run` от обычного пользователя | `%LOCALAPPDATA%\Ashgate\logs\` |
| Служба Windows (`LocalSystem` / SYSTEM) | `%ProgramData%\Ashgate\logs\` |

Служба и процессы с системным профилем не могут писать в `LOCALAPPDATA`
пользователя, поэтому используют общий `ProgramData`. Каталог создаётся с
правами `0755`, файлы — `0600`. Вне Windows используется каталог кэша
пользователя (`os.UserCacheDir()/ashgate/logs`), это нужно тестам, а не
поставке.

### 3.2. Файлы

| Файл | Содержимое | Ротация |
| --- | --- | --- |
| `ashgate.jsonl` | все записи, прошедшие фильтр уровня | до 10 МиБ на файл, до 10 архивов `ashgate.jsonl.1.gz` … `ashgate.jsonl.10.gz` |
| `errors.jsonl` | только `WARN` и `ERROR` (дубли из основного файла) | до 5 МиБ на файл, до 5 архивов `errors.jsonl.1.gz` … `errors.jsonl.5.gz` |
| `crash-<YYYYMMDD-HHMMSS.mmm>-<run_id>.jsonl` | одна паника: полный стек, запись `runtime.panic` | не ротируется; создаётся на каждую панику |

Пример crash-файла: `crash-20261129-121405.640-7c2e9d41ab03.jsonl`. Время в
имени — локальное, с миллисекундами; `run_id` связывает файл с остальными
записями запуска.

При ротации текущий файл сжимается в `.1.gz`, прежние архивы сдвигаются
(`.1.gz` → `.2.gz` …), самый старый удаляется. Ротация best-effort: сбой
переименования или сжатия не останавливает журналирование. Событие
`log.rotate` (component `diag`, INFO) содержит имя файла, размер и имя архива.

Суммарный бюджет без crash-файлов — около 135 МиБ: до 110 МиБ в основных
файлах (текущий и до 10 архивов) и до 25 МиБ в файлах ошибок.

### 3.3. Асинхронная запись и переполнение

- Записи складываются в ограниченную очередь (по умолчанию 8192) и пишутся
  отдельной горутиной; буфер сбрасывается не реже чем раз в 250 мс.
- `ERROR` идут в отдельную приоритетную очередь (по умолчанию 1024). Если и она
  переполнена, выполняется синхронная запись в вызывающей горутине. **`ERROR` не
  теряется никогда.**
- `DEBUG`, `INFO` и `WARN` при переполнении основной очереди отбрасываются и
  считаются. Раз в цикл сброса пишется `log.buffer.dropped` (WARN, component
  `diag`) с полем `dropped_count`; накопительный счётчик доступен как
  `log_dropped` в `perf.snapshot`.
- Паника пишется синхронно: отдельный `crash-*.jsonl`, затем `runtime.panic` в
  `ashgate.jsonl` и `errors.jsonl`, затем `runtime.crash.written`, затем
  принудительный flush. Поэтому crash-файл содержит запись даже при падении
  процесса сразу после неё.
- При закрытии журнала очередь досушивается, файлы сбрасываются и закрываются.

### 3.4. Связь с `ashgate.log`

`ashgate.log` рядом с конфигурацией (его ведёт `internal/logbuf`, путь можно
задать полем `log.file`) остаётся:
- источником вкладки «Подключения» — человекочитаемый журнал соединений;
- legacy-каналом для старых E2E-тестов и сценариев, которые ищут строки
  `dpi=…`, `программа не определена…` и т. п.

JSONL — единственный источник для диагностики, поиска по `op_id` и экспорта
ZIP. Новый код не должен писать диагностику в `ashgate.log` и не должен
парсить его вместо JSONL.

### 3.5. Завершение сеанса Windows и маркер запуска (Desktop)

Windows может завершить сеанс (выход из системы, перезагрузка, выключение) и
затем убить процесс через несколько секунд. Поэтому `WM_QUERYENDSESSION` и
`WM_ENDSESSION` обрабатываются в цикле сообщений окна: `WM_QUERYENDSESSION`
только спрашивает разрешение, а `WM_ENDSESSION` с `wParam != 0` (завершение не
отменено) синхронно проходит **тот же путь остановки, что и пункт «Выход»**:

1. окно помечается закрытым и скрывается, из трея удаляется значок;
2. пишется `ui.window.close` с `reason=session_end`;
3. контроллер останавливается (`shutdownWithin`) с общим бюджетом 2,5 с, и
   перехват снимается так же, как при обычном выходе: блокирующий Kill switch
   **остаётся включённым** и не снимается при завершении сеанса;
4. пишется `app.stop` с `reason=session_end` и `uptime_ms`;
5. журнал сбрасывается на диск (`logging.Flush`) с бюджетом 1,5 с;
6. в цикл сообщений отправляется только сигнал завершения, чтобы обычная
   очистка выполнилась ровно один раз.

Основные ожидания шага 3 — остановка сессии (`stopLocked`) и ожидание
фоновых потоков (watcher) — ограничены общим бюджетом 2,5 с. `app.stop`
пишется после остановки и до `logging.Flush`, поэтому при медленной выгрузке
драйвера процесс завершится раньше, чем Windows его убьёт, и последняя запись
не потеряется. Применение правил Kill switch (`syncKill`, вызовы netsh) и
закрытие мостов (`bridges.Close`) по дедлайну не прерываются и остаются
best-effort. Если бюджет исчерпан на взятии `startMu` и `stopLocked` не
вызывается, контроллер уже помечен закрытым, поэтому `syncKill` видит `closed`
и держит блокировку, а не снимает её.

Рядом с журналами (§3.1) лежит маркер запуска:

| Файл | Кто пишет |
| --- | --- |
| `run-gui.marker` | окно GUI (`ashgate gui`); |
| `run-run.marker` | консольный `ashgate run`. |

В маркере хранятся PID текущего процесса и время его создания (100-нс
интервалы, как `FILETIME`; запись атомарная: временный файл и переименование).
При старте `app.start` получает `prev_run_unclean=true`, если маркер остался от
предыдущего запуска: файл не читается, содержит мусор, PID мёртв или PID жив,
но время создания процесса не совпадает с записанным — значит, PID
переиспользован другим процессом. Живой процесс другого экземпляра с тем же
временем создания (или с неизвестным временем) маркер не трогает и
`prev_run_unclean` не поднимает. Старый формат `"<pid>"` без времени создания
читается как неизвестное время. При штатном выходе и при `session_end` маркер
удаляется, но только если в нём записан PID текущего процесса и, когда время в
маркере известно, оно совпадает. Два режима используют разные файлы, поэтому
консольный запуск не затирает маркер окна.

### 3.6. Хранение и ротация на Android

Каталог — `<filesDir>/logs/` в приватном хранилище приложения
(`AppLog.logsDir`). Активный файл — `ashgate.jsonl`; архивы —
`ashgate.1.jsonl` (самый новый) … `ashgate.4.jsonl` (самый старый). Всего до
5 файлов по 5 МиБ, итого до 25 МиБ: при переполнении активный файл
переименовывается, архивы сдвигаются, самый старый удаляется
(`RotatingLogStore`). Сжатия нет — файлы читаются на устройстве напрямую и
целиком попадают в ZIP.

Запись неблокирующая: вызов журналирования кладёт готовую строку в
`ArrayBlockingQueue(2048)` и сразу возвращается, а единственный daemon-поток
`ashgate-log-writer` пишет и сбрасывает файл. Переполнение очереди не
блокирует вызывающего: запись отбрасывается, считается, и при появлении места
пишется `log.buffer.dropped` (WARN, component `diag`, поле `dropped_count`).
Ротация пишет `log.rotate` (INFO, component `diag`, поля `file`,
`size_bytes`, `archive`).

Отдельной приоритетной очереди для `ERROR` на Android нет: при переполнении он
теряется наравне с остальными уровнями. Единственное исключение — паника:
глобальный `UncaughtExceptionHandler` пишет `runtime.panic` синхронно
(`AppLog.logSync`), предварительно дождавшись слива очереди, поэтому запись о
падении не теряется.

## 4. Управление уровнями без перезапуска

Уровни: `DEBUG`, `INFO` (по умолчанию), `WARN`, `ERROR`. Глобальный уровень
задаёт порог для всех компонентов; уровень компонента перекрывает глобальный
только для записей с этим `component`. Изменение применяется к следующей
записи, пересоздавать логгер не нужно. Каждое изменение пишется событием
`log.level.change` с полями `old`, `new`, `target` (пусто для глобального
уровня); это событие не фильтруется.

### 4.1. Через настройки окна

«Настройки → Запуск и журнал»:
- «Подробный журнал» — переключает `log.level` между `info` и `debug`;
  применяется сразу, без перезапуска. Это единственный элемент уровня в текущей
  сборке.
- «Уровень диагностики» — выбор глобального уровня `DEBUG`/`INFO`/`WARN`/`ERROR`
  и отдельных компонентов (`routing`, `tunnel`, `failover`, …); подключается
  вместе с локальным API.

### 4.2. Через `config.json`

```json
{
  "log": {
    "level": "info",
    "components": {
      "routing": "debug",
      "tunnel": "debug"
    }
  }
}
```

Допустимы `debug`, `info`, `warn`, `error` в любом регистре. Пустое значение
означает `info`; незнакомое имя отвергается проверкой конфигурации
(`log.level must be debug, info, warn or error`). `log.level` по умолчанию —
`info`. Для точечной отладки достаточно включить `debug` одному компоненту:
остальные записи останутся на `info`.

### 4.3. Через переменные окружения

```text
ASHGATE_LOG_LEVEL=debug
ASHGATE_LOG_COMPONENTS=routing=debug,failover=debug
```

Переменные читаются при создании контроллера уровней, то есть действуют с
начала запуска. Это удобно для службы, ярлыка и E2E-тестов. Неверные значения
игнорируются; список компонентов разделяется запятыми, формат — `имя=уровень`.

### 4.4. Через локальный API

```http
POST /api/log/level
Content-Type: application/json
X-Ashgate-Token: <токен текущего окна>

{"level": "debug", "components": {"routing": "debug"}}
```

Запрос принимается только с токеном окна и с того же origin; ответ — текущий
снимок уровней. Изменение живёт до перезапуска, если его не сохранить в
`config.json`. Токен `X-Ashgate-Token` должен быть зарегистрирован как
runtime-секрет (`RegisterRuntimeSecret`), тогда он не попадёт в журнал ни в
одном поле.

## 5. Экспорт диагностики и поиск из CLI

> Целевой интерфейс; см. §8. Пока команды не подключены, файлы JSONL можно
> читать напрямую.

### 5.1. Экспорт из окна

Кнопка «Экспорт логов» есть в «Настройки → Запуск и журнал» и на странице
«Подключения». Открывается диалог сохранения `.zip`. Если диалог недоступен или
пользователь его закрыл, архив пишется в
`%LOCALAPPDATA%\Ashgate\exports\diag-<YYYYMMDD-HHMMSS>.zip`. Экспорт
сопровождается событиями `diag.export.start` и `diag.export.end` (успех, число
файлов, размер; при ошибке — `result: "error"` и `err`).

Экспорт пишется **ровно одним** `diag.export.start` и одним `diag.export.end`:
HTTP-обработчик GUI открывает операцию для запроса, а `diag.Export`
переиспользует её `op_id`, а не создаёт вторую операцию с тем же идентификатором.
CLI-экспорт передаёт обычный контекст и получает свою пару start/end. Нажатие
кнопки экспорта пишет один `ui.button.click` (`button=export-logs`), без
дубликата из `exportLogs()`.

### 5.2. Экспорт из CLI

```text
ashgate logs export [-out diag.zip] [-config path] [-dir logdir] [-redact-dest=true|false]
```

| Флаг | По умолчанию | Назначение |
| --- | --- | --- |
| `-out` | `diag-<YYYYMMDD-HHMMSS>.zip` в текущем каталоге | Куда писать архив. |
| `-config` | стандартный путь конфигурации | Какой конфиг положить в `config.redacted.json`. |
| `-dir` | каталог журнала текущего процесса | Откуда брать JSONL (например, логи службы). |
| `-redact-dest` | `true` | Маскировать поле `dest` (адрес назначения) в журналах архива. `-redact-dest=false` оставляет адреса как есть — только для архива, который остаётся у вас. |

Содержимое ZIP:

| Путь в архиве | Что внутри |
| --- | --- |
| `summary.md` | Сводка для человека: период, версия и сборка, таблица ошибок по `event`, паники, таблица failover (колонки `Suspects`, `Switches`, `Reconnect attempts`, `Failures`, `Returns`), медленные операции, последние 20 ошибок. |
| `system.json` | ОС и сборка, архитектура, версия Ashgate, commit, режим запуска, uptime, счётчики журнала. |
| `config.redacted.json` | Конфигурация после `SanitizeConfigJSON`: секреты вырезаны, адреса замаскированы, правила и DNS сохранены. |
| `logs/` | `ashgate.jsonl`, `errors.jsonl`, ротированные `.gz` и `crash-*.jsonl`. |
| `logs/service/` | То же из `%ProgramData%\Ashgate\logs`, если каталог доступен. |

В `summary.md` `failover.suspect` учитывается в колонке `Suspects` таблицы
failover, а `tunnel.disconnect` в «Slowest operations» не попадает: его
`duration_ms` — время жизни соединения, и долгое соединение не является
медленной операцией. Пары, которые превратились бы в ложную картину, в сводку
не выносятся.

ZIP не содержит ключей, UUID, паролей, токенов, VLESS-ссылок, адресов подписок и
содержимого трафика (§7). Адреса назначения (`dest`) в журналах архива по
умолчанию маскируются: живой журнал их не скрывает, но архив предназначен для
пересылки (§7.5).

### 5.3. Поиск из CLI

```text
ashgate logs query [флаги]
```

| Флаг | Значение | Смысл |
| --- | --- | --- |
| `--level` | `DEBUG`/`INFO`/`WARN`/`ERROR` | Минимальный уровень: `WARN` вернёт `WARN` и `ERROR`. |
| `--event` | код или маска | Например `tunnel.connect.failed` или `failover.*`; можно несколько через запятую. |
| `--component` | имя подсистемы | `routing`, `tunnel`, `diag`, …; можно несколько. |
| `--op` | `op_id` | Все записи операции. |
| `--conn` | `conn_id` | Все записи соединения. |
| `--run` | `run_id` | Все записи запуска. |
| `--since` | RFC 3339 или длительность | `2026-11-29T09:00:00Z` или `24h`, `90m`. |
| `--chain` | флаг; id — в `--op` или сразу после `--chain` | Добавить записи, у которых найденный `op_id` встречается в `parent_id`, рекурсивно; вывод в хронологическом порядке. |
| `--dir` | путь | Каталог журнала; по умолчанию — текущего процесса (для службы — `%ProgramData%`). |
| `--limit` | число, по умолчанию 200 | Сколько записей вывести; `0` — все. Без `--chain` вывод от новых к старым, с `--chain` — по времени. |
| `--json` | флаг | Выводить исходные JSON-объекты (NDJSON) для `jq` и скриптов. |

Архивы `.gz` читаются прозрачно, поэтому поиск захватывает и ротированные
файлы. Примеры:

```sh
# Все ошибки за сутки, по 50 штук
ashgate logs query --level ERROR --since 24h --limit 50

# Все сбои подключения за час
ashgate logs query --event tunnel.connect.failed --since 1h

# WARN и ERROR маршрутизации и failover
ashgate logs query --component routing,failover --level WARN --since 6h

# Полная цепочка одной операции: от клика до ошибки
ashgate logs query --chain --op 9f3c1a7e2b40

# Всё, что относится к одному соединению
ashgate logs query --conn 5b8e0c22d7a1

# Что писал запуск перед паникой
ashgate logs query --run 7c2e9d41ab03 --event runtime.panic --limit 0

# Логи службы и выгрузка в JSON для разбора
ashgate logs query --dir "C:\ProgramData\Ashgate\logs" --level WARN --since 2h --json

# Все медленные операции и зависания
ashgate logs query --event watchdog.* --since 12h
```

### 5.4. Профиль кучи по запросу: pprof (Desktop)

Если рост памяти виден по `perf.anomaly` с полями `heap_alloc_bytes` и
`goroutines`, снять сырой профиль кучи можно без сборки с отладкой. Запустите
приложение (или службу) с переменной окружения `ASHGATE_PPROF=1` — по
умолчанию эндпоинт выключен. Тогда локальный API отвечает на

```text
GET /api/debug/pprof/heap      (обязателен заголовок X-Ashgate-Token)
```

Параметры: `?gc=1` запускает сборку мусора перед снимком (показывает живой
объём, а не мусор), `?debug=0|1|2` выбирает формат — бинарный профиль для
`go tool pprof` (`0`, по умолчанию), текстовую сводку (`1`) или подробный
дамп (`2`). Токен — тот же эфемерный `X-Ashgate-Token`, что и у остального
локального API; в журнал он не попадает. Эндпоинт не заменяет поиск по JSONL:
он нужен, когда по логам уже понятно, что растёт, и нужен стек аллокаций.

### 5.5. Экспорт диагностики на Android

Кнопка «Экспорт» на экране «Логи» формирует ZIP
`ashgate-logs-<run_id>-<YYYYMMDD-HHMMSS>.zip` в `cacheDir/log_export/`
(`LogExporter`). Содержимое совпадает по смыслу с desktop-архивом:

| Путь в архиве | Что внутри |
| --- | --- |
| `summary.md` | Сводка `LogSummary`: версия и код сборки, Android/API/ABI/устройство, период, число записей и повреждённых строк, ошибки по `event`, последние 20 ошибок, failover по серверам, паники, 10 самых медленных операций, аномалии `log.buffer.dropped` и памяти. С 0.1.4 сбой в failover считается один раз на `conn_id`, запланированные (`phase=scheduled`) переподключения не считаются, а сервер строки берётся из записей переподключения. |
| `system.json` | Те же факты в snake_case: `collected_at`, `ashgate_version`, `version_code`, `platform`, `android_version`, `sdk_int`, `abi`, `device_model`, `manufacturer`, `run_id`, `log_level`. |
| `logs/ashgate*.jsonl` | Все файлы `RotatingLogStore` (активный `ashgate.jsonl` и архивы `ashgate.N.jsonl`) без изменений. |

Экспорт — одна операция `diag.export`: перед сборкой архива очередь
сбрасывается, поэтому `diag.export.start` уже находится в копируемых файлах, а
`diag.export.end` несёт `out`, `files`, `size_bytes` и общий `op_id`. Архив
отдаётся через `LogExportProvider` (`content://<applicationId>.logexport/…`,
только чтение) и системный Share-интент; предыдущие архивы в кэше удаляются.

## 6. Как найти баг по логам

Рецепт для ИИ-агента и разработчика. Все шаги выполняются по JSONL, а не по
`ashgate.log`.

**Шаг 1. Открыть `summary.md` из экспортированного ZIP.** Оценить период
(первая и последняя `ts`), таблицу ошибок по `event`, наличие паник,
переподключений failover и медленных операций. Если сводки нет, начать с
`ashgate logs query --level WARN --since 24h`.

**Шаг 2. Выбрать ошибку из «Последних 20 ошибок».** Взять её `op_id` — если он
есть, это самый короткий путь. Если `op_id` нет, взять `conn_id` (для проблем
туннеля) или `run_id` (для паники и общего состояния запуска).

**Шаг 3. Восстановить полную цепочку.**

```sh
ashgate logs query --chain --op <op_id>
# краткая форма того же запроса
ashgate logs query --chain <op_id>
```

Будут видны записи от действия в UI (`ui.button.click`, `ui.setting.change`)
через `config.save.start` / `config.diff` / `config.save.end` до
`routing.config.apply` и `tunnel.connect.failed` или `sys.winapi.error`. При
необходимости повторить для `conn_id`:

```sh
ashgate logs query --conn <conn_id>
```

**Шаг 4. Посмотреть соседние события в окне ±5 секунд.** Взять `ts` выбранной
записи и `run_id`, затем:

```sh
# значения ниже — из примера §1.4: ts ошибки минус 5 секунд
ashgate logs query --run 7c2e9d41ab03 --since 2026-11-29T09:13:57Z --json
```

Искать `net.adapter.change`, `net.route.change`, `sys.power.resume`,
`failover.suspect`, `failover.check.start/end`, `failover.server.switch`,
`perf.snapshot`, `perf.anomaly`, `watchdog.op.slow`. Эти события объясняют
внешнюю причину: смена Wi-Fi, сон, зависший DNS, деградация сервера.

**Шаг 5. По коду события найти точное место в коде.**

```sh
rg "EventTunnelConnectFailed" ashgate-src
rg "tunnel.connect.failed" ashgate-src
```

Первая команда находит константу и места её использования; вторая — ещё и
строковые вхождения (тесты, документация). Смотреть поля рядом с вызовом:
какие атрибуты переданы, какой `component`, есть ли `StartOp` и `End`.

**Шаг 6. Если была паника — открыть `crash-*.jsonl`.** Взять `goroutine` (роль
горутины) и `stack`. Паника также есть в `ashgate.jsonl` и `errors.jsonl` как
`runtime.panic`, а факт записи файла — `runtime.crash.written` с полем `file`.
Стек в crash-файле полный, в отличие от обычной записи.

## 7. Безопасность и маскировка

### 7.1. Что не попадает в журнал и ZIP

- пароли, логины прокси и локальных мостов;
- UUID VLESS, `pbk`, `sid`, `spx`, `pcs` и прочие секреты REALITY/TLS;
- полные ссылки `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`,
  `tuic://`;
- адреса подписок: хост маскируется как authority, userinfo отбрасывается, а
  путь, query и fragment (в них токен) скрываются (§7.3);
- `X-Ashgate-Token`, заголовки `Authorization` и `Cookie`, bearer-токены;
- зашифрованные DPAPI-блоки `sealed` и любые `dpapi:…`;
- содержимое трафика, тела запросов и ответов.

### 7.2. Маркеры

| Маркер | Что заменяет |
| --- | --- |
| `[REDACTED]` | пароль, токен, ключ, значение чувствительного поля, runtime-секрет |
| `[REDACTED_PROXY_LINK]` | целая прокси-ссылка `vless://…` и подобные |
| `[REDACTED_UUID]` | UUID и 32-символьный hex |
| `[REDACTED_SUB_URL]` | путь подписки в URL |

Маркеры стабильны: по ним можно отличить вырезанное значение от обрезанного.

### 7.3. Как маскируются адреса серверов

Функция `MaskServerAddr` применяется к полям с именами `server`, `server_addr`,
`address`, `endpoint`, `proxy_addr`, `upstream_addr`, `remote_server` и к
адресам в `config.redacted.json`:

| Было | Стало |
| --- | --- |
| `203.0.113.10:443` | `203.0.*.*:443` |
| `[2001:db8:85a3::1]:443` | `[2001:db8:*:*]:443` |
| `vpn.example.com:443` | `v***.example.com:443` |
| `myvps.ru:443` | `m***.ru:443` |
| `myhost:443` | `m***:443` |
| `127.0.0.1:34010` | без изменений (loopback) |
| `10.1.2.3:1080` | без изменений (частная сеть) |
| `https://sub.example.com:8443/api/sub/token123` | `https://s***.example.com:8443/…` |
| `vless://user:pass@203.0.113.10:443?pbk=key#node` | `vless://203.0.*.*:443/…` |
| `203.0.*.*:443` | без изменений (уже замаскировано) |

У IPv4 сохраняются первые два октета, у IPv6 — первые две группы, у имени хоста
— первая буква первого сегмента; домен и порт остаются, чтобы по журналу можно
было понять провайдера и порт. Loopback, RFC1918/ULA и `localhost` не
маскируются: это отладочные адреса.

Для строки вида `scheme://…` маскируется только authority, а не вся строка.
Userinfo (логин и пароль) отбрасывается целиком; непустые path, query и
fragment сворачиваются в `/…`, потому что путь подписки содержит токен. Если
`url.Parse` не может разобрать URL или у него нет хоста, но есть path/query/
fragment, остаётся только `scheme://…`, и ни один фрагмент не пишется дословно.

Маскировка **идемпотентна**: повторная маскировка уже замаскированного IPv4,
IPv6, домена или URL ничего не меняет (`203.0.*.*` не превращается в
`203.0.*.*.*`), поэтому поле `server` и производные адреса маскируются ровно
один раз, где бы функция ни вызывалась повторно.
Адрес, содержащий `*`, но не совпадающий с формой маски (IPv4 `a.b.*.*`,
IPv6 `a:b:*:*`, домен `x***`), маскируется заново и сворачивается в `*`
(с портом — `*:<port>`).

### 7.4. Где применяется

- `SanitizeText` — к `msg`, `err`, каждому элементу `err_chain` и к строковым
  контекстным полям. Вырезает ссылки, userinfo URL, заголовки, пары
  `password=…`/`"token": "…"`, UUID, DPAPI-блоки и зарегистрированные
  runtime-секреты.
- `SanitizeValue` — к каждому контекстному полю с учётом имени ключа:
  чувствительные ключи (`password`, `token`, `uuid`, `sealed`, `private_key`,
  `link`, `sub_url`, `username`, …) целиком заменяются на `[REDACTED]`;
  адресные ключи проходят через `MaskServerAddr`; остальные строки — через
  `SanitizeText`. Вложенные map и slice обходятся рекурсивно. Поля `server`
  маскируются ровно один раз: повторный вызов для уже замаскированного
  значения возвращает его без изменений (§7.3).
- `SanitizeConfigJSON` — к дампам конфигурации, включая `config.redacted.json` в
  ZIP: сохраняются правила, DNS, сеть, security, revision и неизвестные ключи,
  вырезаются секреты прокси и подписки.
- Маскировка выполняется **до** попадания записи в очередь, поэтому даже
  асинхронная запись и crash-файл не содержат секретов.

Ограничение, о котором нужно помнить: свободный текст ошибки не маскирует
IP-адреса (только секреты). Не склеивайте адрес сервера с текстом — передавайте
его отдельным полем `server`.

### 7.5. Адреса назначения (`dest`) (Desktop)

`dest` — куда шёл трафик клиента (сайт, DNS-сервер, удалённый хост). Это не
секрет: без него нельзя разобрать, почему приложение попало в `direct` или
`block`.

- **Живой журнал** (`routing.decision`, `routing.decision.summary`, `dns.*`)
  пишет `dest` без маскировки: оператору нужен точный адрес, чтобы понять,
  какой сайт куда ушёл.
- **Адреса прокси и VLESS-серверов** — другое дело: они всегда проходят через
  `MaskServerAddr` (§7.3), где бы ни появлялись (`server`, `proxy_addr`,
  `address`, …).
- **Экспорт в ZIP** маскирует `dest` по умолчанию (`ashgate logs export`,
  `-redact-dest=true`), потому что архив пересылают. Loopback и частные адреса
  остаются читаемыми — они нужны для разбора локальной маршрутизации. Для
  архива, который не покидает вашу машину, есть `-redact-dest=false`.

GUI-экспорт («Экспорт логов») всегда собирается с маскировкой `dest`.

### 7.6. Android и Go-мост

Android применяет ту же маскировку, что и desktop-ядро.
`android/app/src/main/java/io/ashgate/android/LogSanitizer.kt` — порт
`ashgate-src/internal/logging/sanitize.go` с теми же маркерами (`[REDACTED]`,
`[REDACTED_PROXY_LINK]`, `[REDACTED_UUID]`, `[REDACTED_SUB_URL]`) и теми же
правилами `MaskServerAddr` (IPv4 — первые два октета, IPv6 — первые две
группы, имя хоста — первая буква; loopback и RFC1918/ULA не маскируются).
Go-мост `ashgate-src/mobile` использует `internal/logging` напрямую
(`SanitizeText`, `SanitizeValue`, `MaskServerAddr`) до передачи события в
Kotlin и дополнительно маскирует секреты активного профиля (`Profile.Mask`).
С 0.1.4 мост также прогоняет свободный текст Xray и поля `err`/`err_chain`
через `MaskHostsInText`, поэтому IP и домены маскируются и внутри сообщений,
а не только в отдельном поле `server`.
Поэтому ZIP с Android-устройства не содержит ключей, UUID, паролей,
VLESS-ссылок и адресов подписок, а адреса серверов в нём замаскированы так же,
как в desktop-архиве.

## 8. Состояние реализации и ссылки

| Что | Где | Состояние |
| --- | --- | --- |
| Схема v1, поля, `slog`-обработчик, корреляция | `ashgate-src/internal/logging/handler.go`, `context.go`, `events.go` | реализовано |
| Ротация 10×10 МБ + gzip, приоритет `ERROR`, `errors.jsonl` | `ashgate-src/internal/logging/writer.go` | реализовано |
| Crash-файлы, `Recover`, `Go` во всех горутинах | `ashgate-src/internal/logging/logger.go` + все пакеты | реализовано |
| Маскировка секретов и конфигов | `ashgate-src/internal/logging/sanitize.go` | реализовано |
| Уровни без перезапуска, per-component, env | `ashgate-src/internal/logging/levels.go`, `internal/gui/server.go` | реализовано |
| Watchdog, сэмплер ресурсов (60 с), rate limiter | `watchdog.go`, `perf.go`, `ratelimit.go` | реализовано |
| Маршрутизация, процессы, DNS, туннели, VLESS, failover, подписки | `internal/engine/`, `vless/`, `runtime/`, `gui/subs.go`, `bootstrap/`, `killswitch/`, `service/`, `update/`, `windivert/` | реализовано |
| Монитор адаптеров/маршрутов и сон/пробуждение Windows | `ashgate-src/internal/netmon/`, `internal/gui/host_windows.go` | реализовано |
| UI-мост, сквозной `X-Ashgate-Op-ID`, кнопка «Экспорт логов» | `internal/gui/ui/logbridge.js`, `app.js`, `apps.js`, `server.go`, `dialog_windows.go` | реализовано |
| Экспорт ZIP, `summary.md`, `system.json`, CLI `ashgate logs export/query` | `ashgate-src/internal/diag/`, `internal/app/app.go` | реализовано |
| Android 0.1.3–0.1.4: Schema v1, каталог событий, маскировка, монитор физической сети, health-check, агрегация DEBUG, `perf.snapshot`, экран «Логи» и экспорт ZIP | `android/app/src/main/java/io/ashgate/android/` (`AppLog.kt`, `LogFormatter.kt`, `LogSanitizer.kt`, `LogEvents.kt`, `LogError.kt`, `LogSummary.kt`, `LogExporter.kt`, `LogsActivity.kt`, `NetworkChangeTracker.kt`, `NetworkWatchLifecycle.kt`, `HealthCheckPolicy.kt`, `TunnelLogRules.kt`, `ProfileNameMask.kt`, `MemoryTrim.kt`), `ashgate-src/mobile/logger.go`, `aggregate.go`, `perf.go`, `ashgate-src/internal/logging/events_android_catalog.go`, `events_android_net.go`, `hostmask.go`, `explained.go` | реализовано |

Ссылки:

- `ashgate-src/internal/logging/events.go` — общие коды событий и их уровни по
  умолчанию; `events_android_catalog.go` и `events_android_net.go` —
  Android-специфичные коды (§2.7);
- `android/app/src/main/java/io/ashgate/android/LogEvents.kt` — Kotlin-зеркало
  общих и Android-специфичных кодов;
- `ashgate-src/internal/logging/logging_test.go`,
  `sanitize_test.go`, `ashgate-src/internal/diag/diag_test.go` — тесты схемы,
  маскировки и проверки отсутствия утечек секретов в экспортируемом ZIP;
- `ashgate-src/mobile/logger.go` — Go-мост `LogSink` для Android и маскировка
  событий ядра;
- `ashgate-src/README.md` — краткое описание журнала для пользователя;
- `android/README.md` — сборка и устройство Android-приложения;
- `CLAUDE.md` — правила для разработчиков и ИИ-агентов.
