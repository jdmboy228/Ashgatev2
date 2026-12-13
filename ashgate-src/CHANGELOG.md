# История изменений

## Desktop

## 0.9.32

Повышена надёжность отката временных правил стресс-теста и добавлен серверный учёт владения правилами для тестового API (`internal/gui`, `tools/stress`):

- **Надёжный откат временных правил с пост-верификацией (`tools/stress`):** `ConfigGuard` повторяет попытки отката, перечитывает актуальное состояние через `GET /api/state` и проверяет фактическое отсутствие временных правил (или точный возврат исходных) с защитой от потери изменений и сбоев в обработчиках завершения.
- **Честный статус и код выхода при ошибке отката (`tools/stress`):** если откат временных правил не удался (например, API недоступен или старая версия Ashgate вернула `HTTP 403`), ошибка явно отображается в консоли и HTML-отчёте со списком оставшихся правил и приводит к ненулевому коду выхода вместо ложного успеха.
- **Сохранение пользовательских правил при конфликте имён (`tools/stress`, `internal/gui`):** при временной подмене уже существующего пользовательского правила для того же процесса (с канонизацией регистров и разделителей пути) при откате восстанавливается исходное правило пользователя, а не удаляется.
- **Серверный механизм владения и `POST /api/test/rules/rollback` (`internal/gui`):** сервер ведёт персистентный реестр правил, созданных или временно изменённых под `testToken` (`test-rule-ownership.json`), разрешает тестовому API откатывать собственные временные правила (в том числе с `killSwitch=true` после перезапуска в `--killswitch`) и по-прежнему запрещает (`403`) изменение или ослабление пользовательских правил; в `tools/stress` добавлен автоматический fallback на `POST /api/config` для совместимости со старыми версиями Ashgate.

## 0.9.31

Проверка совместимости («Настройки → Совместимость → Конфликтующие сетевые программы») больше не
принимает собственные дочерние процессы Ashgate (в частности `killswitch-guard`) за другой экземпляр
программы: процессы-потомки исключаются по PID-дереву с защитой от переиспользования PID, при этом
независимые экземпляры Ashgate и сторонние сетевые утилиты по-прежнему обнаруживаются. Повторная
проверка по кнопке «Проверить снова» запрашивает `/api/diagnostics/compat` с явным `cache: "no-store"`
и отображает актуальный результат пересканирования.

## 0.9.30

Проверка обновлений больше не показывает ошибку, если в репозитории ещё нет опубликованного релиза:
ответ GitHub 404 означает «новее текущей версии ничего нет», и в настройках отображается обычный
статус «У вас последняя версия». Сетевые ошибки, 403/лимит, 5xx и ошибки подписи/SHA-256
по-прежнему показываются как ошибки.

## 0.9.29

В настройках можно скачать подписанное обновление и перезапустить Ashgate.
Программа проверяет подпись и SHA-256, сохраняет предыдущую версию и восстанавливает перехват.

## 0.9.28

После изменения или замены сервера карточка больше не показывает прежний результат проверки.
При одновременных проверках учитывается последняя запущенная, даже если предыдущая ответила позже.

## 0.9.27

Событийный SSE-push вместо периодического поллинга и инкрементальные дельты (PR 2, `U1`/`U2`):

- **Событийный `EventHub` и `GET /api/events` (SSE) (`internal/gui`, `internal/logbuf`, `internal/engine`, `internal/runtime`):** вместо циклического опроса `/api/state` и `/api/direct` добавлен поток SSE (`fetch` + `ReadableStream`, токен строго в заголовке `X-Ashgate-Token`, `?token=` отвергается `403`, авторизация `authUI`/`authTest` и маскирование секретов идентичны `/api/state`) + `POST /api/events/view` для смены вкладки без переподключения. При подключении уходит один `init`, далее инкрементальные дельты `log` (`logbuf.Since`, доставляются только на вкладке «Журнал» с догрузкой при переключении), `direct` (`directTracker.Since`, только в режиме «Без правила»), `state`, `alive`, `rule_traffic`, `traffic` и компактный `resync` при переполнении буфера подписчика без блокировки ядра. `/api/state` и `/api/direct` сохранены для полной совместимости с E2E и отладкой; `shutdown()` немедленно закрывает все открытые SSE-потоки.
- **Lock-free счётчики ядра и push-обновление трафика правил (`internal/engine`, `internal/runtime`, `internal/gui`, `internal/gui/ui`):** `FlowCounts()` переведён на атомики `tcpFlows`/`udpFlows`, добавлены lock-free снимки `TrafficStamp()` (0 блокировок, 0 аллокаций) и `RuleTrafficSnapshot()` по правилам и компаньонам. Цифры трафика у правил на вкладке «Приложения» обновляются ровно как раньше (суммы байт каждые 500 мс, скорость пересчитывается раз в 1 с), но доставляются батчевыми push-дельтами `rule_traffic` только по изменившимся правилам с точечным обновлением текста в DOM (`contain: layout style` на `.ap-tele`, без пересборки карточек) и полностью замолкают без трафика, вне вкладки и в трее (`aliveLoop` сравнивает структуру без счётчиков байт и не перерисовывает карточки при трафике).
- **Удаление поллинга и `WM_TIMER` трея (`internal/gui/host_windows.go`, `internal/gui/ui/app.js`):** удалены фронтенд-таймеры опроса (`poll`, `wakePoll`, `pollDirect`, ~120 строк) и 1-секундный `WM_TIMER` трея (заменён событийным `wmTrayUpdate` с троттлингом ~2 Гц по потокам и немедленной реакцией на старт/стоп/ошибки). Задержка ядро → кадр снижена до `3–16 мс` (до ~198× быстрее на «Прокси» и ~55× на «Приложениях»), нагрузка WebView2 в простое снижена до `0 запросов/мин`, `0 КБ/мин` и `0 layout/мин`, трафик активного журнала снижен в ~156 раз (`22 088 → 141 КБ/мин`).

## 0.9.26

Ускорение отклика и снижение фоновой нагрузки Desktop UI (PR 1 — быстрые победы, `U3`/`U6`–`U10`):

- **Кэширование производных данных конфига и сокращение критической секции `c.mu` (`internal/gui`, `internal/rubypass`):** добавлен `cfgCache` с инвалидацией по `(cfgGen, cfg)` — скомпилированные матчеры компаньонов (`buildRuleMembersCompiled`), правила сканирования (`compileScanRules`), `ruleMasks` и маскированный конфиг вычисляются один раз на изменение конфига вместо каждого полла `/api/state`, тяжёлые выборки сессии/событий/компаньонов вынесены из-под `c.mu.Lock()`, добавлен `rubypass.BuiltinDomainsCount()` без аллокаций (`snapshotSince` в idle ускорен в ~4×, аллокации снижены в ~6.9×).
- **Неблокирующий старт автозапуска (`internal/gui`):** первый вызов `refreshAuto` запускает чтение задачи планировщика (`schtasks.exe`) асинхронно в фоне и больше не задерживает первый `/api/state` на ~35 мс.
- **Пропуск сканирования процессов вне вкладки «Приложения» (`internal/gui`, `internal/gui/ui`):** `GET /api/state` принимает необязательный параметр `?view=`; на вкладках «Прокси», «Журнал» и «Настройки» пропускаются `refreshAlive` и `refreshHints` (снижение фоновых аллокаций Go в 8–13×), при переходе на «Приложения» состояние запрашивается сразу; `killTargets` переведён на общий `defaultSnapshotter.Snapshot()`.
- **Мгновенные интеракции в Настройках и группах (`internal/gui/ui`):** переключатели, сегментные кнопки и выбор системного прокси в «Настройках» сохраняются сразу (0 мс вместо 400 мс, `click → save` ускорен в ~19.5×), при этом текстовые поля сохраняют 400 мс дебаунс и сбрасываются при переходе на другую вкладку; состояние сворачивания групп (`ap-collapse`) перенесено в `localStorage` без записи `config.json`/`fsync`; удалено двойное клонирование конфига в `saveNow`.
- **Точечное обновление модалки «Добавить правило» и кэш иконок (`internal/gui`, `internal/gui/ui`):** ввод в модалке `ap-add` и приход списков процессов/приложений обновляют только `.ap-picks`/`.ap-pathline`/предупреждения без пересоздания `#modal` и потери фокуса; в `iconCache` добавлен singleflight для конкурентных промахов и переиспользование снимка `c.liveProcs`, а на фронтенде кэш `blob:`-иконок ограничен (`MAX_ICON_CACHE = 256`) с корректным `URL.revokeObjectURL`.

## 0.9.25

Оптимизация производительности, памяти и энергопотребления по результатам бенчмарков (N17–N22):

- **Убран JSON-круговорот 10 856 RU CIDR при старте мостов VLESS (`internal/vless`):** вместо сериализации 10 856 подсетей в JSON и пересборки `IPMatcher` в Xray на каждом старте/перезапуске моста проверка RU IP выполняется в `ruGuard` через `rubypass.ContainsAddr` с сохранением всех правил `ProtectPublished`, `ExcludeDomains`, `ExcludeIPs` и событий `OnRUTraffic` (старт моста с RU-защитой ускорен в ~12 раз, аллокации памяти снижены в ~66 раз).
- **Быстрый запуск и переключение мостов (`internal/vless`, `internal/probe`, `internal/gui`):** для эфемерных мостов проверок (`vless.WithProbe` в `probe.CheckTarget` и failover-пробах `gui/subs.go`) убран loopback SOCKS5-слушатель `tagAshgate` (`freePort`/`waitPort`, старт в ~6 раз быстрее без `TIME_WAIT`-сокетов), при этом обычные мосты сохраняют контракт приватного loopback SOCKS5 (`Bridge.Addr`/`User`/`Pass`); внутренние подключения `probe.CheckTarget`, `tunnelClient` и `checkTunnelReason` переведены на in-process `vless.DialTCPContext`; распараллелены DoH-подготовка и запуск нескольких мостов в `Manager.Sync` (с сериализацией глобальной инициализации `core.New` через `xrayInitMu`); устранён повторный `Engine.Apply` при старте сессии без изменений конфига.
- **Оптимизация логирования и горячего пути решений (`internal/logging`, `internal/engine`, `internal/packet`):** `SanitizeText` использует lock-free снимок runtime-секретов и быстрые проверки перед RE2 (до ~239× быстрее и 0 аллокаций на чистых строках); `jsonSafe` избегает лишнего `json.Marshal` для базовых типов, кешируется `sourceFromPC`, пулится буфер `marshalLine`; логирование решений маршрутизации и `process.discover` вынесено из-под `engine.mu`, `routingSummaryMeta` хранит `packet.Addr` без преждевременного форматирования, ускорен `packet.Addr.String()`.
- **Потоковая диагностика логов (`internal/diag`):** `GenerateSummary` и не-цепочечный `Query` читают JSONL потоково через типизированный заголовок без удержания всех записей и карты сырых строк в RAM (пиковая куча на 5 МБ логах снижена с ~39.5 МБ до ~3.5 МБ, время ~3–4× быстрее).
- **Устранение холостых фоновых пробуждений (`internal/runtime`, `internal/logging`, `internal/gui`):** тикеры `capture.consume` (15 мс), `logging.asyncWriter` (250 мс), `subsLoop` (250 мс) и `ksLoop` (15 с) переведены на пробуждение по требованию и не будят процессор в простое.
- **Устранение утечки callback-слотов Windows, буферы IP Helper и счётчик RU-обхода (`internal/netmon`, `internal/process`, `internal/engine`):** `netmon` регистрирует ровно два общих `windows.NewCallback` через `sync.Once` с маршрутизацией по `CallerContext` (покрыто тестом на 100 циклов `Start`/`Stop`); `process.loadTables` переиспользует буферы IP Helper через `sync.Pool` (~6.4× меньше аллокаций); `engine/tcp.go` больше не засчитывает пользовательские не-российские `DirectDomains` в `RUStats.ProtectedCount` / `RUBypassed`.

## 0.9.24

Критические исправления безопасности и гонок (P0) по итогам полного аудита:

- **Устранена гонка и use-after-free буферов пула Xray (`internal/vless`):** доступ к `tcpConn.left` в `inproc.go` защищён мьютексом `c.mu` в `Read` и `Close` (с освобождением буферов после снятия замка и при закрытии в момент `ReadMultiBuffer`), исключая панику `slice bounds out of range` и перекрёстное повреждение буферов пула Xray при конкурентных `Read`/`Close` (покрыто `-race` тестом `TestTCPConnReadCloseRace`).
- **Блокировка зашифрованного RU DNS для проксируемых приложений (`internal/engine`):** запросы проксируемых приложений на Яндекс DoH/DoQ/DoT (`:443`, `:853`) и RU DoT/DoQ (`:853`) при включённой `ruProtection` теперь блокируются (TCP RST / UDP drop, общий путь `blockRUEncryptedDNS` с `systemEncryptedDNS`) вместо обхода напрямую в РФ; обычные российские HTTPS-сайты на `:443` по-прежнему идут напрямую, а `udpFlowMatchesLocked` корректно инвалидирует активные UDP-потоки к Яндекс DNS при включении защиты.
- **Закрыта утечка российских `AAAA` и не-IP DNS-запросов в зарубежный VLESS-мост (`internal/vless`):** для DNS-сервера `localhost` (домены `Direct`) добавлен `"finalQuery": true`, чтобы пустой ответ `AAAA` (NODATA) не проваливался в зарубежный DoH; в `dnsOut` добавлены правила `return` для `Direct` (с приоритетом `ExcludeDomains` перед `Direct`), чтобы `HTTPS (Type 65)` / `SRV` / `TXT` российских доменов не уходили через `dialerProxy` на зарубежный сервер.
- **Усиление `/api/state`, `/api/logs/export` и `test-api.json` (`internal/gui`, `internal/gui/ui`):** в `/api/state` маскируется `Bridges[].pass` (`"••••••••"`) и очищается `Subscription.Sealed` (автогенерированный пароль опубликованного порта раскрывается по явному запросу через `POST /api/proxy/secret`, а `keepSubs` сохраняет `Sealed` при обратном сохранении); `/api/logs/export` отклоняет UNC/сетевые, device-, относительные пути, `..`, символические ссылки и не-`.zip` файлы до обращения к ФС; токен `authTest` (`test-api.json`) переведён на строгий белый список эндпоинтов (`GET /api/state`, `/api/ru/classify`, `/api/diagnostics/compat`, `/api/direct`, `POST /api/start`, `/api/config`) и запрет ослабления `ruProtection`, `ruProtectPublished`, настроек DNS, `directDomains`, `ruBypassExclude`, списка прокси и `autostart`.

## 0.9.23

Техническая гигиена и усиление безопасности по итогам аудита: шифрование секретов `config.json`, маскирование `/api/state`, защита локального тестового API, ускорение DoH bootstrap, диагностика совместимости и полные лицензии третьих сторон.

- **Шифрование секретов в `config.json` (`internal/secret`, `internal/config`, `internal/logging`):** при сохранении конфигурации пароли SOCKS5/HTTP (`password`), `localPass`, VLESS `link`, `uuid`, `pbk` и `sid` шифруются Windows DPAPI в области `LocalMachine` (`dpapi-lm:`, энтропия `ashgate/config/v1`) под защитой существующего DACL каталога `%ProgramData%\Ashgate` (`SYSTEM` + `Administrators`), что позволяет расшифровывать конфиг как в GUI, так и в службе `LocalSystem`. Подписки 3x-ui (`subscription.sealed`) по-прежнему запечатаны в области `CurrentUser` (`dpapi:`), а `secret.Open` поддерживает оба формата.
  - **Миграция и откат:** старый `config.json` с открытыми полями читается прозрачно (без перезаписи файла до первого сохранения) и автоматически шифруется при первом сохранении. При откате на версию `0.9.22` или ниже зашифрованные поля (`dpapi-lm:`) старой версией не распознаются: для VLESS проверка конфигурации выдаст ошибку валидации, а для SOCKS5/HTTP авторизация не пройдёт, при этом `config.json` на диске не удаляется и прокси молча не теряются; перед откатом рекомендуется сохранить исходные ссылки/пароли для повторного ввода.
- **Маскирование `/api/state`, показ секретов по запросу и проверка QR (`internal/gui`, `internal/gui/ui`):** `/api/state` отдаёт секретные поля прокси в маскированном виде (`"••••••••"`), а `POST /api/config` восстанавливает нетронутые сентинелы из текущей конфигурации (в том числе при переименовании прокси через `renamedProxies`). Просмотр и копирование реальных значений в диалоге прокси выполняются по явному нажатию через `POST /api/proxy/secret` (`Cache-Control: no-store`, событие `ui.secret.reveal` без значений). `config.Validate()` отвергает сохранение сентинела `"••••••••"`, а `/api/proxy/qr` всегда кодирует расшифрованные значения из конфигурации (покрыто тестами).
- **Усиление `allowLocalTests` / `test-api.json` (`internal/gui`, `tools/stress`):** файл автообнаружения перенесён в `%ProgramData%\Ashgate\test-api.json` с защищённым ACL только для `SYSTEM` и `Administrators` (не-админ процесс не может прочитать токен) и использует отдельный ограниченный `testToken`, с которым запрещены `/api/proxy/secret`, `/api/proxy/qr` и отключение Kill Switch через `/api/config`.
- **Параллельный DoH bootstrap и индикация деградации DNS Windows (`internal/bootstrap`, `internal/engine`, `internal/runtime`, `internal/gui`):** все DoH-резолверы опрашиваются параллельно с общим таймаутом 5 с — первый валидный ответ сразу отменяет остальные запросы, убирая 15-секундные задержки при блокировке части резолверов. Для `systemResolver: "tunnel"` добавлено отслеживание `SystemDNSHealth` и заметный баннер в UI при недоступности туннеля системного DNS (с кнопками перехода в «Прокси» или переключения DNS Windows на «Напрямую», без ослабления fail-closed для выбранных программ и Kill Switch).
- **Явная проверка ограничений `ashgate run` и `ashgate service` (`internal/runtime`, `internal/app`, `internal/service`):** добавлена проверка `CheckHeadlessSupport` — консольный и сервисный режимы честно отказывают в запуске при наличии подписок 3x-ui или включённого Kill Switch с понятным сообщением и пометкой в справке CLI и `README.md`; статические прокси без Kill Switch продолжают работать.
- **Раздел «Совместимость» в Настройках (`internal/process`, `internal/gui`, `internal/gui/ui`):** расширен детектор конфликтующих сетевых программ (`v2rayN`, `sing-box`, `AmneziaVPN`, `AdGuard`, `Clash`/`Mihomo`, `Hiddify`, `NekoRay`/`Throne`, `Proxifier`, `winws`/`GoodbyeDPI`/`Zapret`), добавлено обнаружение процессов/служб kernel-античитов (`Vanguard`, `Easy Anti-Cheat`, `BattlEye`) и проверка статуса HVCI (ошибки драйвера `1275`/`577`), выводится по запросу `GET /api/diagnostics/compat` в нейтральных формулировках.
- **Лицензии третьих сторон, инсталлятор и документация (`LICENSES/`, `THIRD_PARTY_NOTICES.md`, `installer.iss`, `scripts/package.*`, `README.md`, `tools/update.bat`):** в `Setup.exe` и `.zip` вложены полные тексты лицензий WinDivert (LGPL-3.0), Xray-core (MPL-2.0), WebView2Loader.dll (BSD-3-Clause), Inter и JetBrains Mono (SIL OFL 1.1); `AppPublisher` и `CompanyName` изменены с `jdmboy228` на `Ashgate`; `update.bat` перенесён в `tools/update.bat` как dev-скрипт; убрано устаревшее поле `ui.theme: "light"` из документации (при загрузке старых конфигов нормализуется в `"dark"`).

## 0.9.22

- **Ротация соединений XHTTP (`xmux`) и пер-профильный паддинг (`internal/vless`):** при сборке Xray-конфига для транспорта `xhttp` автоматически подставляются умные дефолты `xmux` (`maxConcurrency: "8-16"`, `hMaxReusableSecs: "300-600"`, `cMaxReuseTimes: "256-512"`, `hMaxRequestTimes: "400-800"`) и детерминированный пер-профильный диапазон `xPaddingBytes` строго внутри `[100, 1000]` (совместимый со стоковыми серверами Xray/3x-ui, уникальный между профилями и стабильный при смене IP). Пользовательские настройки в `extra` имеют приоритет, частичный `xmux` дополняется дефолтами; не-XHTTP транспорты (`tcp`/RAW+Vision/REALITY, `ws`, `grpc`, `httpupgrade`) не затрагиваются. Ротация проходит бесшовно (make-before-break внутри `XmuxManager`) без обрыва активных потоков и без ложного failover.
- **Безопасный allowlist `extra` и Desktop UI (`internal/vless`, `internal/gui`, `internal/gui/ui`):** усилена валидация разрешённых полей `extra` и `extra.xmux` (взаимоисключаемость `maxConnections` и `maxConcurrency`, границы диапазонов, проверка `xPaddingBytes >= 1`, `scMaxEachPostBytes >= 1`, `headers` без `Host`/CR/LF, `hKeepAlivePeriod`); серверный параметр `h2Params` явно отклоняется на клиенте с понятным пояснением. В диалоге VLESS-прокси добавлен сворачиваемый блок «Параметры XHTTP (extra)» (виден только для `xhttp`) со структурированными полями `xmux`/`xPaddingBytes` и синхронизированным редактором JSON, а изменения `extra` фиксируются в `config.diff` без раскрытия значений.
- **Наблюдаемость и стресс-тесты (`internal/logging`, `internal/vless`, `internal/gui`, `docs/logging.md`, `tools/stress`):** добавлено событие Schema v1 `DEBUG vless.xhttp.rotate` с разделением причин `reason="rotate"` (вывод старого сокета по лимиту) и `reason="scale"` (новый сокет по `maxConcurrency`), без IP, UUID и ключей; пробы failover (`vless.WithProbe`) исключены из учёта ротаций. `tools/stress` распознаёт и подсчитывает события `vless.xhttp.rotate` без ложных аномалий.

## 0.9.21

- **Бесшовный перезапуск мостов VLESS без окна простоя (`internal/vless`, `internal/dialer`, `internal/engine`, `internal/logging`, `docs/logging.md`):** `Manager.Sync` перезапускает мосты без конфликта фиксированного порта по схеме make-before-break (новый мост запускается до остановки старого, а таблица псевдонимов `superseded` мгновенно переводит новые вызовы `DialTCPContext`/`DialUDPContext` на новый адрес без ошибки `«VLESS: локальный мост не запущен»`). Для мостов с конфликтующим фиксированным `Inbound.Port` адрес сервера предварительно резолвится до остановки, а конкурентные подключения ждут завершения переключения на канале `swapping`. Добавлено событие `INFO vless.bridge.restart` с причиной и списком изменившихся несекретных полей; ошибки `ErrBridgeNotRunning` и закрытия соединений при плановой смене моста (`BridgeClosed`) больше не засчитываются в `e.relays.dead` и не вызывают ложный failover.
- **Кэш разрешённых RU-доменов с защитой общих CDN (`internal/engine`, `internal/logging`, `docs/logging.md`):** `noteDNSAnswer` заполняет ограниченный кэш `ruResolvedIPs` (до 2048 записей, TTL из DNS-ответа, но не более 15 минут) для RU-доменов, резолвящихся на IP вне RIPE RU CIDR (например, `wbbasket.net`). Если один и тот же IP в пределах TTL резолвился также для домена не из RU-списка (общий CDN), обход по кэшу для него не применяется и пишется событие `DEBUG routing.ru_ip_conflict`.

## 0.9.20

- **Защита UDP/TCP DNS:53 и усиление детектора утечек (`internal/engine`, `internal/logging`, `docs/logging.md`):** запросы DNS на порт 53 (UDP и TCP) от проксируемых приложений к российским резолверам (`rubypass.ContainsAddr` / `IsYandexDNSIP`) при включённой защите или `dns.mode=proxy` перенаправляются через туннель на зарубежный резолвер (`pickForeignDNS` с откатом к `1.1.1.1:53` / `8.8.8.8:53`) без утечки открытого DNS и без отправки запросов к RU IP через мост, с событием `INFO dns.redirected` (без доменных имён в журнале) и обновлением инвалидации UDP-потоков (`udpFlowMatchesLocked`). В `startTCP` и `startUDP` добавлена страхующая проверка фактического адреса назначения (`ru_ip_via_proxy`), а `routing.ru_via_proxy` и `routing.decision.summary` дополнены полями `proto` и `process_pid`.
- **Стресс-тестирование (`tools/stress`):** улучшен набор инструментов для нагрузочного и E2E-тестирования защиты от утечек RU-трафика (включая UDP/DNS).
- **API классификации РФ (`internal/gui`):** `GET /api/ru/classify` дополнен необязательными параметрами `?domain=` и `?ip=` (проверка российских доменов, диапазонов RU CIDR, исключений `ruBypassExclude` и адресов Яндекс DNS с сохранением совместимости по `?process=`).
- **Локальный тестовый API (`internal/config`, `internal/gui`, `internal/logging`, `docs/logging.md`):** добавлена опция «Разрешить локальные тесты» (`allowLocalTests`, по умолчанию выключена), управляющая жизненным циклом `%LOCALAPPDATA%\Ashgate\test-api.json` со строгим ACL только для текущего пользователя и событиями `test_api.enabled` / `test_api.disabled` без записи токена в журнал.

## 0.9.19

Защита IP зарубежного моста от утечки российского трафика: российские адреса и домены идут напрямую, их попадание в прокси видно в журнале и интерфейсе.

- **Встроенная база российских адресов и доменов (`internal/rubypass`):** офлайн-подсистема сопоставления без внешних GeoIP-баз — сжатые диапазоны RU IPv4/IPv6 из RIPE NCC (`ru_v4.bin`, `ru_v6.bin`, генератор `gen/`), нередактируемый пресет российских доменов (зоны `.ru`, `.рф`, `.su` и CDN/сервисы на других зонах), а также списки российских издателей (`IsRussianPublisher`), российских приложений (`IsRussianApp`) и распознавание браузеров и WebView2 для наследования прокси.
- **Настройки защиты (`internal/config`):** `ruProtection` включает обход туннеля для российских IP и доменов (отсутствие поля — включено), `ruProtectPublished` распространяет защиту на опубликованный порт SOCKS5/HTTP, `ruBypassExclude` задаёт исключения (домены, IP, CIDR), которые остаются на прокси; `EffectiveBypassDomains` объединяет встроенный пресет, пользовательские `DirectDomains` и исключения, а изменения этих полей попадают в `config.diff`.
- **Маршрутизация российского трафика (`internal/engine`):** решение `engine.decide` отправляет российские IP и домены напрямую, а исключения, отвеченные DNS A/AAAA для доменов из `ruBypassExclude`, наоборот удерживает на прокси; системный зашифрованный DNS Яндекса (`IsYandexDNSIP`) при включённой защите блокируется, чтобы Windows переключился на DNS:53 через туннель; счётчики `RUStats` (защищено, ушло через прокси по процессам и прокси, последняя утечка) отдаются в состояние сессии и дополняются трафиком опубликованного порта.
- **Наблюдаемость (`internal/logging`, `internal/logbuf`, `docs/logging.md`):** новые стабильные события `routing.ru_via_proxy` (WARN, вероятная утечка) и `routing.ru_bypassed` (DEBUG), `routing.rule.child_download_skip`; в журнал подключений добавлены поля `domain`, `ruViaProxy`, `ruBypassed`, а спецификация событий дополнена строками каталога.
- **Мост VLESS и опубликованные слушатели (`internal/vless`, `internal/runtime`):** `Route.RUProtection`/`ProtectPublished` и списки `ExcludeDomains`/`ExcludeIPs` добавляют правило `direct` для российских диапазонов и принудительный прокси для исключений; `WireVLESSWithObserver` и `RUTrafficEvent` передают наблюдения в движок без двойного учёта уже записанных соединений (`ShouldForwardRUTraffic`), а `Session.RUStats` и `RecordExternalRUTraffic` сводят статистику.
- **Стоп-лист российских издателей и защита от наследования прокси (`internal/engine`, `internal/rules`):** `autoMatcher` не предлагает проксировать программы российских издателей, а процесс, запущенный из «Загрузок» или `Temp`, больше не наследует прокси-правило браузера-родителя (`Decision.SkippedDownloadChild`, событие `routing.rule.child_download_skip`).
- **Интерфейс (`internal/gui`, `internal/gui/ui`):** состояние содержит `ruStats` и `ruPreset` (число доменов и диапазонов), эндпоинт `GET /api/ru/classify` размечает процесс как российское приложение, WebView2 или браузер; в UI появились счётчики, предупреждения об утечках с ограничением частоты и фильтр «РФ через мост».

## 0.9.18

Быстрый Kill Switch на прямом Windows Filtering Platform (WFP), watchdog для сторожевого процесса и проверка службы BFE.

- **Прямой WFP вместо `netsh` (`internal/killswitch`):** `Firewall` переведён на `fwpuclnt.dll` (`FwpmEngineOpen0` + единая транзакция `FwpmTransactionBegin0`/`FwpmFilterAdd0`/`FwpmTransactionCommit0`) для всех путей блокировки (`killswitch-guard`, `blockFast`, `blockNow`, старт, `syncKill`, `cmdCleanup`). Для каждой программы ставятся 4 персистентных фильтра (`ALE_AUTH_CONNECT_V4/V6`, `ALE_AUTH_RECV_ACCEPT_V4/V6`, с исключением loopback) с флагами `FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT` и максимальным весом (`^uint64(0)`) в собственном sublayer максимального веса (`0xFFFF`). Время срабатывания сократилось с ~2,8 с до десятков миллисекунд; блокировка переживает перезагрузку и не может быть перебита разрешающими правилами сторонних фаерволов/антивирусов.
- **Точный замер `apply_ms` в `killswitch-guard` (`internal/killswitch`):** `apply_ms` в `killswitch.guard.triggered` теперь измеряет строго время применения WFP-блокировки (окно утечки), а выгрузка WinDivert логируется отдельно в `driver_stop_ms`.
- **Перезапуск убитого сторожевого процесса (`internal/killswitch`, `internal/gui`, `internal/logging`):** `StartGuardWatch` отслеживает неожиданное завершение `killswitch-guard`; при убийстве сторожа во время активного перехвата главный процесс пишет `WARN` `killswitch.guard.died` и перезапускает его с экспоненциальной задержкой и ограничением числа перезапусков в окне.
- **Мониторинг службы `BFE` (`internal/killswitch`, `internal/gui`):** `CheckFirewallStatus` проверяет службу `BFE` (Base Filtering Engine) с минимальными правами SCM (`SC_MANAGER_CONNECT` + `SERVICE_QUERY_STATUS`). Предупреждение показывается только при остановленной `BFE`; выключенный Брандмауэр Windows (`MpsSvc` или профили) больше не считается проблемой и выводится как серая информационная заметка.
- **Миграция со старых правил и аварийный `cleanup` (`internal/killswitch`, `internal/app`, `README.md`):** старые правила Брандмауэра Windows `"Ashgate kill switch"` (от версий ≤ 0.9.17) проверяются по реестру за `< 1` мс без запуска `netsh` и удаляются при первом же `Block()`, `Unblock()` или `cleanup`, исключая двойную блокировку после обновления. `ashgate.exe cleanup` удаляет все WFP-фильтры, sublayer, provider и legacy-правила даже при отсутствии `config.json` и `killswitch.json`.
- **Тесты (`internal/killswitch`, `internal/gui`, `e2e`):** юнит-тесты переведены на инжектируемый интерфейс `Backend` (не трогают реальный WFP/брандмауэр), добавлены тесты ABI-разметки WFP-структур, watchdog-перезапуска и `Cleanup` без файлов; E2E `KillSwitchKillMainPID` проверяет ≥ 23 целей, падает при `apply_ms > 200` мс и подтверждает полное снятие WFP-фильтров после перезапуска.

## 0.9.17

Усиление Kill Switch в режиме fail-closed, мониторинг состояния Брандмауэра Windows и устранение слепых зон логирования.

- **Fail-closed при остановке перехвата (`internal/gui`):** `syncKill()` возвращает ошибку; при сбое `fw.Block` сторожевой процесс `killswitch-guard` больше не останавливается, а интерактивный `stop()` (`POST /api/stop`) отказывается выключать WinDivert и показывает ошибку в интерфейсе, не допуская прямого выхода проксируемых приложений в сеть. При закрытии окна и `WM_ENDSESSION` (`c.closed`) перехват завершается без зависания, но guard при ошибке `fw.Block` остаётся активным для последней попытки блокировки.
- **Закрыта гонка `blockNow` / тиковый `syncKill` (`internal/gui`, `internal/runtime`):** медленный скан процессов и установленных приложений вынесен из-под `ksMu`, поэтому при падении сессии `blockNow()` выставляет правила немедленно; непосредственно перед `fw.Unblock()` повторно проверяется активность той же сессии (`Running && !stopping && !closed && !Failed()`), исключая снятие блокировки после сбоя или остановки.
- **Событийное обновление целей Kill Switch и раскрытие glob-масок (`internal/engine`, `internal/runtime`, `internal/gui`):** при первом совпадении процесса с `Action=proxy` и `KillSwitch=true` (включая `child_inherit`, `companion`, `auto_match` и версионные пути) движок уведомляет контроллер, и `killswitch-targets.json` обновляется с debounce 1,5 с без ожидания 15-секундного тика и без скана `InstalledApps`; `killTargets` и быстрая блокировка раскрывают на диске маски вида `…\Discord\app-*\Discord.exe` через `filepath.Glob` даже для незапущенных приложений и учитывают `AutoMatches()`.
- **Мониторинг состояния Брандмауэра Windows (`internal/killswitch`, `internal/gui`, `internal/logging`):** локаль-независимая проверка службы `MpsSvc` (SCM) и профилей `Domain`/`Private`/`Public` (реестр с приоритетом GPO) при старте и на тиках `ksLoop`; при выключенном брандмауэре при активном kill switch пишется `WARN` `killswitch.firewall.disabled` (с ограничением частоты) и показывается заметное предупреждение в баннере UI.
- **Безопасное обновление и очистка (`update.bat`, `internal/app`):** `update.bat` при принудительном завершении убивает только PID главного процесса `ashgate.exe`, оставляя `killswitch-guard` в живых и давая ему до 10 с на блокировку сети и остановку драйвера; `ashgate cleanup` больше не снимает правила kill switch, если окно не удалось корректно закрыть.
- **Переживание перезагрузки и `WM_ENDSESSION` (`internal/killswitch`, `internal/gui`):** при завершении сеанса Windows (`shutdownWithin`) применяется быстрая блокировка `blockFast()` без скана `InstalledApps` (в том числе при занятом `startMu`), а `Firewall.Block` один раз после старта проверяет фактическое наличие правил `"Ashgate kill switch"` в брандмауэре и пересоздаёт их при рассинхронизации с `killswitch.json`.
- **Устранение слепых зон логирования (`internal/killswitch`, `internal/diag`, `internal/gui`, `internal/logging`):** `killswitch-guard` лениво инициализирует логгер при аварийном срабатывании (не держа открытые файлы логов при живом родителе) и пишет `WARN` `killswitch.guard.triggered` (`parent_pid`, `targets_count`, `apply_ms`, `result`, `err`); в `diag/summary.go` таблица failover читает ключ `to_server`; в `failover.reconnect.attempt` вместо захардкоженного `"connection refused"` пишется фактическая причина неудачи проверки.

## 0.9.16

Приватность адресов в журнале, корректное завершение сеанса Windows и меньше шума в диагностике.

- **Приватность URL подписки и идемпотентная маскировка (`internal/logging/sanitize.go`):** `MaskServerAddr` для строки вида `scheme://…` сохраняет схему и маскирует только authority, отбрасывает userinfo (логин и пароль), а непустые path, query и fragment сворачивает в `/…`, потому что путь подписки содержит токен; для URL, который `url.Parse` отвергает или у которого нет хоста, но есть путь или query, остаётся только `scheme://…`, и строка не пишется дословно. Повторная маскировка уже замаскированного IPv4, IPv6, домена или URL ничего не меняет, поэтому поля `server` в журнале маскируются ровно один раз.
- **Корректный `rule_key` без правила (`internal/rules`, `internal/engine`):** добавлен `rules.NoRule` с `RuleIndex = -1` для трафика, который не покрыт ни одним правилом (системный DNS, собственный трафик Ashgate, multicast и пропущенные адреса). Такое решение больше не попадает в статистику первого правила, а `routing.decision` и `routing.decision.summary` пишут пустой `rule_key`, а не ключ чужого правила.
- **Завершение сеанса Windows (`internal/app`, `internal/gui`):** по `WM_QUERYENDSESSION`/`WM_ENDSESSION` синхронно выполняется тот же путь остановки, что у пункта «Выход»: перехват снимается с сохранённым блокирующим Kill switch, пишется `ui.window.close` с `reason=session_end`, затем `app.stop` с `reason=session_end` и `uptime_ms`, после чего журнал сбрасывается на диск до возврата из обработчика. Ожидания ограничены общим бюджетом, чтобы Windows не убила процесс раньше записи. Файл-маркер `run-<mode>.marker` рядом с журналами хранит PID и время создания процесса, поэтому переиспользованный другим процессом PID больше не считается живым предыдущим запуском; маркер удаляется при штатном выходе, а если предыдущий запуск его оставил, `app.start` пишет `prev_run_unclean=true`; `ashgate run` теперь ловит `SIGTERM`.
- **Меньше шума в диагностике (`internal/logging`, `internal/gui`, `internal/diag`, `internal/engine`):** порог горутин в `perf.anomaly` считается как `base + perConn × (active_tcp + active_udp)`, порог скачка горутин (`goroutine_jump`) увеличивается на `perConn ×` прирост соединений, поэтому новые соединения не дают ложного скачка, WARN по горутинам пишется не чаще раза в 10 минут на эпизод, а в `perf.snapshot` добавлено число дескрипторов `handles` (Windows); `failover.check` после `failover.suspect` пишется на `INFO` с `trigger=suspect`, а плановая проверка — на `DEBUG` с `trigger=ready`; `process.unknown.drop` с числом пакетов меньше пяти за 10-секундное окно стал `INFO` (пять и больше — по-прежнему `WARN`); `routing.config.apply` пишется только при фактическом изменении конфигурации; `diag.export.start/end` и `ui.button.click` экспорта пишутся по одному разу; `ui.toggle.change` передаёт поле `toggle` вместо `key`; `config.diff` не показывает ложного изменения `dns.systemResolver` между пустым значением и `tunnel`, которые означают один режим.
- **Сводка экспорта (`internal/diag`):** в таблице failover появилась колонка `Suspects`, а `tunnel.disconnect` исключён из «Slowest operations», так как его `duration_ms` — время жизни соединения, а не длительность операции.
- **Структурная проверка маски и безопасное завершение (`internal/logging`, `internal/gui`):** `MaskServerAddr` считает адрес уже замаскированным только если он совпадает с формой собственной маски (IPv4 `a.b.*.*`, IPv6 `a:b:*:*`, домен `x***`), поэтому crafted-host вроде `203.0.113.5*:443` или `http://203.0.113.5*/…` больше не проносит реальный IP в журнал, а маскируется заново; `syncKill` при `closed` контроллера больше не снимает блокировку Kill switch, даже если сессия ещё числится `Running`, то есть `start()`, проскочивший проверку `closed`, не откроет прямой доступ.

## 0.9.15

Исправление сводок `routing.decision.summary`, маскировка `dest` при экспорте ZIP, оптимизация буферов и профилирование кучи по запросу.

- **Читаемые сводки `routing.decision.summary` (`internal/engine`):** убрано поле `key`, попадавшее под правило санитайзера `"[REDACTED]"`; вместо него сводка выводит отдельные структурированные поля `process`, `process_pid`, `rule`, `action`, `proxy` и последний `dest` (публичные адреса назначения в живых логах `routing.decision`, `routing.decision.summary` и `dns.*` остаются не маскированными для отладки, а `MaskServerAddr` применяется к адресам прокси/VLESS-серверов).
- **Маскировка `dest` при экспорте в ZIP (`internal/diag`, `internal/app`):** `ashgate logs export` и UI-экспорт по умолчанию маскируют поле `dest` в `.jsonl` и `.jsonl.gz` внутри диагностического архива через `MaskServerAddr` (loopback и RFC1918 остаются читаемыми); в CLI добавлен флаг `-redact-dest=true|false`.
- **Оптимизация памяти без потери скорости (`internal/vless`, `internal/runtime`, `internal/app`):** буфер Xray `policy.levels["0"].bufferSize` оставлен по умолчанию (512 КиБ на сторону: снижение до 128 КиБ дало −7…−9% скорости в CI, а 256 КиБ её не вернули, поэтому скорость важнее нескольких МиБ), очереди `udpQueue`/`udpSendQueue` снижены с 256 до 128, окна `pkts`/`recycle` в WinDivert оставлены 16/18 (уменьшение до 8/10 дополнительно тормозило загрузку), а экономия памяти сделана на сбросе разросшихся буферов (`cap > 512 КиБ`) в `consume` и `capture.flush()` вместо их закрепления в recycle-слотах; в `app.Main()` добавлен мягкий лимит `debug.SetMemoryLimit(512 MiB)` (не переопределяет пользовательский `GOMEMLIMIT`).
- **Профиль кучи по запросу (`internal/gui`, `docs/logging.md`):** при `ASHGATE_PPROF=1` доступен защищённый токеном `X-Ashgate-Token` эндпоинт `GET /api/debug/pprof/heap` (с параметрами `?gc=1` и `?debug=0|1|2`, реализован поверх `runtime/pprof` без глобальной регистрации `net/http/pprof`).

## 0.9.14

Структурированная система диагностического логирования (JSON Lines, Schema v1), экспорт ZIP с `summary.md` и CLI-поиск.

- **Ядро логирования (`internal/logging`, поверх `log/slog`):** единая схема Schema v1 (`ts` UTC + `ts_local` со смещением, `level`, `event`, `component`, `msg`, `run_id`, `op_id`, `conn_id`, `parent_id`, `pid`, `goroutine`, `source`, `duration_ms`, `result`, `err`, `err_type`, `err_code`, `err_chain`, `stack`), каталог из 93 стабильных `event`-кодов (`internal/logging/events.go`), асинхронная запись без блокировки потоков туннеля и без потери `ERROR` (со счётчиком пропусков `log.buffer.dropped`), ротация 10×10 МБ с gzip-сжатием, отдельный `errors.jsonl` (WARN+) и синхронные `crash-*.jsonl`. Хранилище: `%LOCALAPPDATA%\Ashgate\logs` для GUI/пользователя и `%ProgramData%\Ashgate\logs` для службы Windows (`LocalSystem`).
- **Единая маскировка секретов (`internal/logging/sanitize.go`):** автоматическая очистка паролей, UUID, `pbk`/`sid`/`spx`/`pcs`, ссылок `vless://`/прокси, URL подписок, DPAPI `sealed`, заголовков и runtime-токенов (`X-Ashgate-Token`) во всех записях лога и конфигах (`SanitizeConfigJSON`), частичная маскировка адресов серверов, ноль содержимого трафика в логах. Покрыто юнит-тестами, включая проверку экспортированного ZIP на отсутствие любых утечек.
- **Сквозное покрытие подсистем:** маршрутизация и процессы с rate-limiting/агрегацией без регрессии аллокаций в горячем пути (`process.discover`, `routing.decision` + `routing.decision.summary`, `MatchAuto`, дочерние процессы, компаньоны), туннели TCP/UDP с `conn_id`, мосты VLESS, failover и подписки 3x-ui, периодическая статистика трафика, DNS/DoH bootstrap, монитор смены адаптеров и маршрутов Windows (`internal/netmon`), сон и пробуждение (`WM_POWERBROADCAST`), WinDivert/WinAPI с числовым `err_code`, `recover()` во всех горутинах, watchdog зависаний и периодические снимки производительности (60 с + аномалии).
- **UI-мост и настройки без перезапуска:** `logbridge.js` отправляет события интерфейса (`ui.*`) в Go-логгер (`POST /api/log/ui`) и прокидывает `X-Ashgate-Op-ID` во все запросы API; добавлены живое переключение уровня (`DEBUG`/`INFO`/`WARN`/`ERROR` и per-component, env `ASHGATE_LOG_LEVEL` / `ASHGATE_LOG_COMPONENTS`, `POST /api/log/level`) и кнопка «Экспорт логов» в Настройках и «Подключениях».
- **Диагностический пакет, CLI-поиск и документация (`internal/diag`, `docs/logging.md`):** `ashgate logs export` и UI-экспорт собирают ZIP (`summary.md`, `system.json`, `config.redacted.json`, логи и crash-файлы); `ashgate logs query` фильтрует логи и восстанавливает полную цепочку событий по одному ID (`--chain <op_id|conn_id>`). Спецификация Schema v1 (общий стандарт для Desktop и Android) и пошаговый рецепт отладки описаны в `docs/logging.md`.

## 0.9.13

Улучшения вкладки «Приложения», компактное дерево процессов, портальные меню и новый значок Ashgate.

- **Быстрая и плавная 3-уровневая сортировка правил:** инкрементальный кэш PID в `process.Snapshotter` ускорил обнаружение запуска/выхода программ (`aliveEvery` снижен с 3 с до 600 мс, поллинг вкладки — до 500 мс) без лишней нагрузки на CPU. Список правил обновляется через DOM-reconcile по стабильному ключу с плавной FLIP-анимацией и 2,5-секундным гистерезисом на кратковременные паузы трафика (при закрытии процесса карточка уходит вниз мгновенно). Внутри «Активных правил» действует строгий порядок: (1) активный трафик → (2) запущенные в фоне/трее со статусом «Ждёт входящий трафик» (для одиночных правил и групп) → (3) «Не запущено».
- **Удаление приоритетности правил приложений:** убраны перетаскивание карточек/групп, пункты «Выше»/«Ниже» и упоминания ручного порядка; в `internal/rules` выбор правила стал полностью детерминированным по специфичности совпадения (точный путь > маска пути > имя exe > маска имени > компаньон > ближайший предок > самая глубокая папка установки) с каноническим тай-брейком.
- **Портальные выпадающие меню:** меню правил (`...`), групп и выбора маршрута рендерятся в `#ap-portal` поверх всех карточек с `position: fixed`, непрозрачным фоном `var(--flyout)`, автопереворотом вверх и без мигания на тиках телеметрии.
- **Компактное дерево дочерних процессов:** бэкенд передаёт реальную иерархию (`pid`, `ppid`, `parentPid`, `parentKey`, `count`), а интерфейс строит плотное дерево (24 px строки) с чёткими 1 px CSS-коннекторами ветвей, акцентом на процессах с активным трафиком и сворачиванием спящих служебных оболочек (`cmd.exe`, `conhost.exe`, `powershell.exe` и т.п.) в одну раскрываемую строку.
- **Новый значок Ashgate («Ember Gate»):** оптически отцентрированный (32, 32) и чистый на всех размерах от 16×16 до 256×256, синхронно обновлённый в `logo.svg`, `favicon.png`, `logo.go`, `winres/icon.png`, мультиразмерном `winres/ashgate.ico` (9 размеров с PNG для 256×256) и Windows-ресурсах exe/установщика.

## 0.9.12

Универсальные правила приложений: версионные пути, процессы из папки установки и связанные компаньоны.

- **Версионные папки (Squirrel/Electron).** Путь, выбранный в поиске, списке окон или через «Обзор…», автоматически обобщается в маску (`…\Discord\app-*\Discord.exe`), рядом есть ссылка «использовать точный путь». Версионным считается только сегмент `app-` с цифрой; остальной путь сохраняется как есть. Для уже сохранённых правил в строке появляется бейдж «версия», а в меню «Ещё» — «Обобщить путь для обновлений»: конфиг без нажатия не меняется.
- **Процессы из папки установки.** Если у процесса нет предка с правилом, он наследует правило, чей exe лежит в том же каталоге установки (включая подкаталоги), или правило, у которого такой каталог указан у компаньона: так `Ld9BoxHeadless.exe`, запущенный службой `Ld9BoxSVC.exe`, идёт по правилу `dnplayer.exe`. Захардкоженный список семейств эмуляторов (LDPlayer, BlueStacks, Nox, MEmu) удалён; разбор значимых слов пути (`rules.PathTokens`) остался только для подбора подсказок, а не для маршрутизации. Общие каталоги (`Program Files`, `Windows\System32`, `AppData\Local`, «Загрузки», «Рабочий стол», «Документы») и системные процессы (`svchost.exe`, `services.exe`) правило по каталогу не получают. Управляет этим существующий тумблер «Проксировать дочерние процессы».
- **Связанные процессы-компаньоны.** У правила появилось поле `companions` — имена, пути или маски (`"companions": ["Ld9BoxHeadless.exe"]`), которые идут тем же правилом, даже если у процесса нет предка в дереве и он лежит вне папки установки. Вид совпадения (`exact`, `companion`, `child`, `folder`) виден в решении и в журнале, а статистика правила делится по процессам (`RuleStat.Procs`). Кандидатов предлагает панель «Приложения» — по издателю, общим словам пути, командной строке, недавнему прямому трафику и времени запуска; системные процессы не предлагаются.
- **Авто-группа и подсказки.** Под строкой `.exe` в «Приложениях» показывается свёрнутая группа подпроцессов — компаньоны, дети и процессы из папки установки — с их потоками и трафиком. Если включённое `proxy`-правило работает, но трафика нет дольше 10 секунд, рядом появляется подсказка о подходящем процессе без правила; иначе ставится пометка «тихое».
- **Радар DIRECT-трафика и «Без правила».** `engine` запоминает до 256 программ, чей трафик ушёл напрямую без правила, считает их новые соединения, байты и адреса назначения и ведёт ограниченную ленту событий; программа забывается через 5 минут простоя и сразу после привязки к правилу. Радар показывает такой трафик, а фильтр «Без правила» в «Подключениях» выводит эти соединения и привязывает процесс к правилу в один клик.

## 0.9.10

- **QR-коды прокси-профилей:** добавлен офлайн-показ QR-кода для VLESS, SOCKS5, HTTP и подписок 3x-ui (с переключателем «Подписка / Активный сервер») для быстрого переноса профилей на Ashgate для Android. Генерация выполняется на Go-бэкенде (`POST /api/proxy/qr` под защитой токена и Origin, без раскрытия секретов в `/api/state` и логах) в виде SVG с коррекцией ошибок M (≤ 400 байт) / L (> 400 байт), синтезом актуальной ссылки при ручном редактировании полей VLESS и предупреждением для VLESS без XHTTP+Reality/TLS или `http://`-подписок.
- **Исправления по итогам аудита:** в `go-webview2` исправлены передача `&token` → `token` в `AddAcceleratorKeyPressed`/`AddNavigationCompleted` и возврат `E_NOINTERFACE` в `QueryInterface`; в `engine/tcp.go` закрыт `upstream` при `RST`/ошибке записи от приложения; в `vless/inproc.go` добавлена проверка `passed(c.wdl)` в `interruptWriteLocked`; в `process/resolver` исправлены очистка IPv4-записей для dual-stack `[::]:port` и проверка жизни защищённых процессов без `SYNCHRONIZE`; `update.Check` переведён на выделенный `http.Client` с `bootstrap.Dial` и проверкой хоста `github.com`; `ashgate cleanup` удаляет службу через `service.RemoveLegacy()`; в UI `deleteProxy` удаляет по имени и откатывается через `refresh()`, а `appsSubmit` и `proxyDialog`→QR защищены от устаревших индексов и потери черновика.

## 0.9.9

- **VLESS XHTTP `extra`:** в белом списке `sanitizeExtra` разрешён ключ `mode` (с валидацией по допустимым режимам XHTTP: `auto`, `packet-up`, `stream-up`, `stream-one`, а также пустое значение/`null`), который 3x-ui включает в `?extra={...}`.

## 0.9.8

Исправление всех оставшихся Medium и Low замечаний аудита:

- **Сетевое ядро и WinDivert:** таблицы TCP NAT переведены на ключ `(Src, Dst)`, добавлены IPv6 DoH AdGuard/Яндекс и DoQ (UDP/853), `ForgetUDPPort` переводит закрытые потоки в `draining`, `DialUDP` ограничен таймаутом 10 с, добавлена поддержка IPv4 LSO (`total == 0`) и проверка `udpLen`, исправлен `uint8`-overflow в `ipv6Proto` и `runtime.KeepAlive` во всех обёртках WinDivert, при остановке сначала вызывается `ShutdownRecv`, сняты блокировки на горячем пути (`prune`, `reset`, zero-alloc `endpointAt`, пул буферов `netBatch`), в `Resolver` добавлены IP-версия в `wildKey`, проверка времени старта PID при переиспользовании, `r.release()` при превышении `maxImages` и прямой разбор кода возврата `readTable`, в `rules` исправлены UTF-8 `?`, наследование системных процессов и голый `svchost`.
- **Прокси, failover и подписки:** в `bootstrap` сериализована запись `dnscache.json`, IPv4 приоритетнее IPv6 и возвращается копия среза; в `httpproxy` проверяется `\r\n\r\n`; в `socks5` отклоняется `bnd.Port == 0`, отменяется `Assoc.Recv` и валидируется `EncodeUDP`; в `vless/inproc` синхронизирован таймер записи и учтён сброс рукопожатия в `gatedConn`; в `gui/subs` отключены висящие keep-alive транспорты, проброшен контекст `shutdown()`, `hasRoute` использует разрешённый IP/fallback и оптимизирован `ruleBytes`; исправлены `vless/explain`, `rulestats`, порт `:0` в `ParseLink` и UTF-8 BOM в подписках.
- **Безопасность, Windows-слой и `go-webview2`:** `ownerReadACE()` больше не наследует чтение на `config.json` и `subscription.sealed` (оставляя доступ только к листингу папки и `ashgate.log*`); `atomicfile.Write` использует `os.CreateTemp`, `f.Sync()` и retry переименования; валидируется `Log.File` (и защищён от смены через `/api/config`) и `DNS.Servers` в режиме `original`; `autostart` декодирует CP866 и проверяет `Enabled()`; `killswitch` нормализует слеши и не теряет правила при ошибке `netsh`; `ksLoop` корректно завершается по `c.done`, `hostQuit` работает при открытом модальном диалоге `Browse`, системные пути резолвятся через Win32 API; в `go-webview2` исправлены проверки COM `HRESULT` (`int32(hr) < 0`) и убраны падения `log.Fatal`.
- **Интерфейс WebView2 и инфраструктура:** инкрементальное обновление строк таблицы журнала без перестройки `<table>`, кэш иконок в памяти через `fetch` + `X-Ashgate-Token` (без `?t=` в URL), проверки границ в `apps.js`, исправления `commitProxy`, запрет смены типа существующего прокси на подписку, исправлен `inactiveCount`, inline-ошибки, a11y/`Escape`, чистка мёртвого CSS/JS и единый `plural()`; усилены `update.bat`, `package.ps1`, проверка версий в `windows-e2e.yml`, `e2e/harness/app.go`, `e2e/report/report.py` и `testkit/socks.go`.

## 0.9.7

Усиление безопасности и устранение утечек (повторный аудит):

- **VLESS XHTTP `extra`:** добавлен строгий белый список параметров `sanitizeExtra` (с лимитом размера 4 КиБ и проверкой диапазонов, а также безопасным пропуском `"downloadSettings": null`/`"extra": null` из 3x-ui); запрещены `downloadSettings`, вложенный `extra`, `sessionIDTable`/`sessionIDLength` (исключены запись/чтение файлов от администратора, утечка NTLM, panic и CPU/OOM DoS).
- **TCP `splice` и `ObserveFlow`:** `splice` сразу закрывает сторону приложения при ошибке апстрима и завершает зависшие в `CLOSE_WAIT` сокеты после чистого `EOF` по таймауту простоя `appCloseGrace` (30 с), устраняя утечку `LISTEN`-сокетов `OSAllocator`, горутин и буферов 64 КиБ; события `LayerFlow` выделены в `ObserveFlow`, чтобы задержанный `ESTABLISHED` не перекрывал переиспользованные порты и не воскрешал закрытые сокеты.
- **Запуск перехвата и Kill Switch:** `controller.start()` теперь синхронизирует `c.bridgeSt` и применяет актуальный конфиг под `c.applyMu` *до* публикации `c.sess` и снятия правил Kill Switch; при ошибке применения сессия останавливается без снятия блокировки.
- **Защита Windows-слоя от EoP, TOCTOU и OOM:**
  - `RemoveWebViewData()` и создание каталога WebView2 переведены на `os.OpenRoot` от корня тома (`OBJ_DONT_REPARSE` на каждом сегменте без junction TOCTOU).
  - `secureDir()` переведён на похендловую защиту (`FILE_FLAG_OPEN_REPARSE_POINT` + `SetSecurityInfo` с `SeTakeOwnershipPrivilege` и явным защищённым DACL для папки и файлов), а `config.Save()` — на `atomicfile.Write`.
  - При запуске от администратора WebView2 Runtime резолвится строго из `HKLM` (все 4 канала, путь под `Program Files`) с отказом при подмене политик в `HKCU\Software\Policies\Microsoft\Edge\WebView2` и добавлен `runtime.KeepAlive` в `webviewloader`.
  - `windowPIDs()` переведён на `InternalGetWindowText` с фиксированным буфером `[256]uint16` (устранены OOM и зависание по `WM_GETTEXTLENGTH`).
  - `gui/server.go:iconPath` и `process.ExeIconPNG` принимают только локальные `.exe` пути (`process.IsLocalExePath`), а fallback-иконка запрашивается через `SHGFI_USEFILEATTRIBUTES` без обращения к файлам/UNC.

## 0.9.6

- **Исправление запуска WebView2:** каталог профиля WebView2 возвращён в `%LocalAppData%\Ashgate\WebView2` (получается через `FOLDERID_LocalAppData` вместо переменной среды `LOCALAPPDATA`, с проверкой отсутствия NTFS junction при запуске и в `RemoveWebViewData`), поскольку Microsoft Edge WebView2 деэлевирует дочерние процессы и не может писать в admin-only `%ProgramData%\Ashgate\WebView2`. При удалении (`ashgate cleanup`) также очищается оставшийся от `0.9.5` каталог `%ProgramData%\Ashgate\WebView2`.

## 0.9.5

Безопасность привилегированного процесса, надёжность failover, VLESS и Kill Switch:

- **Безопасность WebView2 и DLL:** `WebView2Loader.dll` теперь загружается исключительно из встроенной копии в памяти (исключён DLL-hijacking через `PATH`/CWD), на старте вызывается `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`, перед созданием WebView2 очищаются переменные среды `WEBVIEW2_*`, а профиль WebView2 при запуске от администратора перенесён в защищённый каталог `%ProgramData%\Ashgate\WebView2` с проверкой отсутствия NTFS junction в `RemoveWebViewData`.
- **Защита ACL, IPC и локальных путей:** `secureDir`/`ProtectedDir` теперь создают каталог до назначения прав, используют `FOLDERID_ProgramData`, отклоняют NTFS junction (`FILE_ATTRIBUTE_REPARSE_POINT`), выставляют владельца `O:BA` + защищённый DACL и не кешируют неудачные попытки; событие `Global\AshgateQuit` отклоняет сквоттинг (`ERROR_ALREADY_EXISTS`) и дожидается выхода горутин `watchEvent` перед `CloseHandle`; `InstalledApps` принимает только локальные пути дисков (`[A-Z]:\...\.exe`) без UNC-запросов.
- **Исправления Win32/COM:** добавлен `runtime.KeepAlive` для аргументов блокирующего `GetOpenFileNameW`, исправлен GUID `IID_ICoreWebView2Settings4` (`{cb56846c-4168-4d53-b04f-03b6d6796ff2}`) и добавлен `Release()` объекта настроек WebView2.
- **Failover и подписки:** устранён deadlock failover при отказах сервера (`failover.Failed`) из-за повторного срабатывания `g.alive()` по старому `RelayHealth.LastGood`; добавлены поколения `gen`/`applyGen` в `subGroup` (игнорирование устаревших проверок/проб), фиксация состояния `subApply` только после успешного `config.Save` и сериализация `applySubs`/`replaceLocked` через `applyMu`.
- **VLESS, движок и Kill Switch:** `vless.Manager.Sync` закрывает удалённые и изменённые мосты до запуска новых (исправлены конфликты фиксированных `SOCKSPort` при переименовании/обмене) и дедуплицирует имена, `Close()` отменяет контекст до захвата мьютекса, `waitPort` реагирует на отмену контекста; `process.Resolver` проверяет свежесть таблицы IP Helper и очищает её по `closeGrace`; `Session.Apply` сериализован и фиксирует порты релея, а `Engine.RefreshBypass` сохраняет прежние IP при временной ошибке DoH; Kill Switch не снимает правила при ошибке сохранения/сторожа и не очищает активную блокировку в `blockNow` при раннем сбое сессии.

## 0.9.4

Надёжность остановки, защита от утечек UDP/DNS и Kill Switch:

- Безопасное закрытие дескриптора WinDivert и отмена фоновых горутин (`readUDP`, DNS-over-TCP, TCP-релеи) при остановке сессии без use-after-close.
- Подписка `LayerFlow` на `DELETED` и очистка устаревших записей `r.exact` при закрытии и повторном открытии wildcard-сокетов: закрыта утечка UDP/DNS при переиспользовании портов и неограниченный рост таблицы.
- Kill Switch удаляет «осиротевшие» правила файрвола даже при пустом `killswitch.json`, не теряет состояние при реальных ошибках `netsh` и корректно декодирует вывод `netsh` в OEM-кодировке (CP866).
- `killswitch-guard` получает событие остановки через наследование дескриптора (`-handle`), что устраняет гонку при раннем аварийном выходе родительского процесса.
- Сериализация `start()`, `stop()` и `shutdown()` в GUI-контроллере: выход из приложения во время запуска перехвата больше не оставляет активную сессию и не снимает Kill Switch.
- `Engine.Apply` немедленно закрывает устаревшие и сбойные UDP/DNS-потоки при смене правил, прокси, DNS-серверов или failover.

Переключение серверов подписки (XHTTP основной, RAW запасной) переделано.

- Сбой сервера виден за секунды: признак — трафик программ, оставшийся без
  ответа (соединение отправило данные и 2 с ничего не получает; соединение
  закрылось без ответа; данные, включая UDP, уходят, и ничего не приходит).
  Одна проверка через туннель с ожиданием 3,5 с подтверждает сбой, и трафик
  переходит на запасной сервер. В тесте на Windows: зависший сервер замечен
  через 5,7 с, запросы снова проходят через RAW через 6,0 с, при отклонённом
  порте — через 6,5 с (было 64–77 с, зависший сервер замечался через 90 с).
- Проверок по таймеру больше нет. Туннель, которым никто не пользуется, сам
  ничего не шлёт; раньше каждые 60 с (±20 %) через него уходил одинаковый
  запрос, а к отказавшему основному серверу — рукопожатие ровно раз в
  10 минут. Теперь проверка идёт только по признаку сбоя, размер запроса
  меняется.
- Возврат на основной сервер: проверки начинаются через 15 с после
  переключения, паузы между неудачными удваиваются до 5 минут (±20 %) и идут
  только пока программы пользуются туннелем. Три удачные проверки подряд и
  30 с на запасном возвращают трафик: в тесте через 27 с после того, как
  основной снова заработал (было ~20 минут). Если основной снова
  отказал в течение 10 минут после возврата, следующее ожидание удваивается,
  до 15 минут: сервер, который то работает, то нет, соединения не дёргает.
- Ложные срабатывания: если проверка показала, что сервер жив (не отвечал
  сайт), повторная по тому же поводу идёт всё реже (5 с … 1 минута). Ответ
  на настоящий трафик во время проверки отменяет её отрицательный результат:
  недоступность `www.gstatic.com` с сервера больше не переключает серверы.
  Большая выгрузка, на которую сервер ответит в конце, сбоем не считается.
  Пропала сеть у самого компьютера (нет маршрута до сервера) — сервер не
  считается отказавшим и не переключается.
- При переключении, как и раньше, kill switch не снимается и напрямую ничего
  не уходит: пока туннель нового сервера не готов, соединения отклоняются.
- Перед обновлением подписки простаивающий туннель проверяется один раз,
  чтобы она по-прежнему скачивалась через него, а не напрямую.

## 0.9.3

Скорость VLESS, без потерь пакетов, оставшиеся пути к настоящему адресу,
ошибки окна.

Скорость и потери:

- VLESS TCP идёт в Xray внутри процесса, без второго соединения через
  локальный SOCKS5 и его рукопожатия: каждый пакет проходит перехват вдвое
  реже.
- Перехват читает и отправляет пакеты пачками (до 64 за вызов WinDivert),
  а не по одному. Очередь драйвера — 16384 пакета и 32 МБ; события сокетов
  при всплеске соединений не теряются.
- Трафик на loopback больше не проходит через Ashgate, кроме ответов
  приёмника: локальные соединения программ не замедляются.
- Потери UDP: ответы VLESS (QUIC, видео, звонки) отбрасывались, когда
  в очереди Xray было больше 16 пакетов. Теперь Xray ждёт, а не теряет.
  Исходящий UDP раскладывается по четырём очередям по потоку: порядок
  пакетов одного потока сохраняется. Переполнение пишется в журнал одной
  строкой в секунду, а не строкой на пакет. Ошибка одного ответа больше не
  обрывает поток.
- К одному серверу VLESS одновременно идёт до 8 рукопожатий (было 2), после
  сбоя — 2, пока сервер не ответит. Страницы с десятками соединений по RAW
  открываются без очереди.
- Буферы реле 64 КБ, контрольные суммы считаются в 3–7 раз быстрее, запись
  журнала на диск идёт в фоне и не задерживает пакеты.
- Чтение таблиц соединений Windows больше не останавливает обработку
  пакетов: оно идёт в фоне.
- Xray закрывал соединение, молчащее 5 минут (SSH, IMAP IDLE); теперь —
  30 минут. После того как одна сторона закончила передачу, вторая получает
  5 секунд тишины вместо 1: медленный ответ на полузакрытое соединение не
  обрывается.
- Переключение серверов подписки: если соединения через активный сервер
  остаются без ответа (3 за 20 секунд), проверка идёт сразу, а не по
  таймеру раз в минуту.

Утечки:

- Утечка: адреса прокси-серверов шли мимо туннеля у всех программ. Если
  сервер VLESS за CDN, сайт на том же IP CDN видел настоящий адрес. Теперь
  программа с правилом идёт к этому IP по своему правилу; напрямую к
  IP:порту сервера уходит только соединение, чью программу не удалось
  узнать.
- Утечка: пакет новой связи (SYN, UDP), чью программу не удалось узнать за
  50 мс или когда в очереди ожидания было 256 пакетов, уходил напрямую.
  При любом правиле через прокси он теперь отбрасывается, повтор решается
  заново; в журнале — «программа не определена: пакеты отброшены (N)».
  Ожидающих пакетов теперь до 2048, при переполнении решается только самый
  старый. Неразборчивый пакет при таких правилах тоже отбрасывается.
- Утечка: новый сокет программы с правилом мог занять порт, который только
  что закрыла программа без правила, и получить её решение «напрямую» — по
  записи о закрытом сокете или по кэшу UDP. Для новых связей закрытые
  сокеты и устаревшие таблицы Windows больше не учитываются, а закрытие
  UDP-сокета сбрасывает кэш его порта.
- System (PID 4) и защищённые процессы, чьё имя не читается, определяются
  как известные: их трафик не ждёт 50 мс и не отбрасывается. Их DNS идёт
  через туннель, как у службы DNS Windows: Windows приписывает её сокет
  процессу System.
- Утечка: фрагменты проксируемого TCP после первого уходили к сайту
  с настоящим адресом. Теперь отбрасывается весь пакет.
- Утечка: если `[::1]:34010` занят, IPv6 TCP программ с правилом уходил
  этой программе. Теперь он отбрасывается, программы переходят на IPv4.
- Утечка: шифрованный DNS службы Windows (DoT, DoH к известным резолверам)
  шёл напрямую. Теперь — через тот же прокси, что и её обычный DNS.
- После сбоя перехвата правила kill switch ставятся сразу, до остановки
  драйвера, а не через несколько секунд.
- Зоны `.ru`, `.рф`, `.su` — теперь обычные строки списка «Напрямую, без
  VLESS»: по умолчанию напрямую, но их можно удалить, и они не вернутся.
  Старые настройки получают их один раз. Кириллические домены пишутся как
  есть (`госуслуги.рф`).
- Токен окна принимается только в заголовке (в адресе — лишь для значков),
  запросы к API — только JSON и только со своей страницы. Ссылку или файл
  нельзя перетащить в окно: чужая страница не получит токен.
- Файлы состояния (kill switch, окно, кэш DoH, задача автозапуска) пишутся
  заново, а не поверх подложенного файла; XML задачи — в защищённую папку
  настроек, не во `%TEMP%`. `update.bat` запускает git без хуков.
- Соединение, от которого приложение уже отказалось, не висит в Xray: если
  upstream не прислал ни байта в течение 5 с после конца передачи приложения,
  он закрывается целиком, и повторные попытки Xray дозвониться прекращаются
  (на недоступный адрес они шли больше минуты).

Окно:

- «Добавить приложение»: выбор из списка, «Обзор…», готовые группы и
  найденный путь к exe теперь заполняют поле (с 0.9.1 они стирались).
- Прокси не сохранялся после переключения через тип «Подписка»; кнопка
  типа у сохранённой подписки ломала сохранение.
- Изменения настроек терялись при переходе на другую вкладку, набранный
  текст — всегда. Настройки показывают сохранённые значения после отказа.
- «Сохранено, но не применено» больше не выглядит как ошибка сохранения;
  занятый порт VLESS не превращает каждое сохранение в окно с ошибкой.
- Результаты проверки и разбора ссылки не попадают в другой диалог и не
  стирают набранный текст; проверка черновика не перезаписывает статус
  сохранённого прокси.
- Кнопки «Старт/Стоп» и «Проверить все» неактивны, пока идёт запрос.
- Окно обновляется и при открытом диалоге; ошибка запуска из трея или
  автозапуска видна, пока её не закроют; потеря связи с Ashgate видна.
- Выделение правил сбрасывается после перемещения групп; меню с клавиатуры
  открываются у кнопки; пароль SOCKS не показывается открытым текстом;
  длинный текст переносится.
- «Выход» в трее не замораживает окно на время остановки.
- В трее страница больше не опрашивает Ashgate каждые 3 секунды, а
  `schtasks.exe` не запускается раз в минуту: автозапуск читается при
  открытии настроек.
- У `ashgate.exe` есть сведения о версии (VERSIONINFO).

## 0.9.2

Утечки DNS. dnsleaktest в браузере с правилом VLESS показывал рядом с
Cloudflare резолвер провайдера.

- Утечка: собственный запрос браузера уходил через туннель, но если ответ
  задерживался (DNS Xray при сбое DoH вообще не отвечает), Chromium-браузеры
  (Opera, Chrome, Edge, приложения на Electron) переспрашивали службу DNS
  Windows, а она шла напрямую к провайдеру. Так же — `getaddrinfo` всех
  программ. Теперь запросы `svchost.exe` идут через прокси: выбранный или
  прокси первого правила, VLESS в первую очередь. Напрямую остаются зоны
  `.ru`, `.рф`, `.su`, исключения, локальные имена и обратные запросы частных
  адресов. Включено по умолчанию, выключается в настройках («DNS Windows
  через туннель»). Старый `includeSystemResolver` больше не читается.
- Утечка: DNS-пакет, чью программу не удалось узнать за 50 мс (или сразу,
  когда в очереди уже 256 пакетов), уходил напрямую. Теперь он идёт так же,
  как запросы службы DNS Windows.
- Утечка: новый DNS-сокет приложения с правилом мог занять порт, который
  только что закрыла программа без правила. Пока событие о новом сокете не
  пришло, запрос считался запросом той программы и уходил напрямую. Для DNS
  закрытые сокеты больше не учитываются: запрос ждёт события, а без него
  идёт через туннель.
- Утечка: DNS к link-local серверу (`fe80::…`, `169.254.…`, так роутер с
  IPv6 часто раздаёт себя) шёл мимо перехвата.
- Утечка: DNS по TCP приложения с правилом SOCKS5 или HTTP уходил к серверу,
  который выбрало приложение (DNS провайдера), через прокси. Теперь — на
  серверы из настроек, как UDP.
- Утечка: сам Ashgate узнавал адрес VLESS-, SOCKS5- и HTTP-сервера и хост
  подписки у DNS провайдера (каждые 30 минут и при каждом подключении к
  серверу с именем). Теперь через DoH по IP, с кэшем `dnscache.json`.
- Зоны `.ru`, `.рф` и `.su` идут напрямую у правил VLESS, как исключения:
  российские сайты видят настоящий адрес и получают местные ответы CDN.
- Прежний обход через «Системный резолвер» с VLESS ломал исключения: их
  разрешение шло по кругу svchost → Ashgate → Xray → svchost до таймаута.
- DNS, который прокси не смог передать, сразу получает SERVFAIL, а не
  молчание.
- У VLESS порт 53 всегда отвечает DNS Xray, и в режиме «как выбрало
  приложение»: роутер пользователя из VPS недоступен. Запросы HTTPS, SRV,
  TXT, MX через туннель получают ответ, а не отказ.
- В windows-e2e: проверка `getaddrinfo` теперь падает при утечке (раньше
  только записывала её), новые проверки Edge с работающим и упавшим DoH,
  DNS к link-local серверу, 300 запросов сразу, DNS при упавших серверах и
  VLESS-сервер с именем.

## 0.9.1

Исправления после сквозной проверки на Windows (GitHub Actions, windows-latest).

- Утечка: последние пакеты проксированного TCP-соединения (FIN, ACK,
  keepalive, повторы) уходили напрямую с настоящим адресом, если релей уже
  закрылся, а приложение успело выйти. Теперь они отбрасываются; новое
  соединение с того же порта решается заново. То же после перезапуска
  перехвата (например, после падения): пакет посреди соединения, у которого
  уже нет процесса, больше не уходит напрямую. Сопоставление закрытого
  соединения живёт ещё 10 секунд, чтобы последние FIN и ACK обеих сторон
  дошли и сокет приложения закрылся, а не висел полузакрытым.
- Утечка: WebView2 сохранял введённые в диалоге прокси ссылки vless://,
  UUID, ключи, логины и адрес подписки в историю форм своего профиля
  (`%LocalAppData%\Ashgate\WebView2`, читается без прав администратора);
  `autocomplete="off"` он игнорирует. Автозаполнение и сохранение паролей
  в WebView2 выключены.
- Токен окна попадал в дисковый кэш WebView2 через адреса значков
  приложений. Значки больше не кэшируются на диске.
- `%ProgramData%\Ashgate` (и `config.json` с паролями и ключами VLESS)
  читали все пользователи компьютера. Теперь только SYSTEM, администраторы
  и пользователь, который запускает Ashgate; старые файлы получают новые
  права при первом запуске.
- Драйвер WinDivert не выгружался: файл `WinDivert64.sys` оставался занят,
  удаление оставляло папку в `Program Files` и службу драйвера, а повторная
  установка требовала перезагрузки. Ashgate останавливает драйвер после
  «Стоп», при выходе, после падения (сторож kill switch) и при удалении —
  только свою копию.
- «Запустить» сообщал «работает» раньше, чем снимались правила kill switch
  в брандмауэре: около двух секунд приложения оставались без сети.
- Удаление теперь стирает профиль WebView2 в `%LocalAppData%\Ashgate`.
- Без WebView2 Runtime окно с объяснением закрывалось сразу.
- Подсказка «Локальный порт не задан…» в списке прокси обрезалась на
  полуслове, теперь с многоточием.
- «Вставить vless://» и проверка буфера при первом запуске вызывали
  запрос WebView2 «…хочет видеть текст и изображения, скопированные в буфер
  обмена» — при каждом запуске заново (порт окна каждый раз новый). Причина —
  ошибка в go-webview2 (тип разрешения читался по значению, а не по
  указателю); Ashgate собирается с исправленной копией в
  `third_party/go-webview2`.
- Диалог «Добавить приложение» терял введённый путь и фокус, когда в фоне
  приходил список запущенных и установленных программ.
- `/api/state` сообщает число горутин (для проверки утечек в CI); окно его
  не показывает.

## 0.9.0

Защита и маскировка: подписки 3x-ui с переключением серверов, исключения,
DNS через туннель. (0.8.x — номера ветки Ashgate_Beta, здесь пропущены.)

- Локальный прокси моста: свой вход Ashgate на 127.0.0.1 со случайным портом
  и случайным логином при каждом запуске. Опубликованный порт для других
  программ — по желанию и всегда с логином (окно придумывает его, если поля
  пусты). UDP ASSOCIATE выключен на всех SOCKS5: UDP правил Ashgate идёт в
  Xray внутри процесса, локального UDP-порта больше нет.
- Подписка 3x-ui — новый тип прокси. Все её серверы — одна группа: XHTTP
  основной, RAW запасной, дальше остальные. Обновление при добавлении, по
  кнопке и раз в сутки ±10 %; через туннель, если он работает, иначе один раз
  напрямую за 15 с; при ошибке одна повторная попытка через 30 минут; не
  больше одного обновления сразу; плохой ответ оставляет прежний список.
  Если активный сервер в новом списке остался, переподключения нет. Адрес и
  ссылки хранятся зашифрованными (DPAPI) и не пишутся в журнал.
- Переключение серверов подписки: проверка `generate_204` только через
  туннель раз в 60 с ±20 %; две неудачи или 15 с без ответа — следующий
  сервер; если отказали все, попытки реже (экспоненциально, с разбросом); не
  больше двух новых рукопожатий к одному серверу сразу; возврат на основной
  после двух удачных проверок раз в 10 минут, не чаще раза в 5 минут. Kill
  switch при переключении не снимается. В карточке — активный сервер и
  причина переключения.
- Исключения: глобальный список доменов, которые идут напрямую даже при
  правиле через VLESS (маршрутизация Xray по имени). Стартовый список —
  Госуслуги, ФНС, крупные банки, Яндекс, VK, MAX; правится в настройках.
- DNS приложений с правилом VLESS — через DNS Xray: DoH через туннель, домены
  из исключений — системным DNS. Запросы к DNS роутера больше не обходят
  туннель при «Не проксировать частные сети».
- Отпечаток браузера по умолчанию — firefox; `randomized` заменяется на
  firefox; при повторах и переключениях отпечаток и SNI не меняются.

## 0.7.7

Исправления после проверки ошибок, утечек и производительности.

- Добавление прокси падало с «Имя прокси: буквы, цифры, точка, _ или -»:
  имя из `#` ссылки теряло всё, кроме латиницы (русское или из эмодзи
  становилось пустым), а сервер принимал только `[A-Za-z0-9_.-]`. Теперь
  имя может быть на любом алфавите и с пробелами, пустое имя задаётся само
  («VLESS 203.0.113.10»), повтор получает « 2». Ошибки имени и адреса
  показываются под полем, а не всплывающим сообщением.
- После отклонённого сохранения прокси оставался в списке, и повторная
  попытка добавляла его второй раз — «Имя прокси уже занято», даже с
  исправленным именем. Теперь неудачное сохранение возвращает всё как было.
- Переименование прокси, который выбран в приложениях, группах или для
  системного резолвера, больше не падает с «прокси нет в списке».
- «Проверить» для VLESS сообщал «работает, 1 мс», даже когда сервер
  выключен или ключ неверный: локальный SOCKS5 Xray отвечает раньше, чем
  связывается с сервером. Теперь проверка ждёт ответ через туннель и
  объясняет причину по-русски.
- Неизвестный отпечаток браузера (`fp=`) — понятная ошибка.
- Приёмник движка (`relay`) может быть только на 127.0.0.0/8 и `[::1]`,
  иначе к нему можно было бы подключиться из сети.
- Адрес прокси-сервера больше не запрашивается у системного DNS каждую
  минуту (заметный шаблон вне туннеля): раз в 30 минут и сразу после
  изменения прокси.
- Окно в трее больше не сканирует все процессы каждые 3 секунды; файл целей
  kill switch пишется только при изменении; сопоставление правил с
  процессами без лишних выделений памяти.

## 0.7.6

VLESS RAW (TCP) + REALITY + XTLS Vision с серверами Xray v26.

- Встроенный Xray-core обновлён с 25.8.3 до v26.10.31 (последний стабильный).
  В Xray 26 изменился Vision, а серверы v26 могут отклонять клиентов старше
  26.3.27, поэтому RAW + REALITY + Vision не подключался, а XHTTP (без
  Vision) работал. Для сборки нужен Go 1.27.
- TLS: Xray 26 удалил `allowInsecure`. Ссылки с отпечатком сертификата
  `pcs` (pinnedPeerCertSha256) теперь поддерживаются; ссылка только с
  `insecure=1` даёт понятную ошибку вместо моста, который не запускается.
- Ошибка проверки сертификата сервера объясняется по-русски (для REALITY —
  ключ, short id и SNI; для TLS — сертификат).

## 0.7.5

VLESS со ссылками RAW (TCP) + REALITY + XTLS Vision из 3x-ui.

- Транспорт `tcp`/`raw` уходит в Xray как `raw` (с `rawSettings` для
  headerType). В config.json остаётся `tcp`, старые файлы читаются как раньше.
- Неизвестный транспорт в ссылке — понятная ошибка со списком поддерживаемых
  (tcp/raw, xhttp, ws, grpc, httpupgrade). Неизвестный flow на TCP тоже
  ошибка: раньше он молча отбрасывался, и сервер, требующий Vision,
  отказывал без объяснений. Принимается и `xtls-rprx-vision-udp443`.
- UUID, публичный ключ и short id скрыты в сообщениях об ошибках моста.
- XHTTP работает как прежде.

## 0.7.4

Проверка кода: ошибки, защита, чистка. Функции те же.

- Папка `%ProgramData%\Ashgate` закрыта от записи обычными пользователями:
  раньше они могли подложить туда файлы, которые читает окно с правами
  администратора (`config.json.tmp`, `resume-capture`, состояние kill switch).
- Пути из `killswitch.json` проверяются перед передачей в `netsh`; адрес для
  HTTP CONNECT не может содержать перевод строки; `schtasks.exe` и
  `explorer.exe` запускаются по полному пути, а не из PATH.
- Сборочные скрипты проверяют SHA-256 скачанного WinDivert, как update.bat.
  update.bat больше не ломается на папке с апострофом в имени.
- VLESS: изменённый прокси с постоянным SOCKS5-портом больше не падает с
  «порт занят»; ссылка с `pbk`, но без `security=`, читается как REALITY.
- Не теряются значки трея при повторном добавлении; окно освобождает мосты
  и журнал, если не смогло запуститься.
- Быстрее: опрос окна копирует 300 последних событий вместо 2000, список
  процессов не выделяет 64 КБ на каждый процесс, приём UDP через SOCKS5 не
  выделяет 64 КБ на каждый пакет.
- Установщик `Setup.exe` (Inno Setup, `installer.iss`, сборка —
  `build-installer.ps1`): Program Files, ярлык в «Пуск», закрывает запущенную
  копию перед обновлением; при удалении снимает правила kill switch и задачу
  автозапуска (новая команда `ashgate cleanup`).
- «Настройки → О программе → Обновления»: проверка `version.json` на GitHub,
  кнопка «Скачать» открывает страницу релизов в браузере без прав
  администратора.
- `scripts\package.ps1` останавливается, если `go build` не удался, а не
  упаковывает старый exe.
- Удалены неиспользуемый код (старые константы и типы Win32, функции без
  вызовов в Go и JS) и макет `ashgate-ui-bundle.zip`.

## 0.7.3

Стабильная 0.7.2 с новым окном в стиле Windows 11. Функции те же.

- Убрана белая полоса вверху окна: Windows рисовала верхнюю рамку изменения
  размера. Рамки слева, справа и снизу остались; сверху размер меняется за
  край шапки.
- Нет вкладки «Главная». Окно открывается на «Приложениях» (без прокси — на
  «Прокси»). Предупреждение kill switch, которое было на «Главной», показывается
  над приложениями, когда что-то требует внимания.
- На «Прокси» нет подсказки про VLESS для Dolphin.
- Новый вид по макету «Ashgate — final design» в Figma: тёмное окно с
  оранжевым акцентом, скруглённые углы (8 px у элементов, 14 px у карточек),
  слева узкая полоса значков с подписями и круглая кнопка запуска внизу,
  шрифт Segoe UI Variable, значки Microsoft Fluent. Только тёмная тема:
  переключателя темы больше нет.
- Больше цвета при том же оранжевом акценте: свой цвет у плитки каждого
  приложения, у типов прокси (VLESS, SOCKS5, HTTP), у значков настроек и у
  TCP/UDP в журнале; скорость приёма зелёная, отдачи — синяя; фон чуть
  теплее и без серой плоскости.
- Нет плашки «+дочерние» в карточке правила. Проксирование дочерних
  процессов работает как раньше и включается в меню правила.
- Включённые правила, чьё приложение сейчас не запущено, стоят в конце
  списка «Активные» с подписью «Не запущено». Порядок проверки правил не
  меняется.
- Иконки программ находятся чаще: путь, который сменился после обновления
  программы, ищется по имени файла, имя без пути — ещё и в PATH, а у exe
  без своей иконки берётся та, что показывает Проводник. Мелкие иконки в
  диалогах больше не сжимаются, в строке группы снова видны иконки её
  приложений.
- `ashgate quit` и `update.bat` из 0.8.1: обновление в один щелчок — скачать
  код, собрать exe, закрыть старую копию и запустить новую. Перехват после
  обновления включается снова.

## 0.7.2

- Исправлено зависание 0.7.1: при «Старт» (и при запуске с автозапуском)
  окно намертво зависало, а повторный запуск лишь пытался показать зависшую
  копию. Запуск перехвата снимал блокировку kill switch, удерживая внутреннюю
  блокировку окна, которую та же функция брала снова. Добавлен тест, который
  ловит эту ошибку.

## 0.7.1

Окно снова лёгкое: исправления и ускорение после новой вкладки «Приложения».

- Иконки: сервер кэширует найденные иконки и запоминает программы без иконки.
  Раньше каждая перерисовка вкладки для правил по имени или маске заново
  перебирала все процессы и установленные программы.
- Опрос состояния — раз в секунду (журнал — 4 раза в секунду), в трее и
  свёрнутом окне — раз в 3 секунды. Раньше окно опрашивалось 4 раза в секунду
  всегда, даже скрытое.
- Состояние автозапуска читается в фоне не чаще раза в минуту; запросы окна
  больше не ждут schtasks.exe.
- Смена темы или сворачивание группы не перезагружает правила движка и не
  сбрасывает его кэш соединений.
- Синхронизация kill switch после серии кликов выполняется один раз, а не
  на каждый клик.
- Пустая группа удаляется вместе с последним правилом (раньше она оставалась
  невидимой и занимала название).
- Маска, совпадающая со всеми программами (`*`, `*.exe`), отклоняется; маска
  никогда не захватывает svchost.exe.
- Меню у нижних карточек открывается вверх; меню отключённой группы больше не
  уходит под соседние карточки.

## 0.7.0

Новая вкладка «Приложения» по макету из `ashgate-ui-bundle.zip`, перенесённая
в существующее окно (без React и сборки Node).

- Карточки приложений: статус, иконка программы, имя без `.exe`, путь или маска,
  метки «+дочерние», «только TCP», «kill switch». Живая телеметрия по каждому
  правилу: потоки, скорость ↓/↑ и трафик за сессию — из движка, не из макета.
- Маршрут меняется прямо на карточке: прокси, «Напрямую» или «Блокировать».
- Разделы «Активные правила» и «Отключённые», поиск по приложениям,
  перетаскивание и «Выше/Ниже» для порядка.
- Группы (`groups`, `rule.group`): отметьте правила галочками, «Сгруппировать» —
  общий тумблер и один маршрут для всех. Группы сворачиваются, переименовываются,
  разгруппировываются; правило можно вынести из группы.
- Kill switch для каждого правила (`rule.killSwitch`); глобальный в настройках
  стал значением по умолчанию. «Только TCP» (`rule.tcpOnly`) отбрасывает UDP
  приложения, DNS по-прежнему идёт через прокси.
- Маски путей: `*` — любые символы, например `*\Discord\app-*\Discord.exe`
  переживает обновление Discord.
- Новый диалог «Добавить»: путь к exe находится по названию, подсказки из
  запущенных и установленных программ, маршрут, дочерние процессы, kill switch,
  протокол. Диалог «Из окон» показывает открытые окна с заголовками.
- Ошибка прокси видна на карточке и в баннере вкладки; по ссылке «К прокси».
- Изменения на вкладке сохраняются сразу, без кнопки «Сохранить».
- Иконки для правил по имени и по маске находятся среди запущенных и
  установленных программ.
- Карточка статуса в сайдбаре: пульсирующий индикатор, крупная кнопка
  «Запустить»/«Стоп».

## 0.6.0

Список приложений, дочерние процессы, kill switch. Версия и сборка видны в
настройках.

- В «Настройки → О программе» показаны версия, коммит git и дата сборки, чтобы
  было видно, что запущен свежий exe. `ashgate version` печатает то же.

- Список запущенных приложений в диалоге — только программы текущего сеанса:
  без служб, фоновых процессов Windows и помощников без окна. Программы с окном
  идут первыми, копии одного exe собраны в одну строку.
- Поиск установленных программ: ярлыки меню «Пуск», App Paths и записи
  удаления в реестре. Достаточно начать вводить название в поле «Процесс» —
  путь к exe подставится по клику, даже если программа не запущена.
- Правило распространяется на дочерние процессы приложения на любой глубине
  (`children`, по умолчанию включено). Родитель проверяется по времени запуска,
  поэтому повторно выданный PID не подхватывает чужое правило. Через Explorer
  и системные процессы правило не наследуется. В журнале видно, от какого
  приложения унаследовано правило.
- Kill switch (`killSwitch`): во время перехвата приложения с прокси не выходят
  в сеть напрямую — открытые до «Старт» соединения сбрасываются, UDP мимо
  HTTP-прокси блокируется. Пока перехват выключен, Ashgate закрыт или упал, их
  блокирует Брандмауэр Windows; при падении правила возвращает процесс-сторож.
  На главной видно, что заблокировано и для каких правил exe не найден.
- Следующие фрагменты отброшенного фрагментированного пакета тоже
  отбрасываются, а не уходят напрямую.
- Дескрипторы процессов из списка приложений больше не утекают и закрываются
  при остановке перехвата.

Исправления ошибок, безопасности и отзывчивости окна:

- Локальный API окна принимает запросы только с секретным ключом, который
  окно получает при запуске, и только по адресу 127.0.0.1. Раньше любая
  веб-страница или программа на компьютере могла менять конфигурацию
  процесса с правами администратора.
- Windows повторно выдаёт номера процессов. Ashgate больше не путает новую
  программу со старой, у которой был тот же PID: правило применяется к
  настоящему владельцу соединения.
- Кэши процессов, сокетов и прямых соединений больше не растут без предела
  при долгой работе.
- SOCKS5 и HTTP CONNECT: молчащий прокси больше не вешает соединение и
  «Проверить» навсегда — ответ ждётся до таймаута.
- UDP через недоступный SOCKS5 не открывает новую ассоциацию и не пишет
  ошибку на каждый пакет: повтор не чаще раза в 3 секунды. DNS через
  HTTP-прокси идёт параллельно.
- Первое соединение программы начинается быстрее: пакет, ждущий события о
  владельце сокета, проверяется каждые 15 мс, а не держится 50 мс.
- Трафик TCP в окне растёт во время передачи, а не после закрытия соединения.
- Журнал не опрашивает размер файла на каждую строку.
- Окно не перерисовывает кнопки и таблицы, если ничего не изменилось: клики
  по «Старт/Стоп», строкам и меню больше не теряются, выделение текста в
  журнале сохраняется, перетаскивание правил работает надёжно. Журнал
  передаётся, только когда в нём появились новые строки; скрытое окно
  опрашивается реже.
- Выбранная строка журнала не «уезжает» при новых событиях.
- В диалоге приложения выбранный прокси не сбрасывается при поиске или
  смене действия. В списке запущенных программ видны их значки.
- «chrome» в правиле значит chrome.exe.
- DNS-серверы сохраняются после окончания ввода, а не на каждую букву;
  «1.1.1.1» дополняется до «1.1.1.1:53». Имя хоста вместо IP окно не
  сохраняет: движок его всё равно игнорировал.

## 0.5.2

Автозапуск открывает окно Ashgate, а не скрытую службу.

- «Запускать с Windows» создаёт задачу планировщика `Ashgate`: вход текущего
  пользователя, права администратора, интерактивно, без лимита времени, в том
  числе от батареи. Задача запускает окно с `--autostart` и сразу включает
  перехват и мосты VLESS. Выключение удаляет задачу.
- Старая служба `Ashgate` при запуске окна останавливается и удаляется. Если
  она была автоматической, вместо неё включается эта задача. В окне:
  «Старая служба Ashgate удалена, теперь автозапуск открывает окно».
- Один экземпляр и для обычного, и для повышенного процесса: мьютекс
  `Global\Ashgate`. Отказ в доступе тоже значит, что окно уже есть. Вторая
  копия только подаёт сигнал, а уже запущенное окно само выходит на передний
  план. Свой PID в списке конфликтующих программ не показывается.

## 0.5.1

Повторный запуск больше не оставляет вторую копию, которая держит WinDivert
и локальный SOCKS.

- Один экземпляр окна: мьютекс `Local\Ashgate`. Вторая копия показывает уже
  открытое окно и сразу завершается.
- «Выход» в трее останавливает перехват и мосты VLESS, убирает значок и
  завершает процесс. Если значок трея создать нельзя, окно не прячется в фон.
- Ошибка WinDivert «Access is denied» пишется по-русски и называет Proxifier,
  zapret/winws и GoodbyeDPI. Если процесс без прав администратора, это сказано
  отдельно. В текст попадают найденные конфликтующие процессы.
- Занятый локальный SOCKS-порт называется вместе с именем и PID владельца
  (таблица TCP). Журнал — UTF-8 с меткой BOM, чтобы кириллица не ломалась
  в Блокноте.
- `ashgate.log` режется около 5 МБ: хранятся `ashgate.log.1` и `.2`.
  Обычные открытия и закрытия DNS по UDP в режиме info не пишутся.

## 0.5.0

Интерфейс переделан поверх стабильной 0.3.3. Окно по-прежнему тянется за края,
минимум 760×520 DIP.

- Строка состояния убрана. «Старт» и «Стоп» стоят в карточке боковой панели
  вместе с состоянием движка.
- «Главная» — сводка: приложения через прокси, активные прокси и проверка,
  трафик, последние ошибки. Пустой список показывает онбординг.
- Вкладка «Правила» называется «Приложения»: имя без `.exe`, иконка exe
  (на Windows), путь только в меню «Скопировать путь».
- Прокси пронумерованы. У VLESS с локальным SOCKS5 в строке только
  `127.0.0.1:порт` и кнопка копирования без подписи. У типа соединения своя
  иконка. Проверка: «проверка…», время, «медленно» (от 300 мс), «нет ответа»
  с причиной.
- Импорт `vless://`, в том числе из буфера при первом запуске, если прокси
  ещё нет. Ошибки разбора ссылки, занятого порта и проверки REALITY
  показываются у поля.
- Удаление прокси спрашивает подтверждение. Занятый правилом или системным
  резолвером прокси не удаляется — об этом говорит диалог.
- Подключения: пауза считает пропущенные строки, ошибка раскрывается и
  копируется, есть фильтр «Только ошибки».
- Настройки пишутся сразу. Приложения копятся локально, пока не нажаты
  «Сохранить» или Ctrl+S.
- Ошибка запуска WinDivert (коды 5, 2, 577, 1275, 654, 1753) объясняется
  обычным языком.
- Конфиг 0.4.x открывается: незнакомые поля, включая блок Dolphin,
  сохраняются и не мешают загрузке.

Интеграция Dolphin{anty} (версии 0.4.0–0.4.2) вынесена в ветку `dolphin-0.4`
и тег `v0.4.2`. На `main` она отложена: рабочая база снова 0.3.3, дальше
идёт интерфейс 0.5.0. Вернуть Dolphin можно слиянием `dolphin-0.4`.

## 0.3.3

Снова можно тянуть окно за все края и углы. В 0.3.2 обработка
`WM_NCCALCSIZE` убирала неклиентскую рамку, WebView2 закрывал края, и
hit-test родителя до них не доходил. Рамка снова снаружи веб-вью, как в
0.3.1. Минимум по-прежнему 760×520 DIP; перетаскивание сверху не ограничено,
у развёрнутого окна предел — рабочая область. При старте в `ashgate.log`
пишется DPI и применённый минимум.

## 0.3.2

Окно больше не обрезает шапку и низ страниц, когда его уменьшают. Минимум
760×520 логических пикселей (с учётом DPI), по умолчанию 1100×720 и не больше
рабочей области монитора. Развёрнутое окно не занимает панель задач.
Положение и размер запоминаются в `window.json` при уходе в трей.

Ниже 920 px боковая панель становится рейкой иконок. Таблицы прячут
второстепенные колонки и прокручиваются только внутри себя. У диалогов
скроллится тело, заголовок и кнопки «ОК» / «Отмена» остаются на месте.
В меню правила появились «Выше» и «Ниже». Масштаб WebView2 (Ctrl+колесо)
оставлен включённым: вёрстка рассчитана до 640×440 CSS-пикселей.

## 0.3.1

У каждого VLESS-прокси свой локальный SOCKS5-порт. Пустой порт — случайный,
число вроде 10808 — фиксированный `127.0.0.1`, соседний порт отдаёт HTTP.
Мост поднимается вместе с окном, до «Старт».

## 0.3.0

Встроенный VLESS через Xray-core: ссылка `vless://`, локальный SOCKS5 для
уже существующего перехвата, UDP где это возможно. Отдельный клиент не нужен.

## Android

## Android 0.1.11

Структурный рефакторинг S1 (чистые Kotlin-хелперы, Ashgate Stress `0.1.3` и усиление Android CI):

- **Android App (`0.1.11`):** выделены чистые Kotlin-модули без зависимостей от `android.*` — `StoreWriter.kt` и `EncryptedStoreOpener.kt` (из `Store.kt`), `SimpleJson.kt` (из `LogFormatter.kt`), `LogDisplayFormatter.kt` (из `LogsActivity.kt`), `SummaryAccumulator.kt` с декомпозицией `add` (из `LogSummary.kt`). Формат хранилища, логов и привязки `AndroidManifest.xml` не менялись.
- **Ashgate Stress (`0.1.3`):** декомпозированы `LeakVerdict.kt` (`ProbeObservations`, `NetworkVerdicts`, `DnsAndRuVerdicts`, `WindowAndLoadVerdicts`), `StressService.kt` (`StressStateStore`, `StressSuiteRunner`, `StressNotificationHelper` с вызовом `notifyListeners` строго вне `runLock`/`logLock`), `Endpoints.kt` (`EndpointParsers` и дедупликация GeoIP-проберов), `ReportSanitizer.kt` (`ReportJsonFormatter`, `ReportTextFormatter`), `LoadStressRunner.kt` (`RecoveryTracker`) и `LeakWindowRunner.kt` (`WindowScheduleTracker`). Оптимизации P16: предсортировка `extraSecrets` один раз на отчёт и кольцевой буфер `ArrayDeque(2000)` с ленивым снимком в `StressStateStore`.
- **Android CI (REPORT #1: A23, A24, N18):** проверки `app-check`/`stress-check` отделены от релизной подписи `apk`/`stress-apk`; отчёты `lintRelease` публикуются до `:app:clean`; проверяются обе ABI (`arm64-v8a` и `x86_64`), подписи и SHA-256 контрольные суммы; включён `-race` для `./mobile/`; `smoke.sh` и `ui.py` проверяют свежесть `ui.xml`, статус `adb`, `logcat -b crash` и завершение `monkey` (покрыто юнит-тестами `android/ci/test_smoke_ci.py`).

## Android 0.1.10

- Если название приложения не удалось прочитать, в списке видно имя пакета и выбор сохраняется.
- При ошибке записи профиля форма остаётся открытой и позволяет повторить действие.
- При объединении профилей выбор переносится на оставшуюся запись. Работающая служба получает обновление.

## Android 0.1.9

Оптимизация производительности, памяти и расхода батареи (N17–N20):

- **Быстрый запуск Xray без JSON-сериализации 10 856 RU CIDR (`internal/mobilecfg`, `internal/vless`, `mobile`):** для VLESS и SOCKS5 используется компактная конфигурация `XrayJSONCompact` + `vless.RunCompact`, где RU CIDR проверяются напрямую в `ruGuard` через `rubypass.ContainsAddr` с соблюдением `allowDirectIPv6` и порта 853 (старт ядра ускорен в ~7 раз, аллокации снижены с ~15.3 МБ до ~800 КБ).
- **Кэширование маскировщика секретов профиля и буферизация записи логов (`internal/mobilecfg`, `mobile`, `RotatingLogStore.kt`, `AppLog.kt`):** добавлен `Profile.NewMasker()` с кэшированием `strings.Replacer` (~42× быстрее при логировании); `RotatingLogStore` держит открытый `BufferedOutputStream` вместо переоткрытия `FileOutputStream` на каждую строку с пакетным `flush()` при опустошении очереди `AppLog`.
- **Потоковое построение `summary.md` (`LogSummary.kt`):** однопроходный `SummaryAccumulator` заменил загрузку всех записей в `ArrayList<LogRecord>`, удерживая расход памяти O(1) на больших архивах логов.
- **Ноль фоновых пробуждений ANR watchdog (`AnrWatchdogGate.kt`, `AshgateApp.kt`):** поток `ashgate-anr-watchdog` засыпает через `Object.wait()` при уходе приложения в фон вместо периодического `Thread.sleep(2000)` 24/7.

## Android 0.1.8

- **Устранена гонка и use-after-free буферов пула Xray в общем пакете `internal/vless` (`inproc.go`):** синхронизирован доступ к `tcpConn.left` при конкурентных `Read` и `Close` во встроенных проверках соединения (`vless.Verify`/`vless.Check` через `dialInstance`).

## Android 0.1.7

- **Уровень логирования `INFO` по умолчанию в release (`LogSettings.kt`):** в release-сборках по умолчанию используется `LogLevel.INFO` (в debug-сборках — `DEBUG`), при этом пользователь по-прежнему может явно переключить уровень на `DEBUG` на экране «Журнал».
- **Поиск приложений (`AppsActivity.kt`, `AppSearchFilter.kt`):** на экране выбора приложений добавлен поиск в реальном времени по названию и package name (без автооткрытия клавиатуры при входе на экран).
- **Открытие ссылок `vless://` (`AndroidManifest.xml`, `MainActivity.kt`, `VlessIntent.kt`):** добавлен `intent-filter` для схемы `vless://` с предварительной проверкой ссылки в фоне и обязательным диалогом подтверждения импорта (без отображения и логирования UUID/ключей).
- **Убраны синхронные записи `Store` с UI-потока (`Store.kt`):** чтения работают по in-memory снимку под лёгким замком без ожидания дискового ввода-вывода, а шифрованная запись в `EncryptedSharedPreferences` выполняется последовательно в выделенном фоновом потоке (`ioExecutor`), устраняя риск фризов и ANR при выборе приложений и профилей.

## Android 0.1.6

- **Умные дефолты XHTTP (`xmux` и пер-профильный `xPaddingBytes`) и наблюдаемость ротаций (`internal/vless`, `LogEvents.kt`):** через общий с ПК пакет `internal/vless` Android-ядро автоматически применяет дефолты ротации `xmux` (`maxConcurrency: "8-16"`, `hMaxReusableSecs: "300-600"`, `cMaxReuseTimes: "256-512"`, `hMaxRequestTimes: "400-800"`), детерминированный пер-профильный `xPaddingBytes` в `[100, 1000]`, усиленную allowlist-валидацию `extra` (с отказом серверного `h2Params`) и событие `DEBUG vless.xhttp.rotate` (`reason="rotate" | "scale"`, без IP/UUID/ключей).

## Android 0.1.5

Аудит логов и стабильности: устранены штормы переподключений, портирована RU-защита с ПК, исправлен всплеск горутин/памяти и наведён порядок в логах.

- Переподключения и ошибки: `network_validated` срабатывает только при реальном переходе `false → true` (`Kind.VALIDATED`), а не на RSSI/bandwidth или первичном `SEEDED`; при потере физической сети (`LOST_ACTIVE`) pending-рестарт отменяется и автоповтор `BLOCKED` ставится на паузу до возврата сети (`BlockedRetryPolicy`). В `vless/explain.go` `network is unreachable` / `no route to host` / `no such host` классифицируются и по XHTTP-логу (с фильтрацией `proxy/freedom`/`app/dns`), добавлены стабильные `err_code` (`net:refused`, `net:unreachable`, `net:dns`, `net:timeout`, `net:tls`, `auth:failed`, `vless:reality`, `vless:xhttp_status`). В `HealthCheckPolicy` исправлены русские паттерны («отклонил», «нет подключения к сети»).
- RU-защита, DNS, IPv6 и безопасность: подключён общий с ПК пакет `internal/rubypass` (пресет RU-доменов + RU IPv4/IPv6 CIDR), добавлен кэш `ResolvedIPCache` с правилом конфликта общих CDN (`routing.ru_ip_conflict`) и наблюдатель `routing.ru_via_proxy`. Яндекс DoH/DoT переведён с `TagProxy` на `TagBlock` (до правила порта 853). В сетях без глобального IPv6 (`PhysicalIpv6`) прямые RU IPv6-соединения немедленно отклоняются через `TagBlock` без 5× retry `proxy/freedom`. Портированы `sanitizeExtra`/`sanitizeXmux` в `vless/link.go`, фиксы `bootstrap.go` и снятие UTF-8 BOM в `subs.go`.
- Память, горутины и батарея: в `vless.Run` подключён handshake gate (`gateAdd`/`gateRemove`), отключён `enableParallelQuery`, ограничены мобильные буферы (`bufferSize` 64/16 KiB, `DNSLevel connIdle=10s`), задан `debug.SetMemoryLimit(80 MiB)` и `debug.FreeOSMemory()` при остановке ядра. `perf.snapshot` переведён в адаптивный режим (`5m` active / `15m` idle, `DEBUG` в норме и `WARN` при аномалиях `goroutines ≥ 500` или `heap ≥ 128 MiB`).
- Диагностика и журнал: поле агрегатора переименовано в `agg_key` (не затирается санитайзером), из ключей `vless.xray.log` вырезаются ID сессий и эфемерные порты, рутинный `XHTTP is dialing` исключён из `isDiagnosticInfo`; `localhost` DNS пишется как `dns.query.direct`, а штатные `record not found` / `empty response` понижены до `DEBUG`; замещённые сессии в `Mobile.Start()` пишут `tunnel.session.stop (reason=replaced)`; `tunnel.connect.start`/`failed` несут `transport` и `validated`; в `LogSummary` рутинные `INFO sys.memory.trim` не считаются аномалиями; поворот экрана (`app.config.change` только по `orientation`) понижен до `DEBUG`.

## Android 0.1.4

Сеть, health-check и журнал: меньше ложных перезапусков и одна запись на факт.

- A1. Физическая сеть. `TunnelService` следит только за физической сетью:
  запрос с `NOT_VPN` на API 28+, фильтр `TRANSPORT_VPN` на 24–27; колбэк
  собственного TUN отбрасывается как `net.vpn.ignored` и не выглядит сменой
  сети. На API 31+ используется `registerBestMatchingNetworkCallback`, на
  24–30 трекер сам выбирает лучшую сеть (validated → ETHERNET/WIFI/CELLULAR →
  netId). Смена выбранной сети и смена локального IP перезапускают Xray с
  причиной `network_change`; потеря выбранной сети сама перезапуска не даёт —
  он происходит на заменившей её сети (тоже `network_change`), а потеря
  пишется как `net.lost`. Если сеть не подтвердилась за таймаут, перезапуск
  идёт с `network_change_unvalidated`. Settle/cooldown сдерживают пакет
  событий одной смены. Регистрация, снятие и выбранная сеть пишутся `net.watch`.
- A2. Health-check. При отсутствии физической сети, невалидированной сети или
  сразу после смены проверка откладывается (DEFER), а не считается сбоем
  сервера; в записи есть `late_ms`, `deferrals`, `deferral_age_ms`. Откладывания
  ограничены (6 подряд или 60 с), после чего проверка идёт всё равно. Поздняя
  проверка после Doze (`late_ms` > 60 с) на валидированной сети делает мягкий
  перезапуск Xray (`doze_resume`) вместо BLOCKED. Один сбой — WARN и повтор (до
  трёх повторов), затем мягкий перезапуск; мёртвый TUN пересоздаётся, мёртвое
  ядро перезапускается. Автоповтор из BLOCKED разделён на `phase=scheduled`
  (план, DEBUG) и `phase=executed` (попытка, INFO). Добавлена одноразовая
  подсказка об оптимизации батареи.
- B. Ошибки сохраняют причину. `ExplainedError` отдаёт понятный текст, но
  `Unwrap` и `errors.Is/As` ведут к исходной ошибке; `err_chain` идёт от
  внешней ошибки к причине (сначала объяснение, затем `dial tcp`/errno),
  `err_code` — `errno:N`, `ctx:canceled`, `ctx:deadline` или `net:timeout`.
  Нет сети (`ENETUNREACH`/`EHOSTUNREACH`) — отдельное сообщение «VLESS: нет
  подключения к сети», не «сервер отклонил соединение».
- C. Маскировка и DNS. Хосты маскируются и в свободном тексте Xray
  (`MaskHostsInText`): IPv4, IPv6 в скобках и без, домены; `DOH//…`, `TCP//…`,
  `udp://…` сводятся к хосту, IPv6-назначение больше не даёт `[[…]]`. Ошибка
  DNS из DNS-пути несёт `status="error"`; Warning/Error Xray с префиксом
  `app/dns` тоже идут как `dns.query.failed` (component `dns`, WARN), но без
  поля `status`. Отменённые при остановке запросы не пишутся.
- D. Один факт — одна запись. `tunnel.connect.start` — DEBUG с `reason` и
  `attempt`, успешный `tunnel.connect.end` один (Kotlin), а отменённый
  `tunnel.connect.end` из Go идёт без `reason`; `tunnel.connect.failed`
  пишет только Go. `tunnel.session.stop` пишется до закрытия Xray и только при
  живом экземпляре; `tunnel.disconnect` несёт `reason` и `was_up` (true только
  для состояния `ON`). Причины старта и остановки — коды `TunnelLogRules` и
  `NetworkChangeTracker` (`user_connect`, `network_change`,
  `network_change_unvalidated`, `profile_switch`, `vpn_revoked`, …);
  `profile_name`, похожее на адрес, маскируется. `sys.memory.trim` — INFO/WARN/
  ERROR по `trim_level`, критическое давление — `sys.memory.low`; Doze и
  энергосбережение пишутся только при изменении. Сводка failover считает сбой
  один раз на `conn_id`, пропускает `phase=scheduled` и берёт `server` из
  записей переподключения. DEBUG `vless.xray.log` и `routing.decision`
  агрегируются за 30 с с полями `key`, `count`, `first_ts`, `last_ts`,
  `window_ms`, `suppressed`; WARN и ERROR идут сразу. `perf.snapshot` раз в 60 с:
  `goroutines`, `heap_alloc_bytes`, `heap_sys_bytes`, `total_alloc_bytes`,
  `num_gc`.
- `versionName` — 0.1.4; `versionCode` по-прежнему берётся из
  `github.run_number`. UI и сценарии проверяются в CI и на устройстве.

## Android 0.1.3

Единая схема логирования Schema v1, общая с desktop-версией:

- Android-логирование и Go-мост переведены на Schema v1: плоский JSONL с
  полями `ts`, `ts_local`, `level`, `event`, `component`, `msg`, `run_id`,
  `pid`, `op_id`, `conn_id`, `parent_id`, `thread`, `duration_ms`, `result`,
  `err`, `err_type`, `err_code`, `err_chain`, `stack`. Вложенный `ctx` больше
  не пишется; атрибуты события лежат в строке, а совпавшие с полем схемы
  получают приставку `attr_`.
- Стабильные машинные event-коды: общие из `internal/logging/events.go` и
  Android-специфичные из `internal/logging/events_android_catalog.go` и
  `LogEvents.kt`. Действия UI и фоновые операции размечены сквозным `op_id` с
  `duration_ms` и `result`; ошибки получают `err_type`, `err_code` и
  `err_chain`.
- Маскировка секретов и адресов серверов общая с desktop-ядром: Go-мост
  (`ashgate-src/mobile`, `internal/vless`) использует `internal/logging`
  напрямую, `LogSanitizer.kt` повторяет те же маркеры (`[REDACTED]`,
  `[REDACTED_PROXY_LINK]`, `[REDACTED_UUID]`, `[REDACTED_SUB_URL]`) и правила
  `MaskServerAddr`.
- Обновлённый экспорт ZIP (`summary.md`, `system.json`, `logs/*.jsonl`) с
  операцией `diag.export` и общим `op_id`; экран «Логи» показывает поля Schema
  v1 и фильтрует по компоненту.
- Обратная совместимость чтения: строки 0.1.2 (`lvl`, `cat`, `sid`, `cid`,
  `thr`, вложенные `ctx` и `err`) читаются экраном «Логи» и `summary.md`.
- Уровень логирования по умолчанию в бете — `DEBUG`, в том числе в
  release-сборке; сохранённый ранее `VERBOSE` читается как `DEBUG`.

## Android 0.1.2

Подробное структурированное логирование для диагностики проблем на Android:

- Единый асинхронный логгер (`AppLog`) в формате JSON Lines (`.jsonl`) с ротацией во внутреннем хранилище (5 файлов по 5 МБ), сквозными `sessionId` и `connectionId`, уровнями `VERBOSE`..`ERROR` (по умолчанию `INFO` в release и `VERBOSE` в debug) и 7 категориями (`LIFECYCLE`, `UI`, `VPN`, `NET`, `ROUTING`, `ERROR`, `SYSTEM`).
- Покрыты жизненный цикл приложения, всех Activity и `TunnelService` (включая фон/передний план и смену конфигурации), все UI-действия и диалоги, запуск/переподключения/health-check VPN, события `ConnectivityManager`, DoH/DNS и ошибки сокетов из Go-ядра, маршрутизация приложений (package + uid) и rate-limited решения Xray, глобальный `UncaughtExceptionHandler`, ANR-watchdog, нехватка памяти/OOM, Doze/оптимизация батареи и `ApplicationExitInfo`.
- Обязательная маскировка секретов (`LogSanitizer` и `Profile.Mask`): UUID, ключи (`pbk`/`sid`/`spx`), пароли, токены, полные ссылки `vless://`/подписки и содержимое трафика никогда не попадают в лог; адреса серверов маскируются частично.
- Экран «Логи» на главном экране: просмотр последних записей, фильтры по уровню и категории, переключение уровня логирования, очистка и экспорт ZIP-архива (с шапкой версии/устройства/ABI/`sessionId`) через системный Share-интент.
