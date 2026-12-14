# Аудит Kill Switch Ashgate (main `621ece5`, после PR #27–#38, v0.9.32)

Дата аудита: 2026-12-14  
Ревизия: `621ece5` (`Merge pull request #38 from jdmboy228/perf/ks-guard-wfp-commit`)  
Формат: статический аудит исходного кода и анализ результатов CI (без правок кода, без запуска Ashgate и без вмешательства в хост/VM).

---

## 1. Итог

В штатном режиме работы kill switch Ashgate после PR #38 архитектурно спроектирован грамотно: pre-arm со standby persistent-блоками (`max-2`), динамическими разрешениями (`max-1`) и аварийным коммитом (`max`) работает быстро (в CI после #38 — 10/10 проходов guard, медиана 5 мс, p95/max 8 мс), а базовые утечки TCP/UDP/DNS:53 и IPv6 в `TestLeaks` (27/27) закрыты. **Однако аудит выявил 9 подтверждённых дефектов уровня `high` в коде и 3 серьёзных пробела уровня `high` в тестах**, при которых возможны либо реальные утечки трафика мимо туннеля (при повреждении `killswitch-targets.json`, ошибке `Arm`, аварийной остановке WinDivert, перезапуске нестандартно установленного приложения после отключения туннеля, общих CDN в `ruResolved`, залипании `directUDP`, нестандартном системном DoH и делегированном системном DNS при остановленном захвате), либо зависание/залипание блокировок без восстановления (сбой `updateResume`, обрыв takeover/update). Доверять kill switch можно как базовой защите от штатного отключения и типового краша процесса, но **до устранения подтверждённых `high`-находок считать его полностью fail-closed при деградациях, общих CDN, кастомном DoH и аварийных переходах нельзя**.

---

## 2. Таблица находок

| ID | Severity | Название | Файл:строки | Статус | Краткое последствие |
|---|---|---|---|---|---|
| KS-01 | high | Guard удаляет действующие persistent-блокировки при ошибке чтения списка целей | `ashgate-src/internal/killswitch/guard.go:28-34`, `guard_windows.go:114-121`, `wfp_windows.go:664-682, 831-903, 1792-1901` | Подтверждено | При краше GUI и недоступном/битом `killswitch-targets.json` guard снимает даже standby-блокировки → прямой выход приложений в сеть |
| KS-02 | high | Ошибка установки dynamic permits в `Arm` снимает все persistent-блокировки | `ashgate-src/internal/killswitch/wfp_windows.go:1586-1593`, `ashgate-src/internal/gui/killswitch.go:612-627` | Подтверждено | Тихий откат в classic guard mode (`Unblock()`) возвращает окно утечки при краше и отмечает состояние как `ksClean` |
| KS-03 | high | Аварийное завершение WinDivert не ждёт отзыва dynamic permits WFP | `ashgate-src/internal/runtime/run_windows.go:230-252, 307-313, 343-349`, `ashgate-src/internal/gui/server.go:2020-2029`, `gui/killswitch.go:783-810` | Подтверждено | Окно прямого выхода трафика после закрытия `netH`/драйвера, пока `blockNow()` ждёт `ksMu` для `fw.Disarm()` |
| KS-04 | high | Повторная синхронизация после отключения удаляет пути динамически обнаруженных приложений | `ashgate-src/internal/gui/server.go:2048-2053, 2156-2161`, `gui/killswitch.go:81-129, 304-333, 751-753`, `wfp_windows.go:664-703` | Подтверждено | Через 15 с после отключения и закрытия приложения (вне `InstalledApps`) его WFP-фильтр удаляется; повторный запуск уходит напрямую |
| KS-05 | high | Неудачный запуск захвата при `updateResume` навсегда отключает `syncKill()` | `ashgate-src/internal/gui/host_windows.go:200-221, 395-404`, `gui/killswitch.go:669-671, 754-761`, `gui/server.go:1913-1921` | Подтверждено | Все последующие `syncKill()` возвращают `nil` без изменений WFP: новые правила KS не применяются, старые блоки не снимаются |
| KS-06 | high | Глобальный RU resolved-кэш по IP выпускает не-RU трафик на общие CDN напрямую | `ashgate-src/internal/engine/dns.go:970-1035`, `engine/engine.go:1320-1359`, `rubypass/resolved.go:228-252` | Подтверждено | Защищённый процесс (например, с DoH/кэшем DNS) на том же CDN-IP получает прямой `ActionPass` с реальным IP даже при KS |
| KS-07 | high | Кэш `directUDP` не переклассифицируется при истечении DNS TTL и RU/non-RU конфликте | `ashgate-src/internal/engine/engine.go:1106-1115, 1345`, `engine/direct.go:31-45`, `engine/udp.go:332-350`, `engine/ru_stats.go:329-347` | Подтверждено | Активный UDP/QUIC/STUN поток остаётся в `ActionPass` неопределённо долго после истечения TTL или обнаружения конфликта |
| KS-08 | high | Системный DoH Windows вне статического списка из 20 IP уходит напрямую | `ashgate-src/internal/engine/dns.go:303-333`, `engine/engine.go:1244-1251, 1392-1403` | Подтверждено | Кастомный DoH-резолвер в Windows (`svchost.exe`/PID 4) не распознаётся `encryptedDNS()` и уходит напрямую с реальным IP |
| KS-09 | high | WFP kill switch не перекрывает делегированный системный DNS (`svchost.exe`/PID 4) при остановке перехвата | `ashgate-src/internal/killswitch/wfp_windows.go:88-93, 1272-1298`, `gui/killswitch.go:136-206`, `engine/engine.go:1230-1251` | Подтверждено | При остановленном WinDivert сокеты приложения заблокированы, но его `getaddrinfo`-запросы через DNS Client уходят в провайдерский DNS |
| KS-10 | high | E2E-тесты `netchange`, `connectivity` и `processes` игнорируют ошибку `pktmon` (`c.Stop()`) | `ashgate-src/e2e/netchange_test.go:72`, `connectivity_test.go:178, 314`, `processes_test.go:202, 263, 326`, `harness/pktmon.go:80-105` | Подтверждено | При сбое `pktmon`/`etl2pcap` тесты проверяют утечки по `nil`-списку пакетов и проходят зелёными вслепую |
| KS-11 | high | E2E crash-тесты не нагружают сеть в сам момент убийства процесса и коммита WFP | `ashgate-src/e2e/leaks_test.go:764-838`, `e2e/processes_test.go:183-218` | Подтверждено | Активные проверки стартуют только после `waitKillRules`; критическое окно `taskkill → guard commit` не проверяется под потоком новых соединений |
| KS-12 | high | Перезагрузка, boot-time и сон/пробуждение покрыты только моками | `ashgate-src/internal/killswitch/killswitch_test.go:165-178`, `wfp_grouping_windows_test.go:638-653` | Подтверждено | Реальное переживание ребута, защита до старта BFE/GUI и поведение после сна/гибернации не доказаны тестами |
| KS-13 | medium | Деинсталлятор (`installer.iss`) не проверяет код возврата `ashgate.exe cleanup` | `installer.iss:84-87`, `ashgate-src/internal/app/app.go:221-250`, `wfp_windows.go:2075-2099` | Подтверждено | При сбое cleanup (зависший GUI, ошибка BFE/rundown) persistent-фильтры могут остаться в системе после удаления программы |
| KS-14 | medium | `cleanupAshgateOnce` удаляет sublayer по GUID без проверки владельца | `ashgate-src/internal/killswitch/wfp_windows.go:378-399, 2101-2141` | Подтверждено | При коллизии GUID возможна попытка удалить чужой sublayer или откат всей транзакции очистки собственных фильтров |
| KS-15 | medium | `fwpmEngineClose0` игнорирует ошибку закрытия, `Disarm()` всегда возвращает `nil` | `ashgate-src/internal/killswitch/wfp_windows.go:321-325, 1463-1482` | Подтверждено | При редком отказе закрытия динамической сессии вызывающий код не узнает о потенциально оставшихся dynamic permits |
| KS-16 | medium | LLMNR, mDNS, NetBIOS и non-53 link-local проходят `destinationBypass` до проверки KS | `ashgate-src/internal/engine/engine.go:1134-1142, 1769-1777` | Подтверждено | Утечка локальных имён и обнаружения сервисов (5353/5355/137–139) в LAN и пропуск link-local DoT (853) |
| KS-17 | medium | ICMP, ICMPv6 и IP-протокол 41 (6to4/ISATAP) вне фильтра WinDivert | `ashgate-src/internal/runtime/filter.go:14-20`, `runtime/run_windows.go:114` | Подтверждено | При активном перехвате ICMP/ICMPv6 и 6to4/ISATAP не классифицируются движком и выходят напрямую |
| KS-18 | medium | Автосопоставление жёстко исключает `msedgewebview2.exe` из всех `proxy`-профилей | `ashgate-src/internal/rubypass/apps.go:120-125`, `engine/auto.go:757-776`, `engine/engine.go:1392-1403` | Подтверждено | WebView2-помощники зарубежных защищённых приложений (вне прямого родительского дерева) идут напрямую без KS |
| KS-19 | medium | RU DNS-сервер в `dns.servers` логируется, но всё равно используется через туннель | `ashgate-src/internal/engine/engine.go:1449-1463, 1583-1591`, `engine/dns.go:893-934`, `ru_protection_test.go:939-970` | Подтверждено | При ошибочной конфигурации `dns.servers` с RU IP российский резолвер получает запросы с выходного IP моста (нарушение RU-защиты) |
| KS-20 | medium | Ошибка `stopOwner` после `ProtectTransfer` оставляет фильтры `transferProvider` без владельца | `ashgate-src/internal/gui/takeover_windows.go:108-138`, `gui/instance_windows.go:43-56`, `gui/killswitch.go:754-758` | Подтверждено | Старый GUI уже обнулил `finishTransfer`; приложения остаются заблокированными даже при работающем туннеле или выключенном KS |
| KS-21 | medium | Ошибка/таймаут остановки legacy-службы при обновлении оставляет временную блокировку без владельца | `ashgate-src/internal/gui/update_windows.go:77-115`, `update/helper_windows.go:286-311`, `service/service_windows.go:134-149` | Подтверждено (узко: legacy-служба) | При неудачном `service.Stop()` helper выходит до `Unblock()`, GUI уже закрыт, приложения остаются без сети |
| KS-22 | medium | `ReadPcapng` молча прерывает чтение при любой ошибке парсинга, возвращая `nil` error | `ashgate-src/e2e/harness/pktmon.go:132-157` | Подтверждено | Повреждение середины pcapng может незаметно отбросить вторую часть захвата даже в `TestLeaks` |
| KS-23 | medium | Неполное покрытие QUIC, WebRTC, DoT и доп. каналов резолвинга в E2E | `ashgate-src/e2e/leaks_test.go:358-380`, `harness/pktmon.go:219-279`, `engine/leaks_test.go:132-160` | Подтверждено | Нет реального HTTP/3, WebRTC ICE, LLMNR/mDNS/NetBIOS/SMHNR/ICMP/Teredo/6to4 и реального DoT; DNS-декодер pktmon ограничен портом 53 |
| KS-24 | medium | `Uninstall` не падает при отсутствии предусловий; `Upgrade` не проверяет непрерывность защиты и WFP | `ashgate-src/e2e/install_test.go:342-361`, `e2e/upgrade_test.go:70-143`, `gui/update_protection_test.go:11-35` | Подтверждено | Возможна «пустая» проверка очистки и отсутствие сквозного E2E-доказательства make-before-break при обновлении/takeover |
| KS-25 | medium | Нет сквозных E2E-тестов конкуренции с чужими WFP-политиками и параллельных смен правил/KS | `ashgate-src/internal/killswitch/wfp_grouping_windows_test.go:863-979`, `gui/killswitch_test.go:1843-2075`, `e2e/leaks_test.go:1139-1305` | Подтверждено | Конфликты с чужими WFP-субслоями и одновременные переходы состояния под трафиком проверены только на моках |
| — | ~~high~~ | ~~После обновления legacy-службы снимаются все блокировки без восстановления prearm/guard для KS~~ | `ashgate-src/internal/update/helper_windows.go:263-271, 305-311`, `service/service_windows.go:190-226`, `runtime/headless.go:12-30` | **Опровергнуто** | `runtime.CheckHeadlessSupport` запрещает запуск службы при любом включённом KS; `ActiveService` вернёт `false`, и `Unblock()` не вызовется |

---

## 3. Подробности по подтверждённым находкам

### KS-01 [high] — Guard удаляет действующие persistent-блокировки при ошибке чтения `killswitch-targets.json`
- **Где:** `ashgate-src/internal/killswitch/guard.go:28-34`, `guard_windows.go:114-121`, `wfp_windows.go:664-682, 831-903, 1792-1901` (PR #38).
- **Сценарий:** Во время активного захвата файл `killswitch-targets.json` оказывается удалённым, заблокированным антивирусом/бэкапом или повреждённым (обрыв записи/диск). Затем основной процесс GUI аварийно завершается. Просыпается `killswitch-guard`.
- **Доказательство:** `LoadTargets(state)` при любой ошибке `os.ReadFile` или `json.Unmarshal` молча возвращает пустой срез. `triggerGuard` передаёт его в `guardBlock` → `syncGuard` → `planGuardWFPSync(existing, chunks, metaOK)`. При пустом `chunks` множество `wantKeys` пусто, поэтому `planWFPSync` помещает **все** существующие persistent-фильтры основного провайдера (включая уже предустановленные standby-блоки `max-2`) в `toDelete`, а `syncGuard` коммитит их удаление. Дополнительно кеш `ksSaved` в контроллере не переписывает файл, если список целей в памяти не менялся.
- **Направление исправления:** Возвращать явную ошибку из функции чтения целей для guard. Если файл не читается, повреждён или пуст во время аварийного срабатывания guard, а в WFP уже присутствуют persistent-блокировки основного провайдера, действовать строго fail-closed: не удалять существующие фильтры, а при необходимости перевыпустить их с максимальным весом поверх остаточных dynamic permits (восстановив пути из `providerData` существующих фильтров или резервного `killswitch.json`).

### KS-02 [high] — Ошибка установки dynamic permits в `Arm` снимает все persistent-блокировки
- **Где:** `ashgate-src/internal/killswitch/wfp_windows.go:1586-1593`, `ashgate-src/internal/gui/killswitch.go:612-627` (PR #38).
- **Сценарий:** BFE отклоняет открытие динамической сессии, добавление dynamic soft permit или её коммит (временный сбой/перегрузка/перезапуск BFE) во время активного захвата при запущенном guard.
- **Доказательство:** `Arm` заворачивает ошибку шага 1 в `NewDynamicArmError(err)`. В `armOrFallbackLocked` ветка `IsDynamicArmError(err)` проверяет `stillRunning && c.guardStop != nil`, логирует предупреждение и вызывает `fw.Unblock()` (удаляющий все persistent-фильтры основного провайдера), после чего устанавливает `c.ksClean = true` и возвращает `nil`. Это также позволяет `syncKill()` очистить `transferProvider` и сбросить `updateResume`.
- **Направление исправления:** Не приравнивать деградацию pre-arm к полностью чистому состоянию `ksClean = true`: отражать деградацию в статусе/телеметрии, планировать повторные попытки `Arm` с бэкоффом до восстановления pre-arm и не снимать persistent-защиту при кратковременной ошибке BFE без подтверждения, что dynamic session действительно неподдерживаема средой.

### KS-03 [high] — Аварийное завершение перехвата WinDivert не ждёт отзыва dynamic permits WFP
- **Где:** `ashgate-src/internal/runtime/run_windows.go:230-252, 307-313, 343-349`, `ashgate-src/internal/gui/server.go:2020-2029`, `ashgate-src/internal/gui/killswitch.go:783-810`.
- **Сценарий:** Активен туннель с pre-arm (standby `max-2` + dynamic permits `max-1`). Происходит ошибка чтения в `readEvents` (`sockH`/`flowH`) или `recvNet` (`netH`), либо одновременно фоновый `syncKill()` удерживает `c.ksMu`.
- **Доказательство:** При ошибке `recvNet` (строки 346–347) и `readEvents` (строки 309–310) сразу после `s.setErr(...)` вызывают `cancel()`, запуская teardown (`netH.Shutdown`, `netH.Close`, `windivert.StopDriver()`). Основной процесс при этом жив (guard не срабатывает), а `gui.session-watch` реагирует на `<-sess.Failed()` асинхронно и вызывает `blockNow()`, который сначала ждёт захват `c.ksMu.Lock()` и только затем вызывает `fw.Disarm()`. Барьера между `Disarm()` и закрытием `netH` нет.
- **Направление исправления:** Ввести синхронный callback/барьер закрытия dynamic permits (`fw.Disarm()`) непосредственно перед закрытием `netH` и выгрузкой драйвера WinDivert в teardown-пути сессии, причём без ожидания тяжёлого `c.ksMu` (сам `wfpBackend.Disarm()` синхронизирован собственным коротким мьютексом).

### KS-04 [high] — Повторная синхронизация после отключения удаляет пути динамически обнаруженных приложений
- **Где:** `ashgate-src/internal/gui/server.go:2048-2053, 2156-2161`, `ashgate-src/internal/gui/killswitch.go:81-129, 304-333, 751-753`, `ashgate-src/internal/killswitch/wfp_windows.go:664-703`.
- **Сценарий:** Приложение защищено правилом по имени/маске (или автосопоставлением), но находится в нестандартной директории (portable/user-папка, отсутствует в `InstalledApps`). При активном туннеле оно обнаружено и защищено. Пользователь останавливает туннель, закрывает приложение, а спустя ≥15 с запускает его снова.
- **Доказательство:** При остановке сессии контроллер сбрасывает `c.ksDiscovered = nil` (строки 2050, 2158). На следующем 15-секундном тике `ksLoop` вызывает `syncKill()` → `resolveKillTargets(nowCfg)`, который не читает `AutoMatches` остановленной сессии и не учитывает уже заблокированные пути из `fw.Blocked()`/`LoadTargets`. Поскольку процесс закрыт и отсутствует в `InstalledApps`, его путь пропадает из `paths`, и `planWFPSync` удаляет его persistent-фильтр.
- **Направление исправления:** Сохранять обнаруженные исполняемые пути в привязке к идентификатору/сигнатуре правила конфига и сохранять их в наборе целей `resolveKillTargets` при остановленном захвате вплоть до удаления/отключения правила или ручного сброса пользователем.

### KS-05 [high] — Неудачное возобновление после update/takeover замораживает всю синхронизацию KS
- **Где:** `ashgate-src/internal/gui/host_windows.go:200-221, 395-404`, `ashgate-src/internal/gui/killswitch.go:669-671, 754-761`, `ashgate-src/internal/gui/server.go:1913-1921`.
- **Сценарий:** После обновления или takeover новый GUI запускается с `c.updateResume = true` и вызывает фоновый `h.ctrl.start()`. Запуск движка падает с ошибкой (например, конфликт WinDivert/драйвера или ошибка конфига). Пользователь меняет правила, добавляет новое приложение с KS или отключает KS.
- **Доказательство:** В начале `syncKill()` стоит условие `if c.updateLeaving || (c.updateResume && !running) { return nil }` (строка 669), а сброс `c.updateResume = false` происходит только в строке 759 при `running && err == nil && c.ksClean`. При неуспешном старте `running` остаётся `false`, и все последующие вызовы `syncKill()` молча ничего не делают.
- **Направление исправления:** Сбрасывать `updateResume` при завершении попытки автозапуска `h.ctrl.start()` с ошибкой (и при явном изменении пользователем правил или переключателя KS), немедленно выполняя fail-closed синхронизацию WFP по актуальному конфигу и снимая устаревшие временные фильтры только после фиксации актуальной защиты.

### KS-06 [high] — Глобальный RU resolved-кэш по IP выпускает не-RU трафик на общие CDN напрямую
- **Где:** `ashgate-src/internal/engine/dns.go:970-1035`, `ashgate-src/internal/engine/engine.go:1320-1359`, `ashgate-src/internal/rubypass/resolved.go:228-252`.
- **Сценарий:** Любой процесс резолвит RU-домен, размещённый на общем зарубежном CDN (например, Cloudflare/CloudFront/Akamai/Fastly), и его IP попадает в `e.ruResolved`. Затем защищённый браузер (использующий собственный DoH или уже закэшировавший DNS) либо другое защищённое приложение открывает соединение на этот же CDN-IP к иностранному домену без наблюдаемого движком plaintext DNS-ответа на порту 53.
- **Доказательство:** `e.ruResolved.LookupAt` индексируется строго по `netip.Addr` без учёта процесса, порта и фактического домена. Конфликт-детектор (`nonRUDomain`) срабатывает только если движок наблюдал оба DNS-ответа. В `engine.go:1325-1358` совпадение `lookupRUResolvedIP(dstAddr)` переводит поток в `ActionPass` (`RUBypassed: true`) независимо от `dec.KillSwitch`.
- **Направление исправления:** Сохраняя RU-защиту, не полагаться на глобальный IP-кэш вслепую для общих CDN: учитывать домен (SNI/Host) там, где он доступен, либо ограничивать действие записи `ruResolved` процессом/коротким окном после наблюдаемого системного резолва и не кэшировать IP из известных диапазонов общих зарубежных CDN без доменного подтверждения.

### KS-07 [high] — Кэш `directUDP` не переклассифицируется при истечении DNS TTL и RU/non-RU конфликте
- **Где:** `ashgate-src/internal/engine/engine.go:1106-1115, 1345`, `ashgate-src/internal/engine/direct.go:31-45`, `ashgate-src/internal/engine/udp.go:332-350`, `ashgate-src/internal/engine/ru_stats.go:329-347`.
- **Сценарий:** UDP/QUIC/STUN поток получил прямой маршрут через `ruResolved` и попал в `e.directUDP`. Далее истекает DNS TTL либо движок обнаруживает на этом IP иностранный домен (конфликт CDN). Приложение продолжает слать пакеты с того же сокета.
- **Доказательство:** При каждом пакете `e.directUDP.get(key)` переносит запись из `old` в `cur`, бесконечно продлевая срок её жизни через `rotate()` (каждые 2 минуты). В `noteDNSAnswer` при конфликте вызывается только `logRUIPConflict`, без очистки соответствующих записей в `directUDP`/`directTCP`.
- **Направление исправления:** Инвалидировать соответствующие записи `directUDP`/`directTCP` по целевому IP при регистрации RU/non-RU конфликта в `noteDNSAnswer` и хранить срок истечения (TTL) для RU-resolved записей в кэше прямых потоков, чтобы по его окончании поток обязательно проходил повторную классификацию.

### KS-08 [high] — Системный DoH Windows вне статического списка `dohServers` уходит напрямую
- **Где:** `ashgate-src/internal/engine/dns.go:303-333`, `ashgate-src/internal/engine/engine.go:1244-1251, 1392-1403`.
- **Сценарий:** В настройках сети Windows задан DoH-резолвер, IP которого отсутствует в захардкоженной карте `dohServers` из 20 адресов (например, NextDNS, Control D, Mullvad DNS, OpenDNS, DoH провайдера, кастомный корпоративный/домашний DoH).
- **Доказательство:** Ветка системного зашифрованного DNS (`engine.go:1248`) проверяет `encryptedDNS(h)`, которая возвращает `true` только для порта 853 или точного совпадения `dst` с `dohServers`. Остальной трафик `svchost.exe`/PID 4 на порт 443 проваливается в `default: no matching rule -> ActionPass`.
- **Направление исправления:** Подтягивать список сконфигурированных системных DNS/DoH-серверов из конфигурации сетевых интерфейсов/реестра Windows и добавлять их в множество перехватываемых DoH-адресов (с сохранением блокировки RU DoH/DoT и маршрутизации остальных через туннель).

### KS-09 [high] — WFP kill switch не перекрывает делегированный системный DNS (`svchost.exe`/PID 4) при остановленном перехвате
- **Где:** `ashgate-src/internal/killswitch/wfp_windows.go:88-93, 1272-1298`, `ashgate-src/internal/gui/killswitch.go:136-206`, `ashgate-src/internal/engine/engine.go:1230-1251`.
- **Сценарий:** Перехват WinDivert остановлен (отключение, пауза, краш), WFP-фильтры активны для защищённого приложения. Приложение в фоне пытается переподключиться и вызывает системный резолвер (`getaddrinfo`).
- **Доказательство:** WFP-фильтры ограничивают трафик строго по `FWPM_CONDITION_ALE_APP_ID` для бинарников из `killTargets`. Сам DNS-запрос отправляется не из процесса приложения, а службой DNS Client (`svchost.exe` / PID 4), которой в WFP-фильтрах нет.
- **Направление исправления:** Для архитектуры per-app kill switch это системное ограничение Windows (полная блокировка `svchost.exe` сломала бы незащищённые приложения); рекомендуется явно документировать это ограничение в UI/документации и рассмотреть опциональный строгий режим блокировки/изоляции системного DNS (UDP/TCP 53, DoT/DoH) на время простоя туннеля при активном KS.

### KS-10 [high] — E2E-тесты `netchange`, `connectivity` и `processes` игнорируют ошибку `pktmon`
- **Где:** `ashgate-src/e2e/netchange_test.go:72`, `connectivity_test.go:178, 314`, `processes_test.go:202, 263, 326`, `harness/pktmon.go:80-105`.
- **Сценарий:** В ходе E2E-прогона `pktmon stop`, `etl2pcap` или `ReadPcapng` завершается с ошибкой.
- **Доказательство:** Все перечисленные тесты вызывают `pkts, _ := c.Stop()`, отбрасывая ошибку. `harness.Filter(nil, harness.ToTestNet())` возвращает пустой срез, и проверка на утечку проходит успешно.
- **Направление исправления:** Проверять и проваливать тест при любой ненулевой ошибке `c.Stop()`, как это уже сделано в `e2e/leaks_test.go`, плюс валидировать ненулевой контрольный трафик/маяк захвата там, где это возможно.

### KS-11 [high] — E2E crash-тесты не нагружают сеть в сам момент убийства процесса и коммита WFP
- **Где:** `ashgate-src/e2e/leaks_test.go:764-838`, `ashgate-src/e2e/processes_test.go:183-218`.
- **Сценарий:** Основной процесс `ashgate.exe` убивается через `taskkill /F`, пока защищённые приложения активно открывают новые TCP/UDP/DNS-соединения.
- **Доказательство:** В обоих тестах активные попытки подключения (`RunClient`) запускаются только после `waitKillRules`, когда WFP-фильтры уже подтверждены. В момент самого `taskkill` и переключения WFP непрерывного генератора новых SYN/UDP/DNS-потоков нет.
- **Направление исправления:** Запускать непрерывный высокочастотный генератор новых TCP/UDP/DNS-соединений от защищённых приложений до `taskkill /F` и останавливать его только после подтверждения WFP-блокировки, проверяя по `pktmon` строго нулевые утечки именно в интервале краша.

### KS-12 [high] — Перезагрузка, boot-time защита и сон/пробуждение покрыты только моками
- **Где:** `ashgate-src/internal/killswitch/killswitch_test.go:165-178`, `wfp_grouping_windows_test.go:638-653`.
- **Сценарий:** Загрузка ОС с persistent-фильтрами до запуска BFE/GUI (автозапуск через `LogonTrigger`), либо выход системы из сна/гибернации.
- **Доказательство:** Юнит-тесты проверяют только восстановление состояния на `mockBackend`. Отдельные `FWPM_FILTER_FLAG_BOOTTIME` фильтры в коде не создаются (только `PERSISTENT`), а реального VM-теста с перезагрузкой и сном/пробуждением нет.
- **Направление исправления:** Оценить добавление boot-time фильтров (или задокументировать границу старта BFE) и добавить E2E-сценарий в VM с проверкой сохранности persistent-фильтров после перезагрузки и поведения после смены питания/пробуждения.

### KS-13 [medium] — Деинсталлятор (`installer.iss`) не контролирует успешность `ashgate.exe cleanup`
- **Где:** `installer.iss:84-87`, `ashgate-src/internal/app/app.go:221-250`, `ashgate-src/internal/killswitch/wfp_windows.go:2075-2099`.
- **Сценарий:** При удалении Ashgate окно не успело закрыться, BFE временно недоступен или RPC rundown динамической сессии длится дольше 6×50 мс (300 мс).
- **Доказательство:** `runCleanup` возвращает код `1`, однако секция `[UninstallRun]` запускает `ashgate.exe cleanup` без проверки кода возврата (несмотря на комментарий в `app.go:226`) и без повторной проверки оставшихся WFP-объектов.
- **Направление исправления:** Проверять код возврата `cleanup` в коде Inno Setup (`CurUninstallStepChanged`), увеличивать окно ожидания rundown/повторов при очистке и явно предупреждать пользователя или прерывать удаление, если persistent-фильтры не сняты.

### KS-14 [medium] — `cleanupAshgateOnce` удаляет sublayer по GUID без проверки владельца
- **Где:** `ashgate-src/internal/killswitch/wfp_windows.go:378-399, 2101-2141` (коммит `7226efd`).
- **Сценарий:** В системе присутствует sublayer с `AshgateSubLayerGUID`, принадлежащий другому провайдеру; затем запускается `Cleanup()`.
- **Доказательство:** В обычном `Arm`/`Block` проверка `ownedSubLayer` выполняется внутри `fwpmSubLayerGetSpec0`, а `cleanupAshgateOnce` напрямую вызывает `fwpmSubLayerDeleteByKey0(engine, &slKey)` внутри общей транзакции удаления фильтров и провайдера.
- **Направление исправления:** Перед удалением sublayer в `cleanupAshgateOnce` проверять принадлежность через `fwpmSubLayerGetSpec0`/`ownedSubLayer` и не пытаться удалять чужой sublayer, чтобы гарантированно закоммитить удаление собственных фильтров.

### KS-15 [medium] — Ошибка закрытия динамической сессии скрывается в `Disarm()`
- **Где:** `ashgate-src/internal/killswitch/wfp_windows.go:321-325, 1463-1482` (PR #38).
- **Сценарий:** `FwpmEngineClose0(b.dynEngine)` возвращает ошибку во время `Disarm()`.
- **Доказательство:** `fwpmEngineClose0` отбрасывает результат системного вызова, `closeDynamicLocked` обнуляет `b.dynEngine`, и `Disarm()` всегда возвращает `nil`. (Частично смягчается тем, что последующий `Block()` ставит `max`-весовые фильтры поверх `max-1`.)
- **Направление исправления:** Возвращать ошибку из `fwpmEngineClose0` и пробрасывать её из `Disarm()`, логируя сбой и принудительно переводя контроллер в немедленный `max`-весовой `Block()`.

### KS-16 [medium] — LLMNR, mDNS, NetBIOS и non-53 link-local проходят `destinationBypass` до проверки KS
- **Где:** `ashgate-src/internal/engine/engine.go:1134-1142, 1769-1777`.
- **Сценарий:** Защищённое приложение или системный стек обращается к multicast (224.0.0.251:5353, 224.0.0.252:5355), broadcast (NetBIOS 137–139) или link-local адресу не на 53 порту (включая link-local DoT на 853).
- **Доказательство:** `destinationBypass` выполняется в самом начале `decide()` до поиска процесса и правил и безусловно возвращает `ActionPass` для multicast/broadcast и non-53 link-local.
- **Направление исправления:** Исключить link-local порт 853 (DoT/DoQ) из `destinationBypass` аналогично порту 53 и рассмотреть блокировку/ограничение LLMNR (5355), mDNS (5353) и NetBIOS (137–139) для процессов с включённым KS.

### KS-17 [medium] — ICMP, ICMPv6 и IP-протокол 41 (6to4/ISATAP) не охвачены фильтром WinDivert
- **Где:** `ashgate-src/internal/runtime/filter.go:14-20`, `ashgate-src/internal/runtime/run_windows.go:114`.
- **Сценарий:** При активном перехвате защищённое приложение (или сетевой стек по его инициативе) генерирует ICMP/ICMPv6 (ping, traceroute, PMTU) или IPv6-over-IPv4 (протокол 41).
- **Доказательство:** `netFilter` ограничивает перехват условием `(tcp or udp)`. Поскольку при активном захвате WFP-блокировки прикрыты dynamic permits, пакеты вне TCP/UDP выходят на физический интерфейс без оценки правил и KS.
- **Направление исправления:** Для приложений с активным KS рассмотреть блокировку исходящего ICMP/ICMPv6 и протокола 41 либо через отдельные WFP-фильтры (без ослабления loopback/DHCP), либо расширением перехвата/фильтрации с аккуратной оценкой производительности.

### KS-18 [medium] — Автосопоставление исключает любой `msedgewebview2.exe` из `proxy`-профилей
- **Где:** `ashgate-src/internal/rubypass/apps.go:120-125`, `ashgate-src/internal/engine/auto.go:757-776`, `ashgate-src/internal/engine/engine.go:1392-1403`.
- **Сценарий:** Зарубежное приложение с правилом `proxy` + KS использует встроенный WebView2, процесс которого не попадает под прямое наследование по родителю/папке и зависит от `autoMatcher`.
- **Доказательство:** `msedgewebview2.exe` жёстко внесён в `russianExactApps`, а `autoMatcher.rankOf` сразу возвращает `0, ""` для любых процессов с `rubypass.IsRussianApp(...)` при `prof.action == "proxy"`. В результате трафик WebView2 уходит напрямую без KS.
- **Направление исправления:** Не приравнивать общий системный компонент `msedgewebview2.exe` к безусловно российским приложениям в `russianExactApps`, а определять его принадлежность по хост-процессу/аргументам командной строки (`--user-data-dir`, родительский процесс/подпись хоста): при российском хосте оставлять прямой доступ (RU-защита), при защищённом зарубежном хосте — маршрутизировать через туннель с наследованием KS.

### KS-19 [medium] — RU DNS-сервер в `dns.servers` не блокируется при маршрутизации через туннель
- **Где:** `ashgate-src/internal/engine/engine.go:1449-1463, 1583-1591`, `ashgate-src/internal/engine/dns.go:893-934`, `ashgate-src/internal/engine/ru_protection_test.go:939-970`.
- **Сценарий:** Пользователь указал российский IP (например, `77.88.8.8:53`) в `dns.servers` при `dns.mode == "proxy"`, а защищённое приложение делает DNS-запрос к иностранному резолверу (`1.1.1.1:53`).
- **Доказательство:** Ветка перенаправления `forcedDNS` (`pickForeignDNS`) срабатывает только если *исходный* адрес запроса российский. Иначе `startTCP`/`startUDP` вызывают `e.pickDNS(snap)`, который выбирает сервер из `snap.dnsServers` без фильтрации RU-IP; далее код фиксирует нарушение (`recordRUViaProxy`), но отправляет пакет через туннель на RU-резолвер.
- **Направление исправления:** При включённой RU-защите фильтровать российские IP в `pickDNS` (использовать логику `pickForeignDNS` с откатом на `DefaultDNSServers`), а также валидировать/предупреждать при сохранении конфига, чтобы российский резолвер не получал трафик с выходного IP моста.

### KS-20 [medium] — Ошибка `stopOwner` при takeover после `ProtectTransfer` оставляет фильтры `transferProvider` без владельца
- **Где:** `ashgate-src/internal/gui/takeover_windows.go:108-138`, `ashgate-src/internal/gui/instance_windows.go:43-56`, `ashgate-src/internal/gui/killswitch.go:754-758`.
- **Сценарий:** Старый GUI уже работает и успел выполнить первую синхронизацию (обнулив `c.hooks.finishTransfer = nil`). Новый экземпляр GUI в `claimInstance` → `takeOver` → `stopOwner` вызывает `protect()` (`ProtectTransfer`), затем получает ошибку на `SetEvent`, `WaitForSingleObject` или `TerminateProcess` и завершается с ошибкой.
- **Доказательство:** При отказе после `protect()` новый процесс не снимает `transferProvider`, а старый GUI уже занулил `finishTransfer` в строке 756 и при обычных `syncKill()` работает только с `AshgateProviderGUID`, не трогая `transferProvider`.
- **Направление исправления:** При подтверждённой неудаче takeover (когда старый процесс остался жив и новый процесс выходит, отпуская `transferMutex`) вызывать `FinishTransfer` на откате либо не обнулять `finishTransfer` в старом контроллере навсегда (периодически или при `syncKill` проверять отсутствие `transferMutex` и убирать зависшие `transferProvider`-фильтры, пока захват старого владельца подтверждённо активен).

### KS-21 [medium] — Ошибка/таймаут остановки legacy-службы при обновлении оставляет временную блокировку без владельца
- **Где:** `ashgate-src/internal/gui/update_windows.go:77-115`, `ashgate-src/internal/update/helper_windows.go:286-311`, `ashgate-src/internal/service/service_windows.go:134-149`.
- **Сценарий:** В системе осталась активная legacy-служба (например, не удалилась при `retireService` или запущена вручную; конфигурация без KS). Пользователь запускает обновление через GUI: GUI устанавливает временную persistent-блокировку на все proxy-приложения и закрывается, а helper получает ошибку/таймаут в `service.Stop()`.
- **Доказательство:** В `helper_windows.go:286-290` ошибка `service.Stop()` приводит к немедленному `return`, минуя `Unblock()` в строке 307. Служба продолжает работать, но не управляет WFP, а GUI уже завершён.
- **Направление исправления:** Если `service.Stop()` не удался и проверка `ActiveService(...)` подтверждает, что служба продолжает штатно перехватывать трафик (и в конфиге нет постоянного KS), снимать временную блокировку обновления перед выходом helper либо запускать GUI для восстановления управления.

### KS-22 [medium] — `ReadPcapng` молча обрывает чтение при любой ошибке парсинга
- **Где:** `ashgate-src/e2e/harness/pktmon.go:132-157`.
- **Сценарий:** Ошибка чтения блока возникает в середине pcapng-файла (до момента потенциальной утечки).
- **Доказательство:** В цикле `ReadPacketData()` любая не-`EOF` ошибка обрабатывается простым `break`, после чего функция возвращает накопленные до обрыва пакеты и `nil`.
- **Направление исправления:** Различать штатный усечённый финальный блок в конце файла (проверяя позицию/остаток потока и тип ошибки `io.ErrUnexpectedEOF`) и реальные ошибки повреждения в середине захвата, возвращая ошибку в тест.

### KS-23 [medium] — Частичное покрытие QUIC, WebRTC, DoT и дополнительных каналов в E2E
- **Где:** `ashgate-src/e2e/leaks_test.go:358-380`, `harness/pktmon.go:219-279`, `engine/leaks_test.go:132-160`.
- **Доказательство:** QUIC проверяется сырым UDP/443 с логированием результата без ассерта успеха, STUN тестируется без полноценного WebRTC ICE, отсутствуют E2E-сценарии для LLMNR, NetBIOS, mDNS, SMHNR, ICMP/ICMPv6, Teredo/6to4 и реального DoT, а `pktmon.go` декодирует DNS только на порту 53.
- **Направление исправления:** Расширить E2E-матрицу (см. раздел 5) и добавить разбор/обнаружение пакетов на портах 853, 5353, 5355, 137–139, ICMP и IP-протокола 41 в `harness/pktmon.go`.

### KS-24 [medium] — `Uninstall` и `UpgradeFromPrevious` не полностью доказывают очистку и непрерывность защиты
- **Где:** `ashgate-src/e2e/install_test.go:342-361`, `e2e/upgrade_test.go:70-143`, `gui/update_protection_test.go:11-35`.
- **Доказательство:** `Uninstall` лишь логирует отсутствие исходных WFP-фильтров (`t.Logf`), не проваливая тест. `UpgradeFromPrevious` не ведёт `pktmon`-захват во время обновления и не проверяет WFP-состояние после перехода; one-click update и takeover не проверены сквозным E2E под живым трафиком.
- **Направление исправления:** Сделать предусловия `Uninstall` жёсткими (`t.Fatalf`) и добавить сквозные E2E-проверки с `pktmon` и `InspectWFP` для upgrade, one-click update и takeover.

### KS-25 [medium] — Отсутствуют сквозные E2E-тесты конкуренции с чужими WFP-политиками и параллельных переходов
- **Где:** `ashgate-src/internal/killswitch/wfp_grouping_windows_test.go:863-979`, `gui/killswitch_test.go:1843-2075`, `e2e/leaks_test.go:1139-1305`.
- **Доказательство:** Арбитраж sublayer/приоритетов, отказы BFE и гонки start/stop/save/rule-change проверены на юнит-моках, но без сквозного E2E-теста с реальным BFE и непрерывным трафиком.
- **Направление исправления:** Добавить E2E-сценарии переключения правил/профиля/KS во время активного трафика и тест поведения при наличии конкурирующего WFP-фильтра/субслоя в тестовой VM.

### Опровергнутая находка субагента A1 (зафиксировано для прозрачности)
- **Утверждение A1:** После обновления legacy-службы `update/helper_windows.go:305-311` вызывает `Unblock()` без восстановления prearm/guard, оставляя приложения с включённым KS без защиты после остановки службы.
- **Почему опровергнуто:** В `ashgate-src/internal/service/service_windows.go:190` служба перед запуском перехвата вызывает `runtime.CheckHeadlessSupport(cfg)` (`ashgate-src/internal/runtime/headless.go:12-30`), который жёстко отклоняет любую конфигурацию с `cfg.KillSwitch == true` или хотя бы одним включённым proxy-правилом с `RuleKillSwitch() == true`. Следовательно, при включённом KS служба не стартует, `ActiveService(...)` возвращает `false`, и `Unblock()` в `helper_windows.go:307` не вызывается.

---

## 4. Что проверено и в порядке

### WFP и транзакции (A1)
- Разделение persistent- и dynamic-транзакций в PR #38 корректно: `installStandbyBlocks` завершает транзакцию до операций с динамической сессией (включая no-op и путь ошибки).
- При штатном `Block()` сначала атомарно коммитятся `max`-весовые persistent hard blocks, и только затем закрывается динамическая сессия (`make-before-break`).
- Внутри транзакций синхронизации новые фильтры всегда добавляются **до** удаления устаревших; при ошибках выполняется `FwpmTransactionAbort0`.
- Иерархия весов внутри `AshgateSubLayerGUID` согласована: emergency/transfer = `max`, dynamic soft permit = `max-1`, standby hard block = `max-2`. Dynamic permit не выставляет `CLEAR_ACTION_RIGHT`.
- Условия WFP-фильтров узкие: точное совпадение `ALE_APP_ID` (с проверкой структуры группировки и fallback на одиночные фильтры при `FWP_E_DUPLICATE_CONDITION`) и исключение только `FWP_CONDITION_FLAG_IS_LOOPBACK`. Широких исключений по DHCP, IP VPN-сервера или именам процессов в WFP нет.
- Проверка владения sublayer (`ownedSubLayer`) в обычной синхронизации (`7226efd`) корректно отклоняет чужого владельца.
- Штатный takeover устанавливает аддитивную защиту `transferProvider` до отправки сигнала завершения старому процессу; `FinishTransfer` проверяет отсутствие `transferMutex` внутри транзакции.

### DNS, протоколы и RU-защита (A2)
- Системный DNS UDP/TCP 53 (`sysProxy`) корректно перехватывает `svchost.exe`, PID 4, неизвестного владельца и процессы с недоступным путём.
- Для порта 53 отключены `private` и `link-local` исключения; прямой UDP DNS не кэшируется в `directUDP`.
- IPv4 и IPv6 покрыты на всех 4 ALE-слоях WFP (`ConnectV4/V6`, `RecvAcceptV4/V6`); при отсутствии IPv6-релея IPv6 TCP-соединения защищённых программ отбрасываются.
- Известные системные DoH-адреса и DoT/DoQ (порт 853) маршрутизируются через туннель без fallback в direct при HTTP-прокси; Yandex DoH/DoT и RU DoT блокируются при активной RU-защите.
- Для защищённых приложений с KS запрещён `udpUnsupported=direct`; режим `TCPOnly` отбрасывает не-53 UDP.
- Явные правила процессов и companions имеют приоритет над эвристикой `autoMatcher`; при смене политики кэши (`ruResolved`, `directUDP`, `directTCP`) очищаются.

### Переходы состояний и гонки (A3)
- Штатный `stop()` сериализован `startMu`, выставляет `stopping` и ставит WFP-блокировку **до** `sess.Stop()`; при ошибке блокировки обычное отключение отменяется (fail-closed).
- `start()` перепроверяет поколение конфига (`cfgGen`) под `applyMu` до публикации `c.sess`, исключая преждевременное снятие KS до `Apply`.
- `syncKill()` перепроверяет активность сессии (`captureActiveLocked`: `Running`, `!stopping`, `!closed`, `!Failed`) непосредственно перед `Arm`/`Unblock`.
- Failover и возврат на основной сервер сериализованы `applyMu` и поколениями групп; явного отключения KS или перевода в direct в этих переходах нет.
- Штатный one-click update устанавливает временные блокировки до остановки guard и замораживает правки конфига (`updateLeaving`).
- Headless-режимы `ashgate run` и `ashgate service` явно отвергают конфигурации с KS и подписками 3x-ui (`CheckHeadlessSupport`).

### CI на `main` после PR #38 (A4)
- **Main после #38** (`621ece5`, GitHub Actions run `49308736339`): **11/11 jobs PASS**, `TestLeaks` 27/27 (400,15 с), guard 10/10 (медиана 5 мс, p95/max 8 мс, порог ≤200 мс соблюдён), `DNSBurst` 300/300, unit с `-race` — 1296 тестов (3 пропуска вне KS), Xray — 225 тестов PASS.
- **Финальный коммит PR #38** (`7226efd`, run `49286618386`): **11/11 jobs PASS**, `TestLeaks` 27/27 (405,06 с), guard 10/10 (медиана 5 мс, p95/max 6 мс).
- Для сравнения: на предыдущем `main` (run `49246695588`) `leaks` и `unit` падали (9/10 замеров guard >200 мс, max 275 мс), а в промежуточных коммитах PR #38 (`945d059`, `2795f99`, `7d48844`) фиксировались регрессии, устранённые к `7226efd`.

---

## 5. Пробелы в тестах и какие тесты стоит добавить

1. **Обязательная проверка ошибок захвата `pktmon` и целостности `pcapng` (закрывает KS-10, KS-22):**
   - Превратить все `pkts, _ := c.Stop()` в `netchange_test.go`, `connectivity_test.go`, `processes_test.go` в жёсткую проверку ошибки с провалом теста.
   - В `ReadPcapng` добавить юнит-тест на повреждённый блок в середине файла (должна возвращаться ошибка, а не тихий `nil`).
2. **Crash-тест под непрерывным потоком новых соединений (закрывает KS-11):**
   - В `TestLeaks/KillSwitchKillMainPID` и `CrashRecovery` держать параллельный генератор новых TCP SYN, UDP и DNS-запросов защищённых приложений до, во время и после `taskkill /F`, требуя 0 утечек по `pktmon` за всё окно переключения (без ослабления порога `apply_ms ≤ 200 ms`).
3. **Юнит-тесты fail-closed деградаций WFP и контроллера (закрывает KS-01..KS-05, KS-14, KS-15, KS-20, KS-21):**
   - `guard`: повреждённый/отсутствующий/пустой `killswitch-targets.json` при уже установленных standby-фильтрах (должен сохранять защиту, не удалять фильтры).
   - `gui`: ошибка `IsDynamicArmError` в `Arm`, гонка `sess.Failed()` при занятом `ksMu`, очистка/сохранение `ksDiscovered` после `stop()` + тик `ksLoop`, сбой `start()` при `updateResume == true`, отказ `stopOwner` после `ProtectTransfer`, отказ `service.Stop()` в `update/helper`.
   - `killswitch`: `cleanupAshgateOnce` при чужом владельце sublayer; ошибка `FwpmEngineClose0` в `Disarm()`.
4. **Юнит- и E2E-тесты обходных каналов и RU-bypass (закрывает KS-06..KS-08, KS-16..KS-19, KS-23):**
   - Конфликт общего CDN в `ruResolved` при доступе второго защищённого процесса без наблюдаемого DNS:53 (например, через DoH/кэш).
   - Истечение DNS TTL и RU/non-RU конфликт при активном `directUDP` потоке (проверка немедленной переклассификации).
   - Кастомный системный DoH-резолвер вне `dohServers`; link-local порт 853; ICMP/ICMPv6 и протокол 41 при активном KS; WebView2, запущенный зарубежным защищённым приложением; `dns.servers` с RU IP при включённой RU-защите.
   - E2E с реальным HTTP/3 (QUIC), WebRTC ICE, DoT (853), LLMNR/mDNS/NetBIOS и расширением декодера `pktmon` за пределы порта 53.
5. **Сквозные E2E-тесты жизненного цикла (закрывает KS-12, KS-24, KS-25):**
   - `Uninstall` с жёстким `t.Fatalf` на отсутствие предусловий (наличие WFP-фильтров и задачи автозапуска до удаления) и проверкой неуспешного `cleanup`.
   - `UpgradeFromPrevious`, one-click update и takeover с активным `pktmon`-захватом, живым трафиком защищённого приложения и полной проверкой `InspectWFP` до, во время и после перехода.
   - Параллельное переключение правил/профилей/KS во время активного трафика и тест с конкурирующим WFP-субслоем/фильтром в VM.
   - VM-тест переживания перезагрузки (сохранность persistent-фильтров и отсутствие утечки при раннем запуске приложения до старта GUI) и сценарий сна/пробуждения.

---

## 6. Что не удалось проверить и что для этого нужно

- **Фактическое поведение Windows BFE/WFP и длительность гонок в реальной среде:** тайминги RPC rundown динамических сессий при аварийной смерти процесса, поведение `FwpmEngineClose0` при сбое/перезапуске BFE, арбитраж с реальными сторонними VPN/AV-фильтрами и реальное окно утечки при ошибке `readEvents`/`recvNet` на живом драйвере WinDivert. *Что нужно:* запуск специализированных E2E-сценариев в изолированной Windows VM (после освобождения VM `T3Code`).
- **Перезагрузка, ранний старт ОС до BFE/входа пользователя и сон/гибернация (`WM_POWERBROADCAST`):** текущие persistent-фильтры (без `BOOTTIME`) и автозапуск GUI по `LogonTrigger` невозможно проверить статически на предмет утечек в окне загрузки и сразу после пробуждения. *Что нужно:* VM-тесты с реальным reboot, ранним запуском защищённого сервиса/задачи и переходом в sleep/hibernate с внешним захватом пакетов на стороне хоста/шлюза.
- **Сетевые обходные каналы уровня ОС:** SMHNR на нескольких физических сетевых адаптерах, поведение системного DNS-кэша Windows, кастомные DoH-шаблоны Windows, реальные пакеты ICMP/PMTU/traceroute, Teredo/6to4/ISATAP, IPv4-only туннель при наличии IPv6-маршрута, а также утечка WebRTC ICE-кандидатов внутри сигнализации. *Что нужно:* тестовый стенд в VM с двумя NIC, IPv6-шлюзом и внешним pcap-захватом вне гостевой ОС.
- **Локальный прогон юнит-тестов:** по строгим ограничениям аудита локальные прогоны и любые обращения к WFP/BFE на хосте не выполнялись (пакет `killswitch` содержит live-инспекцию WFP); использованы свежие результаты CI с `-race` на коммите `621ece5`.

---

## 7. Исправлено 14.12 (ветка `fix/killswitch-high-2026-12-14`)

В рамках первого этапа исправлений закрыты 4 подтверждённые `high`-находки: **KS-01, KS-02, KS-05, KS-06**. Остальные находки (`KS-03`, `KS-04`, `KS-07`…`KS-12` и все `medium`) намеренно не затрагивались и перенесены на следующий этап; проверено, что ни одна из них не ухудшилась.

### KS-01 — Fail-closed восстановление в `killswitch-guard` при ошибке чтения `killswitch-targets.json`
- **Причина:** `LoadTargets` (`internal/killswitch/guard.go`) проглатывал ошибки чтения/JSON и возвращал `nil`, а `planGuardWFPSync` (`internal/killswitch/wfp_windows.go`) при пустом наборе целей планировал удаление всех действующих persistent-фильтров основного провайдера.
- **Инвариант:** никакая ошибка чтения/парсинга `killswitch-targets.json` (и никакой пустой список при наличии persistent-фильтров в WFP) не удаляет действующие блокировки; при наличии остаточных dynamic permits существующие standby-блокировки поднимаются до `max`-веса.
- **Фикс:** добавлен `loadTargets` с явным возвратом ошибки (`guard.go`), резервное чтение `killswitch.json` (`state`) и возврат ошибки при отсутствии защиты в `triggerGuard` (`guard_windows.go`), признак `targetsFallback` (`block_stats.go`) и ветка `planGuardRecovery` в `planGuardSync` / `syncGuard` (`wfp_windows.go`), которая сохраняет/продвигает существующие persistent-фильтры до `max`-веса поверх остаточных dynamic permits, обеспечивает метаданные при `!metaOK` и возвращает сохранённые пути в `applied`.
- **Тесты:** до фикса воспроизведено падением `TestPlanGuardWFPSyncEmptyTargetsPreservesExistingBlocks` (`wfp_grouping_windows_test.go`), `TestTriggerGuardCorruptTargetsFallsBackToStateFile` и `TestTriggerGuardMissingBothFilesReturnsError` (`guard_windows_test.go`); после фикса все тесты `internal/killswitch` (включая `-race`) и `go vet` зелёные.
- **Результат адверсариального ревью (Gemini 4 Hydrogen):** существенных дефектов fail-open/вечной блокировки/`FWP_E_WRONG_SESSION` не найдено; выявлено и сразу исправлено замечание с пустым `applied` при восстановлении из `existing` (чтобы `Firewall.Block` не перезаписывал `killswitch.json` пустым списком).

### KS-02 — Fail-closed обработка `IsDynamicArmError` в `armOrFallbackLocked`
- **Причина:** при ошибке установки dynamic soft permits (`IsDynamicArmError`) контроллер (`internal/gui/killswitch.go`) вызывал `fw.Unblock()`, снимая все persistent-блокировки и выставляя `c.ksClean = true` (что также преждевременно запускало `finishTransfer` и сбрасывало `updateResume`).
- **Инвариант:** ошибка `Arm` (включая `IsDynamicArmError`) никогда не вызывает `fw.Unblock()` и не выставляет `c.ksClean = true`; контроллер вызывает `fw.Disarm()`, сохраняет persistent-блокировки, фиксирует `c.ksErr`, повторяет попытку в `ksLoop` и штатно разблокирует приложения при отключении KS пользователем.
- **Фикс:** удалён fail-open откат `fw.Unblock()` из `armOrFallbackLocked` (`internal/gui/killswitch.go`), уточнены комментарии (`internal/gui/killswitch.go`, `internal/killswitch/killswitch.go`), обновлён старый подтест `TestPrearmSyncKill/DynamicArmErrorFailsClosedWithLiveGuardAndCapture`.
- **Тесты:** до фикса баг воспроизведён падением `TestKS02DynamicArmErrorFailsClosed` (3 подтеста: сохранение persistent-блоков, восстановление при следующем успешном `Arm`, чистое снятие при выключении KS); после фикса все тесты `internal/gui` (включая `-race`) и `go vet` зелёные.
- **Результат адверсариального ревью (Gemini 4 Hydrogen):** выявлены 2 реальных граничных случая — (1) в `blockFast()` при `!killWanted(cfg)` проверялось только `fw.Armed()` (исправлено на `!c.updateLeaving && (!c.ksClean || len(fw.Blocked()) > 0 || fw.Armed())`, чтобы после `DynamicArmError` не оставались standby-фильтры при `WM_ENDSESSION`), (2) `stop()` после `DynamicArmError` при `updateResume == true` попадал в ранний выход `syncKill()` — включено и закрыто в KS-05.

### KS-05 — Сброс `updateResume` при ошибке запуска и остановке сессии
- **Причина:** при ошибке фонового `controller.start()` (или при `stop()`/падении сессии после неуспешного `Arm`) флаг `c.updateResume` оставался `true`, из-за чего все последующие `syncKill()` выходили по `if c.updateLeaving || (c.updateResume && !running) { return nil }`, не применяя новые правила KS и не снимая временные блокировки.
- **Инвариант:** `updateResume` удерживает временные блокировки строго до завершения попытки старта; при ошибке `start()` или при остановке/завершении уже запущенной сессии `updateResume` сбрасывается под `ksMu` с немедленной fail-closed синхронизацией (`finishTransfer` вызывается только при успешной фиксации постоянных правил; `updateCaptureReady()` при ошибке старта остаётся `false`).
- **Фикс:** добавлен `clearUpdateResume()` в `internal/gui/server.go`, вызываемый на ошибочных возвратах `start()` (`startSession` / `applyErr` при `!closed`, с последующим `syncKill()`), в `stopLocked()` перед `stopBlock()` и в `session-watch` перед `syncKill()` при завершении сессии. Порядок мьютексов `startMu -> saveMu -> applyMu -> ksMu -> c.mu` сохранён; `updateLeaving` не затронут.
- **Тесты:** до фикса баг воспроизведён падением `TestKS05UpdateResumeUnsticksOnFailureAndStop` (`internal/gui/update_protection_test.go`, 3 подтеста: ошибка старта + смена правил/выключение KS, ошибка старта + ошибка `Block()` fail-closed, `stop()` после `DynamicArmError` с остановкой guard и последующим выключением KS); существующий `TestUpdateKeepsTemporaryBlocksUntilCapture` и все тесты `internal/gui` зелёные.
- **Результат адверсариального ревью (Gemini 4 Hydrogen):** существенных дефектов не найдено (проверены иерархия блокировок, `updateLeaving`, `updateCaptureReady()`, `session-watch`, `rt.ErrNoEngine`).

### KS-06 — Межпроцессная изоляция `ruResolved` и исключение зарубежных multi-tenant anycast CDN
- **Причина:** `noteDNSAnswer` (`internal/engine/dns.go`, `udp.go`) записывал resolved RU IP от конкретного не-системного процесса в глобальный кэш, выпуская чужие защищённые процессы напрямую; кроме того, `IsCacheableResolvedIP` (`internal/rubypass/resolved.go`) кэшировал IP общих зарубежных anycast CDN (Cloudflare, Fastly).
- **Инвариант:** (1) не-RU DNS-ответ от любого процесса отравляет IP глобально (fail-closed в туннель); (2) RU-ответ от конкретного не-системного процесса (`!flow.sys && flow.proc.PID != 0`) действует только для этого процесса (идентификация по SHA-256 от `PID`, `Started`, `Path`, `Name`, лимит 16 процессов на IP + отдельный слот системного DNS); (3) официальные префиксы Cloudflare (IPv4/IPv6) и Fastly (IPv4/IPv6) не попадают в IP-кэш `ResolvedIPCache`, при сохранении RU-защиты для статических RU CIDR и не-CDN RU-доменов (`wbbasket.net` и т.п.).
- **Фикс:** в `internal/rubypass/resolved.go` добавлены `NoteScopedAt`/`LookupScopedAt` (с сохранением всех существующих публичных сигнатур API для совместимости) и фильтрация 46 официальных префиксов Cloudflare/Fastly в `IsCacheableResolvedIP`; в `internal/engine/` (`dns.go`, `engine.go`, `ru_stats.go`, `udp.go`) обновлены все точки записи DNS-ответов и чтения `lookupRUResolvedIP`.
- **Тесты:** до фикса баг воспроизведён падением `TestKS06SharedForeignCDNNotCacheable` (`internal/rubypass/resolved_test.go`) и `TestKS06RUResolvedIsolationAndSharedForeignCDN` (`internal/engine/ru_protection_test.go`); после фикса все тесты `internal/rubypass` и `internal/engine` (включая `-race`) и `go vet` зелёные.
- **Результат адверсариального ревью (Gemini 4 Hydrogen):** существенных дефектов не найдено (проверены `ruProcessScope`, переиспользование PID, глобальное отравление `non-RU`/`isExcluded` в обоих порядках, корректность 46 CIDR-масок, лимит памяти, потокобезопасность и совместимость API).
- **Архитектурная граница (оставлено на следующий этап по ограничению ≤150 строк):** если произвольный не-Cloudflare/не-Fastly общий IP резолвится через системный `svchost.exe` для RU-домена, а другой защищённый процесс обращается к нему же за иностранным доменом через невидимый браузерный DoH, полное закрытие этого остаточного случая требует инспекции TLS SNI / QUIC ClientHello в релее (архитектурное изменение >150 строк).

### Итоговая верификация (Шаг 5)
- `go build ./...`: **PASS** (5,9 с).
- `go vet ./...`: **PASS** (5,1 с).
- `go test -race -count=1 ./internal/killswitch/... ./internal/gui/... ./internal/engine/... ./internal/rubypass/...`: **PASS** (34,1 с — `killswitch`, `gui`, `engine`, `rubypass`, `rubypass/gen` все зелёные).
- `go test -short ./...`: все пакеты `PASS`, за исключением единственного теста `TestFixedSOCKSCurl` в `internal/vless` из-за занятого локального порта `127.0.0.1:10808` работающим процессом Ashgate на хосте (проблема окружения хоста, процесс хоста не затрагивался).
- **Неправленые находки (`KS-03`, `KS-04`, `KS-07`…`KS-25`):** не затронуты и не ухудшены (KS-02 и KS-06 дополнительно снижают поверхность срабатывания KS-03/KS-07). Версия приложения не поднималась.
