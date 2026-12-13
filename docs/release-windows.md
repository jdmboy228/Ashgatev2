# Релиз Ashgate для Windows (amd64)

## Первый переход на 0.9.29

Предыдущие версии и локальные сборки без открытого ключа могут только открыть страницу загрузки.
После публикации первого релиза один раз установите проверенный `ashgate.exe` вручную в защищённый каталог уже установленного Ashgate. Оставьте рядом прежние файлы WinDivert. Для проверки используйте команду `verify` ниже с открытым ключом из независимого доверенного источника.
Обновление одной кнопкой станет доступно при выходе следующей версии. Сборка через `tools/update.bat` снова установит вариант без встроенного ключа.

Обновляется только исполняемый файл Windows amd64. Если потребуются новые драйверы, нужен отдельный установщик. Защитите создание тегов выпуска и доступ к секрету подписи. Для исправления опубликованного релиза используйте новую версию.

Во время перезапуска Ashgate сохраняет постоянные фильтры WFP для известных путей приложений с маршрутом через прокси. При невозможности разрешить правило обновление останавливается до выхода. Правила по имени и маске не могут заранее охватить новые исполняемые файлы в неизвестных каталогах. Встроенная маршрутизация РФ возобновляется с захватом. Если процесс не подтвердил готовность и не отвечает на штатный выход, помощник оставляет резервную копию и сообщает об ошибке без принудительного завершения.

Автоматическая сборка, подпись Ed25519, проверка и публикация релиза **Ashgate Windows amd64** выполняются workflow [`.github/workflows/release-windows.yml`](../.github/workflows/release-windows.yml) при отправке тега формата `vX.Y.Z` (например, `v0.9.29`).

Утилита подписи и проверки находится в [`ashgate-src/cmd/releasesign`](../ashgate-src/cmd/releasesign/main.go).

---

## 1. Публикуемые артефакты GitHub Release

На каждый тег `vX.Y.Z` публикуется GitHub Release с четырьмя файлами:

| Файл | Назначение и формат |
| --- | --- |
| `version.json` | Копия корневого `version.json` в существующем формате (`version`, `download_url`, `release_notes`). Клиент читает его с `releases/latest/download/version.json`. |
| `ashgate.exe` | Бинарный файл Windows amd64 с ресурсами `go-winres` и встроенным публичным ключом обновлений (`ashgate/internal/update.PublicKey`). |
| `ashgate.exe.sha256` | Контрольная сумма SHA-256 в формате: `<64 строчных hex-символа>` + два пробела + `ashgate.exe` + перевод строки `LF` (`\n`, без BOM и без `CRLF`). |
| `ashgate.exe.sig` | Стандартный `base64` от 64-байтной подписи Ed25519 над точной UTF-8 строкой `"Ashgate windows-amd64 vX.Y.Z\n"` + полное содержимое `ashgate.exe.sha256` (включая завершающий `LF`). |

---

## 2. Криптографический контракт

### 2.1. Формат `ashgate.exe.sha256`

Строго одна строка в UTF-8 без BOM с завершающим `LF` (`\n`):

```text
<64 строчных символа [0-9a-f]>  ashgate.exe\n
```

Любой другой формат (заглавные hex-символы, один пробел, `CRLF`, лишние строки или другое имя файла) отклоняется на этапе `verify` и в клиенте.

### 2.2. Подписываемое сообщение и `ashgate.exe.sig`

Ed25519 подписывает точную конкатенацию байтов UTF-8:

```text
Ashgate windows-amd64 vX.Y.Z\n<полное содержимое ashgate.exe.sha256 с финальным \n>
```

Например, для тега `v0.9.29`:

```text
Ashgate windows-amd64 v0.9.29\n<64 lowercase hex>  ashgate.exe\n
```

Полученные 64 байта подписи кодируются стандартным `base64` (88 ASCII-символов с `==` в конце) и записываются в `ashgate.exe.sig` с завершающим `LF`.

### 2.3. Флаги сборки и встраивание публичного ключа

`ashgate.exe` собирается теми же флагами, что и в `ashgate-src/scripts/package.ps1`, с добавлением `-X`:

1. Генерация ресурсов (`go-winres@v0.3.1` из `ashgate-src/winres/winres.json` в `cmd/ashgate/rsrc`; ошибка `go-winres` прерывает релиз).
2. Сборка:
   - `CGO_ENABLED=0`
   - `GOOS=windows`
   - `GOARCH=amd64`
   - `go build -trimpath -ldflags "-s -w -H windowsgui -X ashgate/internal/update.PublicKey=<base64>" -o release-assets/ashgate.exe ./cmd/ashgate`

Перед сборкой workflow проверяет, что символ `var PublicKey` действительно существует в пакете `ashgate/internal/update`, чтобы `-X` не был молча проигнорирован линковщиком.

---

## 3. Настройка ключей в GitHub (однократно)

> **Важно:** ни CI, ни `cmd/releasesign` **никогда не генерируют** приватные ключи. При отсутствии или несовпадении ключей workflow немедленно завершается ошибкой до начала сборки.

В настройках репозитория GitHub (`Settings → Secrets and variables → Actions`) нужно задать две записи:

1. **Repository Secret** — `ASHGATE_UPDATE_PRIVATE_KEY`
   - Значение: стандартный `base64` (44 символа, одна строка) от **32-байтного Ed25519 seed** (именно 32-байтный seed, а не 64-байтный расширенный приватный ключ).
2. **Repository Variable** — `ASHGATE_UPDATE_PUBLIC_KEY`
   - Значение: стандартный `base64` (44 символа, одна строка) от **32-байтного raw публичного ключа Ed25519**, соответствующего `ASHGATE_UPDATE_PRIVATE_KEY`.

### Как подготовить ключи локально (офлайн)

Генерацию пары ключей оператор выполняет самостоятельно на доверенной машине и хранит резервную копию приватного ключа в защищённом офлайн-хранилище (менеджер паролей / зашифрованный носитель). Приватный ключ **никогда** не коммитится в репозиторий и не сохраняется в логах.

Пример получения пары ключей (32-байтный seed и 32-байтный raw public key в стандартном base64) через OpenSSL:

```bash
# 1. Сгенерировать закрытый ключ Ed25519 в DER (PKCS#8) в защищённом временном каталоге:
openssl genpkey -algorithm ED25519 -outform DER -out ed25519_priv.der

# 2. Извлечь ровно 32 байта seed (последние 32 байта PKCS#8 DER для Ed25519) -> ASHGATE_UPDATE_PRIVATE_KEY:
tail -c 32 ed25519_priv.der | base64 -w 0; echo

# 3. Извлечь ровно 32 байта raw public key (последние 32 байта SubjectPublicKeyInfo DER) -> ASHGATE_UPDATE_PUBLIC_KEY:
openssl pkey -in ed25519_priv.der -inform DER -pubout -outform DER | tail -c 32 | base64 -w 0; echo

# 4. Надёжно удалить временный файл ed25519_priv.der после переноса в офлайн-хранилище и GitHub Secrets.
```

После занесения значений в офлайн-хранилище можно проверить совпадение пары локально (см. раздел 5, подкоманда `check-keys`).

---

## 4. Пошаговый выпуск релиза

1. **Обновить версию во всех обязательных файлах** (согласованность проверяется в `windows-e2e.yml` и повторно в `release-windows.yml`):
   - `ashgate-src/internal/version/version.go` — `const Version = "X.Y.Z"`
   - `version.json` — поля `version` (`"X.Y.Z"`), `download_url` (`https://github.com/...`), `release_notes` (непустое описание изменений на русском)
   - `ashgate-src/winres/winres.json`:
     - `RT_MANIFEST.#1.0409.identity.version` = `"X.Y.Z.0"`
     - `RT_VERSION.#1.0000.fixed.file_version` = `"X.Y.Z.0"`
     - `RT_VERSION.#1.0000.fixed.product_version` = `"X.Y.Z.0"`
     - `RT_VERSION.#1.0000.info.0409.FileVersion` = `"X.Y.Z"`
     - `RT_VERSION.#1.0000.info.0409.ProductVersion` = `"X.Y.Z"`
   - `ashgate-src/CHANGELOG.md` — запись для `X.Y.Z`.
2. **Смержить коммит с обновлением версии в `main`** и дождаться зелёного `Windows E2E`.
3. **Создать и отправить аннотированный тег `vX.Y.Z`**:
   ```powershell
   git checkout main
   git pull --ff-only
   git tag -a vX.Y.Z -m "Ashgate vX.Y.Z"
   git push origin vX.Y.Z
   ```
4. **Проверить выполнение workflow `Release Windows`** во вкладке GitHub Actions:
   - `Validate tag and version agreement` — тег `vX.Y.Z` совпадает с `version.go`, `version.json` и `winres.json`.
   - `Verify signing tool, keys, and PublicKey symbol` — тесты `cmd/releasesign`, проверка пары ключей `check-keys`, проверка наличия `var PublicKey` в `ashgate/internal/update`.
   - `Build ashgate.exe (windows/amd64)` — `go-winres` + `go build` с `-X ashgate/internal/update.PublicKey=...` (без доступа к приватному ключу).
   - `Sign ashgate.exe` — создание `ashgate.exe.sha256` и `ashgate.exe.sig`.
   - `Verify release artifacts (public key only)` — независимая проверка хэша и подписи только по публичному ключу (без `ASHGATE_UPDATE_PRIVATE_KEY` в окружении).
   - `Publish GitHub Release` — создание нового релиза с четырьмя файлами: `version.json`, `ashgate.exe`, `ashgate.exe.sha256`, `ashgate.exe.sig`.

---

## 5. Утилита `cmd/releasesign`

Все команды запускаются из каталога `ashgate-src/`. Приватный ключ передаётся **только** через переменную окружения `ASHGATE_UPDATE_PRIVATE_KEY` (никогда через аргументы командной строки) и никогда не выводится в stdout/stderr.

### 5.1. Проверка пары ключей (`check-keys`)

```powershell
$env:ASHGATE_UPDATE_PUBLIC_KEY  = "<base64 32-byte public key>"
$env:ASHGATE_UPDATE_PRIVATE_KEY = "<base64 32-byte seed>"
go run ./cmd/releasesign check-keys
Remove-Item Env:ASHGATE_UPDATE_PRIVATE_KEY
```

### 5.2. Подпись бинарника (`sign`)

Перед подписью всегда проверяется совпадение `ASHGATE_UPDATE_PRIVATE_KEY` и `ASHGATE_UPDATE_PUBLIC_KEY`, а после подписи выполняется немедленная самопроверка:

```powershell
$env:ASHGATE_UPDATE_PUBLIC_KEY  = "<base64 32-byte public key>"
$env:ASHGATE_UPDATE_PRIVATE_KEY = "<base64 32-byte seed>"
go run ./cmd/releasesign sign -file .\dist\ashgate.exe -tag v0.9.29
Remove-Item Env:ASHGATE_UPDATE_PRIVATE_KEY
```

Опциональные флаги: `-name` (по умолчанию имя файла из `-file`), `-sha256-out` (по умолчанию `<file>.sha256`), `-sig-out` (по умолчанию `<file>.sig`), `-pub` (переопределяет `ASHGATE_UPDATE_PUBLIC_KEY`).

### 5.3. Локальная проверка опубликованного релиза (`verify`)

Подкоманда `verify` использует **только публичный ключ** и не обращается к `ASHGATE_UPDATE_PRIVATE_KEY`:

```powershell
$env:ASHGATE_UPDATE_PUBLIC_KEY = "<base64 32-byte public key>"
go run ./cmd/releasesign verify `
  -file .\downloaded\ashgate.exe `
  -tag v0.9.29 `
  -sha256 .\downloaded\ashgate.exe.sha256 `
  -sig .\downloaded\ashgate.exe.sig
```

Проверяется:
- строгий формат `.sha256` (64 строчных hex-символа, два пробела, имя `ashgate.exe`, ровно один `LF`);
- совпадение SHA-256 файла `ashgate.exe` с `.sha256`;
- корректность `base64` и валидность подписи Ed25519 в `.sig` над `"Ashgate windows-amd64 vX.Y.Z\n" + <сырые байты .sha256>`.

---

## 6. Устранение неполадок и ротация ключей

- **`ASHGATE_UPDATE_PRIVATE_KEY does not match ASHGATE_UPDATE_PUBLIC_KEY`**: в GitHub Secrets и Variables записаны ключи из разных пар. Проверьте обе настройки и перезапустите workflow.
- **`ASHGATE_UPDATE_PRIVATE_KEY decoded to 64 bytes, want 32 bytes`**: вместо 32-байтного seed записан полный 64-байтный ключ Ed25519. Нужны только первые 32 байта (seed).
- **`Release tag '...' must match exact vX.Y.Z format`**: поддерживаются только стабильные теги из трёх чисел (`v0.9.29`), без суффиксов `-rc`, `-beta` и без четвёртой цифры.
- **Несовпадение версий**: `vX.Y.Z` должен точно совпадать с `version.go`, `version.json` и `winres.json`.
- **Ротация ключей**: клиенты проверяют обновление встроенным в свой `ashgate.exe` ключом `PublicKey`. Если заменить `ASHGATE_UPDATE_PRIVATE_KEY` и `ASHGATE_UPDATE_PUBLIC_KEY` одномоментно, уже установленные клиенты не примут подпись нового ключа и потребуют ручного обновления через GitHub Releases. Планируйте ротацию заранее и документируйте её в `release_notes`.
