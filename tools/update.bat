<# : Batch part. PowerShell reads this whole block as a comment.
@echo off
setlocal
title Ashgate update
rem Ashgate runs as administrator, so replacing it needs the same rights.
rem No ( ) blocks here: a folder such as "Program Files (x86)" would break them.
fltmc >nul 2>&1 && goto :admin
echo Requesting administrator rights...
rem Paths go through variables, not into the PowerShell text: a quote in a
rem folder name (C:\Users\O'Neil) would break or inject the command.
set "ASHGATE_UPDATE_SELF=%~f0"
set "ASHGATE_UPDATE_TARGET=%~1"
if "%~1"=="" goto :elevate
powershell -NoProfile -Command "if ($env:ASHGATE_UPDATE_TARGET -match '[\x22\x26\x7c\x25\x3c\x3e\x00-\x1f\x7f]') { exit 1 }"
if errorlevel 1 goto :badtarget
powershell -NoProfile -Command "Start-Process -FilePath $env:ASHGATE_UPDATE_SELF -ArgumentList ('\"' + $env:ASHGATE_UPDATE_TARGET + '\"') -Verb RunAs"
exit /b
:elevate
powershell -NoProfile -Command "Start-Process -FilePath $env:ASHGATE_UPDATE_SELF -Verb RunAs"
exit /b
:admin
set "ASHGATE_UPDATE_SELF=%~f0"
set "ASHGATE_UPDATE_TARGET=%~1"
if not "%~1"=="" powershell -NoProfile -Command "if ($env:ASHGATE_UPDATE_TARGET -match '[\x22\x26\x7c\x25\x3c\x3e\x00-\x1f\x7f]') { exit 1 }"
if errorlevel 1 goto :badtarget
powershell -NoProfile -ExecutionPolicy Bypass -Command "Invoke-Expression ([IO.File]::ReadAllText($env:ASHGATE_UPDATE_SELF, [Text.Encoding]::UTF8))"
set "rc=%errorlevel%"
echo.
pause
exit /b %rc%
:badtarget
echo Invalid target path.
exit /b 1
#>

# ---------------------------------------------------------------------------
# Ashgate update (developer script): pull the code, build it, replace the
# installed ashgate.exe and start it again. Double-click update.bat in the
# tools\ folder of the clone. End users update from GitHub Releases instead
# (Setup.exe or the .zip), not with this script.
#
#   tools\update.bat                 update the copy that runs now (or the
#                                    autostart task, the service, or
#                                    ashgate-src\dist)
#   tools\update.bat "C:\Apps\Ashgate"   update the copy in that folder
#
# The running window is closed the way «Выход» does it (ashgate quit), so
# capture stops cleanly and comes back on after the update. A failed build
# never touches the installed copy; the previous exe is kept as
# ashgate.old.exe.
# ---------------------------------------------------------------------------

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$script:stopped = $false
$script:replaced = $false
$script:oldExe = $null
$script:svcStopped = $false

function Step($n, $t) { Write-Host ""; Write-Host "[$n/6] $t" -ForegroundColor Cyan }
function Info($t) { Write-Host "      $t" -ForegroundColor Gray }
function Warn($t) { Write-Host "      $t" -ForegroundColor Yellow }

# All running ashgate.exe processes with their command line, so the main
# window and its killswitch-guard child can be told apart. The guard must
# never be killed while the main process may still be capturing: the guard
# applies the firewall rules when its parent dies, which is the whole point.
function Get-AshgateProcs {
  @(Get-CimInstance Win32_Process -Filter "Name='ashgate.exe'" -ErrorAction SilentlyContinue)
}
function Test-AshgateGuard($p) {
  return [bool]($p.CommandLine -match '(^|\s)killswitch-guard(\s|$)')
}
function Fail($t) {
  Write-Host ""
  Write-Host "Обновление остановлено: $t" -ForegroundColor Red
  if ($script:stopped -and -not $script:replaced) {
    if ($script:svcStopped) { Start-Service -Name Ashgate -ErrorAction SilentlyContinue; Write-Host "Служба Ashgate запущена снова." -ForegroundColor Yellow }
    elseif ($script:oldExe -and (Test-Path $script:oldExe)) { Start-Process -FilePath $script:oldExe; Write-Host "Прежняя версия запущена снова." -ForegroundColor Yellow }
  } elseif (-not $script:stopped) {
    Write-Host "Установленная версия не изменилась." -ForegroundColor Yellow
  }
  exit 1
}

Write-Host "Ashgate · обновление" -ForegroundColor White

$here = Split-Path -Parent $env:ASHGATE_UPDATE_SELF
$parent = Split-Path -Parent $here
if (Test-Path (Join-Path $here 'ashgate-src\go.mod')) { $src = Join-Path $here 'ashgate-src' }
elseif (Test-Path (Join-Path $parent 'ashgate-src\go.mod')) { $src = Join-Path $parent 'ashgate-src' }
elseif (Test-Path (Join-Path $here 'go.mod')) { $src = $here }
else { Fail "не найдена папка ashgate-src. Положите tools\update.bat в папку tools клона Ashgate." }

# ---------- 1. tools ----------
Step 1 "Проверяю Go и Git"
if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
  # Installed a minute ago? The elevated window may not see the new PATH yet.
  foreach ($d in @("$env:ProgramFiles\Go\bin", "$env:LOCALAPPDATA\Programs\Go\bin")) {
    if (Test-Path (Join-Path $d 'go.exe')) { $env:Path = "$d;$env:Path"; break }
  }
}
if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
  Fail "не найден Go. Установите его с https://go.dev/dl/ (файл .msi для Windows) и запустите tools\update.bat снова."
}
Info ((& go version) -join ' ')
if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
  $d = "$env:ProgramFiles\Git\cmd"
  if (Test-Path (Join-Path $d 'git.exe')) { $env:Path = "$d;$env:Path" }
}
$hasGit = [bool](Get-Command git -ErrorAction SilentlyContinue)
if (-not $hasGit) { Warn "Git не найден: соберу код, который уже лежит в папке (https://git-scm.com/download/win)." }

# ---------- 2. code ----------
Step 2 "Скачиваю свежий код"
$repo = $null
$commit = ''
if ($hasGit) {
  $repo = (& git -c core.hooksPath=NUL -c core.fsmonitor=false -C $src rev-parse --show-toplevel 2>$null | Select-Object -First 1)
}
if ($repo) {
  # The window runs elevated; let git trust a clone made by the same user.
  # The clone is writable without admin rights: no hooks and no fsmonitor
  # program from it may run with ours.
  $safe = 'safe.directory=' + ($repo -replace '\\', '/')
  & git -c core.hooksPath=NUL -c core.fsmonitor=false -c $safe -C $repo pull --ff-only
  if ($LASTEXITCODE -ne 0) {
    Warn "Не удалось получить обновления (нет сети или в папке есть свои правки). Соберу код, который уже есть."
  }
  $commit = (& git -c core.hooksPath=NUL -c core.fsmonitor=false -c $safe -C $repo log -1 --format='%h' 2>$null | Select-Object -First 1)
  Info ("Код: " + (& git -c core.hooksPath=NUL -c core.fsmonitor=false -c $safe -C $repo log -1 --format='%h · %s · %cr' 2>$null | Select-Object -First 1))
} elseif ($hasGit) {
  Warn "Папка — не клон репозитория: соберу код, который уже есть."
}
$ver = '?'
$verLine = Select-String -Path (Join-Path $src 'internal\version\version.go') -Pattern 'const Version = "([^"]+)"' | Select-Object -First 1
if ($verLine) { $ver = $verLine.Matches[0].Groups[1].Value }

# ---------- 3. build ----------
Step 3 "Собираю Ashgate $ver"
$stage = Join-Path $src 'build\update'
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $stage | Out-Null

Push-Location $src
$env:CGO_ENABLED = '0'
$env:GOOS = 'windows'
$env:GOARCH = 'amd64'
# Icon and manifest (administrator rights, DPI). Optional: Ashgate asks for
# the rights itself when the manifest is missing.
& go run github.com/tc-hib/go-winres@v0.3.1 make --in winres\winres.json --arch amd64 --out cmd\ashgate\rsrc
if ($LASTEXITCODE -ne 0) { Warn "Значок и манифест не встроены — Ashgate всё равно запросит права администратора." }
Info "Компилирую… (первый раз — несколько минут)"
& go build -trimpath -ldflags "-s -w -H windowsgui" -o (Join-Path $stage 'ashgate.exe') ./cmd/ashgate
$built = $LASTEXITCODE
Pop-Location
if ($built -ne 0 -or -not (Test-Path (Join-Path $stage 'ashgate.exe'))) { Fail "сборка не удалась (ошибки выше)." }
Info "Готово: $stage\ashgate.exe"

# ---------- 4. where is the installed copy ----------
Step 4 "Ищу установленный Ashgate"
$target = $env:ASHGATE_UPDATE_TARGET
$how = 'указана при запуске'
$svc = Get-CimInstance Win32_Service -Filter "Name='Ashgate'" -ErrorAction SilentlyContinue
if (-not $target -and $svc) {
  $exe = $svc.PathName
  if ($exe -match '^"([^"]+)"') { $exe = $Matches[1] } elseif ($exe -match '^(\S+\.exe)') { $exe = $Matches[1] }
  if (Test-Path $exe) { $target = Split-Path -Parent $exe; $how = 'служба Ashgate' }
}
if (-not $target) {
  $task = Get-ScheduledTask -TaskName 'Ashgate' -ErrorAction SilentlyContinue
  if ($task) {
    $exe = $task.Actions[0].Execute.Trim('"')
    if (Test-Path $exe) { $target = Split-Path -Parent $exe; $how = 'задача «Запускать с Windows»' }
  }
}
if (-not $target) {
  $pfDir = Join-Path $env:ProgramFiles 'Ashgate'
  if (Test-Path (Join-Path $pfDir 'ashgate.exe')) { $target = $pfDir; $how = 'Program Files' }
}
if (-not $target) {
  $p = Get-Process -Name ashgate -ErrorAction SilentlyContinue | Where-Object { $_.Path } | Select-Object -First 1
  if ($p) { $target = Split-Path -Parent $p.Path; $how = 'работающая копия' }
}
if (-not $target) { $target = Join-Path $src 'dist'; $how = 'папка сборки' }
$target = [IO.Path]::GetFullPath($target)
$script:oldExe = Join-Path $target 'ashgate.exe'
Info "$target ($how)"

# WinDivert 2.2.2-A, x64. The hashes are those of the official release, so
# a copy that is already in place is never downloaded again, and a broken
# or half-downloaded zip is not used.
$wdVer = '2.2.2'
$wdHash = @{
  'WinDivert.dll'   = 'C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2'
  'WinDivert64.sys' = '8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2'
}
$wdZipHash = '63CB41763BB4B20F600B6DE04E991A9C2BE73279E317D4D82F237B150C5F3F15'
function WdIn($dir) {
  foreach ($n in $wdHash.Keys) {
    $f = Join-Path $dir $n
    if (-not (Test-Path -LiteralPath $f) -or (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash -ne $wdHash[$n]) { return $false }
  }
  return $true
}
$wdDll = $null
$wdSys = $null
if (WdIn $target) {
  Info "WinDivert $wdVer уже стоит рядом с ashgate.exe — не скачиваю."
} else {
  $wdFrom = $null
  $dist = Join-Path $src 'dist'
  if (($dist -ne $target) -and (WdIn $dist)) { $wdFrom = $dist; Info "WinDivert $wdVer беру из $dist — не скачиваю." }
  if (-not $wdFrom) {
    $wdZip = Join-Path $src "build\WinDivert-$wdVer-A.zip"
    if ((Test-Path $wdZip) -and (Get-FileHash $wdZip -Algorithm SHA256).Hash -ne $wdZipHash) {
      Remove-Item $wdZip -ErrorAction SilentlyContinue
    }
    if (Test-Path $wdZip) {
      Info "WinDivert $wdVer уже скачан — не скачиваю."
    } else {
      Info "Скачиваю драйвер WinDivert $wdVer…"
      New-Item -ItemType Directory -Force -Path (Split-Path -Parent $wdZip) | Out-Null
      try {
        Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/basil00/WinDivert/releases/download/v$wdVer/WinDivert-$wdVer-A.zip" -OutFile $wdZip -ErrorAction Stop
        if ((Get-FileHash $wdZip -Algorithm SHA256).Hash -ne $wdZipHash) { throw "контрольная сумма не совпала" }
      } catch {
        Remove-Item $wdZip -ErrorAction SilentlyContinue
        Warn "Драйвер не скачался ($($_.Exception.Message)): оставлю WinDivert, который уже лежит рядом с ashgate.exe."
      }
    }
    if (Test-Path $wdZip) {
      $wdDir = Join-Path $src 'build\windivert'
      Remove-Item -Recurse -Force $wdDir -ErrorAction SilentlyContinue
      Expand-Archive -Path $wdZip -DestinationPath $wdDir -Force
      $x64 = Get-ChildItem -Recurse $wdDir -Filter WinDivert.dll | Where-Object { $_.FullName -match '\\x64\\' } | Select-Object -First 1
      if ($x64) { $wdFrom = $x64.DirectoryName }
    }
  }
  if ($wdFrom) {
    $wdDll = Get-Item -LiteralPath (Join-Path $wdFrom 'WinDivert.dll')
    $wdSys = Get-Item -LiteralPath (Join-Path $wdFrom 'WinDivert64.sys')
  }
}

# ---------- 5. close the old version ----------
Step 5 "Закрываю старую версию"
$resumeUnknown = $false
if ($svc -and $svc.State -eq 'Running') {
  Info "Останавливаю службу Ashgate…"
  Stop-Service -Name Ashgate -Force -ErrorAction SilentlyContinue
  $script:svcStopped = $true
  $script:stopped = $true
}
if (Get-Process -Name ashgate -ErrorAction SilentlyContinue) {
  # The new exe asks the running window to exit like «Выход»: capture stops,
  # the kill switch is restored, and capture comes back after the restart.
  # Only the main window is asked, and only it may be forced later: the
  # killswitch-guard child applies the block rules right after its parent
  # dies, so killing it first would leave the network open.
  $procs = Get-AshgateProcs
  $main = @($procs | Where-Object { -not (Test-AshgateGuard $_) })
  $q = $null
  if ($main.Count -gt 0) {
    $q = (Start-Process -FilePath (Join-Path $stage 'ashgate.exe') -ArgumentList 'quit' -NoNewWindow -Wait -PassThru).ExitCode
    if ($q -eq 0) {
      $deadline = (Get-Date).AddSeconds(15)
      while ((Get-Process -Name ashgate -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 300 }
    }
    $main = @(Get-AshgateProcs | Where-Object { -not (Test-AshgateGuard $_) })
    if ($main.Count -gt 0) {
      if ($q -eq 3) { Warn "Запущенная версия не умеет закрываться по команде (ashgate quit) — завершаю окно принудительно; killswitch-guard оставлен, он запретит сеть сразу после выхода." }
      else { Warn "Ashgate не закрылся сам — завершаю окно принудительно; killswitch-guard оставлен, он запретит сеть сразу после выхода." }
      $resumeUnknown = $true
      foreach ($p in $main) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
    }
  } elseif ($procs.Count -gt 0) {
    Warn "Окно Ashgate уже закрыто, но killswitch-guard ещё работает — жду, пока он снимет перехват, применит правила и выйдет."
  }
  # The guard needs a moment to notice the parent is gone, install the
  # firewall rules, stop WinDivert and exit by itself. Step 6 cannot replace
  # the exe while any ashgate.exe still holds it, so only after 10 seconds is
  # a stuck process terminated.
  $deadline = (Get-Date).AddSeconds(10)
  while ((Get-Process -Name ashgate -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 300 }
  if (Get-Process -Name ashgate -ErrorAction SilentlyContinue) {
    Warn "killswitch-guard или другой процесс ashgate не завершился за 10 секунд — завершаю принудительно, иначе exe не заменить."
    $resumeUnknown = $true
    Stop-Process -Name ashgate -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
  }
  $script:stopped = $true
  Info "Старая версия закрыта."
} elseif (-not $script:svcStopped) {
  Info "Ashgate не был запущен."
}

# ---------- 6. replace and start ----------
Step 6 "Ставлю новую версию и запускаю"
New-Item -ItemType Directory -Force -Path $target | Out-Null
function Put($from, $name) {
  $to = Join-Path $target $name
  if ((Test-Path $to) -and ((Get-FileHash $from).Hash -eq (Get-FileHash $to).Hash)) { return }
  for ($i = 0; $i -lt 20; $i++) {
    try { Copy-Item -LiteralPath $from -Destination $to -Force -ErrorAction Stop; return } catch { Start-Sleep -Milliseconds 500 }
  }
  throw "не удалось заменить $name — файл занят другой программой"
}
try {
  if (Test-Path $script:oldExe) { Copy-Item -LiteralPath $script:oldExe -Destination (Join-Path $target 'ashgate.old.exe') -Force -ErrorAction SilentlyContinue }
  Put (Join-Path $stage 'ashgate.exe') 'ashgate.exe'
  $script:replaced = $true
  if ($wdDll) { Put $wdDll.FullName 'WinDivert.dll' }
  if ($wdSys) {
    try { Put $wdSys.FullName 'WinDivert64.sys' } catch { Warn "WinDivert64.sys ещё занят драйвером — оставлен прежний файл той же версии." }
  }
} catch {
  Fail $_.Exception.Message
}
if (-not (Test-Path (Join-Path $target 'WinDivert.dll')) -or -not (Test-Path (Join-Path $target 'WinDivert64.sys'))) {
  Warn "В папке нет WinDivert.dll или WinDivert64.sys — без них Ashgate не включится."
}
if ($script:svcStopped) {
  Start-Service -Name Ashgate -ErrorAction SilentlyContinue
  Info "Служба Ashgate запущена."
} else {
  Start-Process -FilePath (Join-Path $target 'ashgate.exe') -WorkingDirectory $target
  Info "Окно Ashgate открыто."
}

Write-Host ""
$tag = $ver
if ($commit) { $tag = "$ver · $commit" }
Write-Host "Готово: Ashgate $tag" -ForegroundColor Green
Write-Host "      $target\ashgate.exe" -ForegroundColor Gray
if ($resumeUnknown) { Warn "Старая версия была закрыта принудительно: если перехват был включён, нажмите «Вкл» в окне." }
if (Test-Path (Join-Path $target 'ashgate.old.exe')) { Info "Прежняя версия сохранена как ashgate.old.exe." }
exit 0
