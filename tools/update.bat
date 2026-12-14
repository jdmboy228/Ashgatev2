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
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "if ($env:ASHGATE_UPDATE_TARGET -match '[\x22\x26\x7c\x25\x3c\x3e\x00-\x1f\x7f]') { exit 1 }"
if errorlevel 1 goto :badtarget
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "Start-Process -FilePath $env:ASHGATE_UPDATE_SELF -ArgumentList ('\"' + $env:ASHGATE_UPDATE_TARGET + '\"') -Verb RunAs"
exit /b
:elevate
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "Start-Process -FilePath $env:ASHGATE_UPDATE_SELF -Verb RunAs"
exit /b
:admin
set "ASHGATE_UPDATE_SELF=%~f0"
set "ASHGATE_UPDATE_TARGET=%~1"
if not "%~1"=="" "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "if ($env:ASHGATE_UPDATE_TARGET -match '[\x22\x26\x7c\x25\x3c\x3e\x00-\x1f\x7f]') { exit 1 }"
if errorlevel 1 goto :badtarget
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -Command "Invoke-Expression ([IO.File]::ReadAllText($env:ASHGATE_UPDATE_SELF, [Text.Encoding]::UTF8))"
set "rc=%errorlevel%"
echo.
pause
exit /b %rc%
:badtarget
echo Invalid target path.
exit /b 1
#>

# ---------------------------------------------------------------------------
# Download a signed Windows amd64 release. The verifier below uses only
# the Go standard library and the public key in this file. No clone required.
#   tools\update.bat                 update the copy that runs now (or the
#                                    autostart task, the service, or
#                                    Program Files\Ashgate)
#   tools\update.bat "C:\Apps\Ashgate"   update the copy in that folder
#
# The running window is closed the way «Выход» does it (ashgate quit), so
# capture stops cleanly and comes back on after the update. A failed verification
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

# ---------- 1. embedded verifier ----------
# Keep the signed bytes identical to internal/update/download.go. The signature
# covers the version and the exact checksum file, including its final LF.
$verifier = @'
package main

import (
    "bytes"
    "crypto/ed25519"
    "crypto/sha256"
    "encoding/base64"
    "fmt"
    "io"
    "os"
    "regexp"
)

const publicKey = "URX78VZ2eFzqZltKcUl/HnmecBJtduJNjCPFLBaApCk="

func check(version string) error {
    if !regexp.MustCompile("^[0-9]{1,9}[.][0-9]{1,9}[.][0-9]{1,9}$").MatchString(version) {
        return fmt.Errorf("invalid release version")
    }
    key, err := base64.StdEncoding.DecodeString(publicKey)
    if err != nil || len(key) != ed25519.PublicKeySize {
        return fmt.Errorf("invalid embedded key")
    }
    sum, err := os.ReadFile("ashgate.exe.sha256")
    if err != nil || len(sum) != 78 {
        return fmt.Errorf("invalid SHA-256 file")
    }
    raw, err := os.ReadFile("ashgate.exe.sig")
    if err != nil || len(raw) > 1024 {
        return fmt.Errorf("invalid signature file")
    }
    sig, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(raw)))
    message := append([]byte("Ashgate windows-amd64 v"+version+"\n"), sum...)
    if err != nil || !ed25519.Verify(key, message, sig) {
        return fmt.Errorf("invalid Ed25519 signature")
    }
    f, err := os.Open("ashgate.exe")
    if err != nil { return err }
    defer f.Close()
    h := sha256.New()
    n, err := io.Copy(h, io.LimitReader(f, (256<<20)+1))
    if err != nil || n == 0 || n > 256<<20 || string(sum) != fmt.Sprintf("%x  ashgate.exe\n", h.Sum(nil)) {
        return fmt.Errorf("invalid executable SHA-256")
    }
    return nil
}

func main() {
    if len(os.Args) != 2 { os.Exit(1) }
    if err := check(os.Args[1]); err != nil {
        fmt.Fprintln(os.Stderr, err)
        os.Exit(1)
    }
}
'@

Step 1 "Готовлю проверку подписи Ed25519"
$programRoot = [Environment]::GetFolderPath('ProgramFiles')
$go = Join-Path $programRoot 'Go\bin\go.exe'
if (-not [IO.File]::Exists($go)) { Fail "установите Go для Windows в Program Files\Go." }
# A fresh directory under Program Files prevents a non-admin process from
# replacing the verifier, Go build cache or payload during elevation.
$stage = Join-Path $programRoot ('.ashgate-update-' + [Guid]::NewGuid().ToString('N'))
$locked = $null
try {
  New-Item -ItemType Directory -Path $stage -ErrorAction Stop | Out-Null
  $stageCreated = $true
  $release = 'https://github.com/jdmboy228/Ashgatev2/releases'
  Step 2 "Скачиваю релиз и подпись"
  $manifest = Invoke-RestMethod -Uri "$release/latest/download/version.json" -UseBasicParsing -ErrorAction Stop
  $ver = [string]$manifest.version
  if ($ver -cnotmatch '\A[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}\z') { throw 'неверная версия релиза' }
  foreach ($name in @('ashgate.exe.sha256','ashgate.exe.sig','ashgate.exe')) {
    Invoke-WebRequest -UseBasicParsing -Uri "$release/download/v$ver/$name" -OutFile (Join-Path $stage $name) -ErrorAction Stop
  }

  Step 3 "Проверяю подпись и SHA-256 Ashgate $ver"
  $locked = [IO.File]::Open((Join-Path $stage 'ashgate.exe'), 'Open', 'Read', 'Read')
  [IO.File]::WriteAllText((Join-Path $stage 'verify.go'), $verifier, [Text.UTF8Encoding]::new($false))
  # Isolate go run from user flags, overlays, caches and toolchain downloads.
  # Only the verifier gets this environment, never the restarted GUI.
  $psi = [Diagnostics.ProcessStartInfo]::new($go, "run verify.go $ver")
  $psi.WorkingDirectory = $stage
  $psi.UseShellExecute = $false
  $psi.CreateNoWindow = $true
  $psi.RedirectStandardError = $true
  foreach ($name in @($psi.EnvironmentVariables.Keys)) {
    if ($name -like 'GO*') { $psi.EnvironmentVariables.Remove($name) }
  }
  $psi.EnvironmentVariables['GOENV'] = 'off'
  $psi.EnvironmentVariables['GOTOOLCHAIN'] = 'local'
  $psi.EnvironmentVariables['GO111MODULE'] = 'off'
  $psi.EnvironmentVariables['CGO_ENABLED'] = '0'
  $psi.EnvironmentVariables['GOCACHE'] = Join-Path $stage 'cache'
  $psi.EnvironmentVariables['GOTMPDIR'] = $stage
  $psi.EnvironmentVariables['GOPATH'] = Join-Path $stage 'gopath'
  $check = [Diagnostics.Process]::Start($psi)
  if (-not $check) { throw 'не удалось запустить проверку' }
  try {
    $diagnostic = $check.StandardError.ReadToEnd()
    $check.WaitForExit()
    if ($check.ExitCode -ne 0) {
      if ($diagnostic.Contains('invalid Ed25519 signature')) { throw 'неверная подпись Ed25519 (ERR_ED25519_SIGNATURE)' }
      if ($diagnostic.Contains('invalid executable SHA-256')) { throw 'не совпадает SHA-256 сборки' }
      throw 'не удалось проверить релиз. Проверьте файлы подписи и установку Go.'
    }
  } finally { $check.Dispose() }
} catch {
  if ($locked) { $locked.Dispose() }
  if ($stageCreated) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }
  Fail $_.Exception.Message
}

try {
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
  $pfDir = Join-Path $programRoot 'Ashgate'
  if (Test-Path (Join-Path $pfDir 'ashgate.exe')) { $target = $pfDir; $how = 'Program Files' }
}
if (-not $target) {
  $p = Get-Process -Name ashgate -ErrorAction SilentlyContinue | Where-Object { $_.Path } | Select-Object -First 1
  if ($p) { $target = Split-Path -Parent $p.Path; $how = 'работающая копия' }
}
if (-not $target) { $target = Join-Path $programRoot 'Ashgate'; $how = 'Program Files' }
$target = [IO.Path]::GetFullPath($target)
$script:oldExe = Join-Path $target 'ashgate.exe'
Info "$target ($how)"
if ([IO.File]::Exists($script:oldExe)) {
  $current = [Diagnostics.FileVersionInfo]::GetVersionInfo($script:oldExe)
  $installed = [version]::new($current.FileMajorPart, $current.FileMinorPart, $current.FileBuildPart)
  if ([version]$ver -lt $installed) { Fail "установлена более новая версия $installed." }
}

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
  $wdZip = Join-Path $stage "WinDivert-$wdVer-A.zip"
  $wdDir = Join-Path $stage 'windivert'
  try {
    Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/basil00/WinDivert/releases/download/v$wdVer/WinDivert-$wdVer-A.zip" -OutFile $wdZip -ErrorAction Stop
    if ((Get-FileHash -LiteralPath $wdZip -Algorithm SHA256).Hash -ne $wdZipHash) { throw "контрольная сумма не совпала" }
    Expand-Archive -LiteralPath $wdZip -DestinationPath $wdDir -ErrorAction Stop
    $x64 = Get-ChildItem -Recurse $wdDir -Filter WinDivert.dll | Where-Object { $_.FullName -match '\\x64\\' } | Select-Object -First 1
    if ($x64) { $wdFrom = $x64.DirectoryName }
  } catch {
    Warn "Драйвер не скачался ($($_.Exception.Message)): оставлю WinDivert, который уже лежит рядом с ashgate.exe."
  }
  if ($wdFrom -and (WdIn $wdFrom)) {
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
Write-Host "Готово: Ashgate $ver" -ForegroundColor Green
Write-Host "      $target\ashgate.exe" -ForegroundColor Gray
if ($resumeUnknown) { Warn "Старая версия была закрыта принудительно: если перехват был включён, нажмите «Вкл» в окне." }
if (Test-Path (Join-Path $target 'ashgate.old.exe')) { Info "Прежняя версия сохранена как ashgate.old.exe." }
} finally {
  $locked.Dispose()
  Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
}
exit 0
