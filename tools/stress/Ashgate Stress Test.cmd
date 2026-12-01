@echo off
chcp 65001 >nul
setlocal EnableExtensions

net session >nul 2>&1
if errorlevel 1 (
    echo Запрашиваю права администратора ^(UAC^)...
    set "ASHGATE_STRESS_CMD=%~f0"
    set "ASHGATE_STRESS_ARGS=%*"
    powershell -NoProfile -Command "if ([string]::IsNullOrWhiteSpace($env:ASHGATE_STRESS_ARGS)) { Start-Process -FilePath $env:ASHGATE_STRESS_CMD -Verb RunAs } else { Start-Process -FilePath $env:ASHGATE_STRESS_CMD -ArgumentList $env:ASHGATE_STRESS_ARGS -Verb RunAs }"
    if errorlevel 1 (
        echo Не удалось получить права администратора.
        pause
        exit /b 1
    )
    exit /b 0
)

cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    python --version >nul 2>&1
    if errorlevel 1 (
        echo [Ошибка] Python 3.11+ не найден в PATH.
        echo Установите Python 3.11 или новее с https://www.python.org/downloads/
        echo При установке отметьте "Add python.exe to PATH" и повторите запуск.
        pause
        exit /b 1
    )
    echo Первый запуск: создаю .venv и устанавливаю зависимости...
    python -m venv .venv
    if errorlevel 1 (
        echo [Ошибка] Не удалось создать виртуальное окружение .venv.
        pause
        exit /b 1
    )
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt
    if errorlevel 1 (
        echo [Ошибка] Не удалось установить зависимости из requirements.txt.
        pause
        exit /b 1
    )
) else (
    ".venv\Scripts\python.exe" -c "import aioquic" >nul 2>&1
    if errorlevel 1 (
        echo Обновление .venv: устанавливаю недостающие зависимости ^(aioquic^)...
        ".venv\Scripts\python.exe" -m pip install -q -r requirements.txt
        if errorlevel 1 (
            echo [Ошибка] Не удалось обновить зависимости из requirements.txt.
            pause
            exit /b 1
        )
    )
)

".venv\Scripts\python.exe" -m stress run --scenarios all %*
set "EXIT_CODE=%ERRORLEVEL%"

set "LATEST_REPORT="
for /f "delims=" %%D in ('dir /b /ad /o-d "reports" 2^>nul') do (
    if /i not "%%D"=="sample-masked-demo" (
        if exist "reports\%%D\report.html" (
            set "LATEST_REPORT=reports\%%D\report.html"
            goto :found_report
        )
    )
)
if exist "reports\sample-masked-demo\report.html" (
    set "LATEST_REPORT=reports\sample-masked-demo\report.html"
)

:found_report
echo.
if defined LATEST_REPORT (
    echo Последний отчёт: %LATEST_REPORT%
    set "OPEN_CHOICE="
    set /p "OPEN_CHOICE=Открыть report.html в браузере? [Y/n]: "
    setlocal EnableDelayedExpansion
    set "CHOICE_TRIM=!OPEN_CHOICE: =!"
    if "!CHOICE_TRIM!"=="" (
        start "" "%LATEST_REPORT%"
    ) else if /i "!CHOICE_TRIM!"=="Y" (
        start "" "%LATEST_REPORT%"
    ) else if /i "!CHOICE_TRIM!"=="YES" (
        start "" "%LATEST_REPORT%"
    ) else if "!CHOICE_TRIM!"=="Д" (
        start "" "%LATEST_REPORT%"
    ) else if "!CHOICE_TRIM!"=="д" (
        start "" "%LATEST_REPORT%"
    ) else if /i "!CHOICE_TRIM!"=="ДА" (
        start "" "%LATEST_REPORT%"
    ) else if "!CHOICE_TRIM!"=="да" (
        start "" "%LATEST_REPORT%"
    )
    endlocal
) else (
    echo Отчёт report.html не найден в каталоге reports\.
)

echo.
echo Код возврата: %EXIT_CODE%
pause
exit /b %EXIT_CODE%
