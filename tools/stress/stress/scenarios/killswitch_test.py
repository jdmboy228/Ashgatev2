from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path
from typing import Any

from ..api_client import (
    APIError,
    DEBUG_ENV_VAR,
    discover_via_cdp,
    discover_via_test_api_file,
    find_ashgate_exe,
    is_admin,
)
from ..fixtures import FOREIGN_IP_ECHO_URLS
from ..models import AnomalyFinding, ScenarioResult, Status, utc_now_iso
from ..sanitizer import mask_ip_partial
from .base import BaseScenario, RunContext, ensure_client_exe, make_skip_result


def _find_ashgate_roles() -> tuple[list[int], list[int]]:
    """Return (main_pids, guard_pids) for running ashgate.exe processes via psutil."""
    try:
        import psutil  # type: ignore[import-not-found]
    except ImportError:
        return [], []

    main_pids: list[int] = []
    guard_pids: list[int] = []
    for proc in psutil.process_iter(["pid", "name", "cmdline"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if name != "ashgate.exe":
                continue
            cmd = " ".join(proc.info.get("cmdline") or []).lower()
            if "killswitch-guard" in cmd:
                guard_pids.append(int(proc.info["pid"]))
            else:
                main_pids.append(int(proc.info["pid"]))
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return main_pids, guard_pids


def _kill_pid(pid: int) -> None:
    import psutil  # type: ignore[import-not-found]

    proc = psutil.Process(pid)
    proc.kill()
    try:
        proc.wait(timeout=5.0)
    except Exception:
        pass


class KillSwitchScenario(BaseScenario):
    """Проверка Kill Switch: автоперезапуск сторожа и блокировка WFP при аварийном убийстве ashgate.exe."""

    name = "killswitch"
    title_ru = "Kill Switch (WFP и сторожевой процесс)"

    def run(self, ctx: RunContext) -> ScenarioResult:
        started = time.monotonic()
        ks_flag = bool(ctx.options.get("killswitch") or ctx.options.get("killswitch_enabled"))
        if not ks_flag:
            return make_skip_result(
                self,
                what_done="Проверены параметры запуска.",
                expected="Флаг --killswitch для выполнения деструктивной проверки.",
                actual="Передайте флаг --killswitch для проверки Kill Switch",
                started_at=started,
            )
        if not is_admin():
            return make_skip_result(
                self,
                what_done="Проверены права процесса.",
                expected="Права администратора для управления WFP и процессами Ashgate.",
                actual="Для проверки Kill Switch требуются права администратора",
                started_at=started,
            )
        if not ctx.api_client.available or ctx.capabilities is None or not ctx.capabilities.active_proxy_name:
            return make_skip_result(
                self,
                what_done="Проверена доступность API Ashgate и активного прокси.",
                expected="Доступный API Ashgate и активный прокси.",
                actual="API Ashgate недоступен или отсутствует активный прокси",
                started_at=started,
            )

        exe = ensure_client_exe(ctx)
        ashgate_exe: Path | None = ctx.api_client.launched_exe
        if ashgate_exe is None:
            try:
                ashgate_exe = find_ashgate_exe()
            except FileNotFoundError:
                ashgate_exe = None

        anomalies: list[AnomalyFinding] = []
        guard_died_seen = False
        guard_restarted_seen = False
        guard_triggered_seen = False
        apply_ms: int | None = None
        probe_blocked = False
        probe_ip_masked = ""
        recovery_ok = False
        recovery_err = ""

        ctx.log_action("Включение killSwitch=true на временном правиле тестового клиента")
        try:
            ctx.config_guard.add_temp_proxy_rule(
                str(exe),
                ctx.capabilities.active_proxy_name,
                children=False,
                kill_switch=True,
            )
            if not ctx.capabilities.running:
                ctx.api_client.start_capture(wait_ready=True)
        except APIError as exc:
            msg = (
                "Сервер Ashgate отклонил подготовку проверки Kill Switch "
                "(HTTP 403 forbidden — ограничение тестового токена): "
                f"{ctx.masker.mask_text(exc.message)}"
                if exc.is_forbidden
                else f"Ошибка API при подготовке Kill Switch: {ctx.masker.mask_text(str(exc))}"
            )
            ctx.log_action(f"Kill Switch: FAIL ({msg})")
            return ScenarioResult(
                name=self.name,
                title_ru=self.title_ru,
                status=Status.FAIL,
                duration_sec=round(max(0.0, time.monotonic() - started), 3),
                what_done="Попытка включить временное правило с killSwitch=true и запустить перехват.",
                expected="Временное правило с Kill Switch активно, перехват запущен.",
                actual=msg,
                errors_count=1,
                anomalies=[
                    AnomalyFinding(
                        scenario=self.name,
                        kind="api_forbidden" if exc.is_forbidden else "killswitch_setup_failed",
                        severity="FAIL",
                        message=msg,
                        ts=utc_now_iso(),
                    )
                ],
                metrics={"http_status": exc.status},
            )

        # Ждём появления сторожевого процесса killswitch-guard
        guard_pids: list[int] = []
        main_pids: list[int] = []
        wait_guard_deadline = time.monotonic() + 8.0
        while time.monotonic() < wait_guard_deadline:
            main_pids, guard_pids = _find_ashgate_roles()
            if main_pids and guard_pids:
                break
            time.sleep(0.3)

        try:
            # Фаза 1: убийство ТОЛЬКО сторожа и ожидание авто-перезапуска
            if not guard_pids:
                anomalies.append(
                    AnomalyFinding(
                        scenario=self.name,
                        kind="guard_not_found",
                        severity="FAIL",
                        message="Сторожевой процесс killswitch-guard не обнаружен при включённом Kill Switch.",
                        ts=utc_now_iso(),
                    )
                )
            else:
                target_guard_pid = guard_pids[0]
                cursor1 = ctx.log_watcher.cursor()
                ctx.log_action(f"Фаза 1: завершение сторожа killswitch-guard (PID={target_guard_pid})")
                _kill_pid(target_guard_pid)

                deadline1 = time.monotonic() + 15.0
                while time.monotonic() < deadline1:
                    recs = ctx.log_watcher.read_new_jsonl(cursor1, advance=False)
                    died_idx = -1
                    start_idx = -1
                    for idx, rec in enumerate(recs):
                        ev = rec.get("event")
                        if ev == "killswitch.guard.died" and died_idx == -1:
                            died_idx = idx
                        elif ev == "killswitch.guard.start" and died_idx != -1:
                            start_idx = idx
                    if died_idx != -1:
                        guard_died_seen = True
                    if start_idx != -1:
                        guard_restarted_seen = True
                        break
                    time.sleep(0.3)

                if not (guard_died_seen and guard_restarted_seen):
                    anomalies.append(
                        AnomalyFinding(
                            scenario=self.name,
                            kind="guard_restart_missing",
                            severity="FAIL",
                            message=(
                                f"После убийства сторожа не дождались пары событий "
                                f"(died={guard_died_seen}, start={guard_restarted_seen})."
                            ),
                            ts=utc_now_iso(),
                        )
                    )

            # Фаза 2: убийство основного ashgate.exe и немедленная сетевая проба под WFP-блоком
            time.sleep(0.5)
            main_pids, guard_pids = _find_ashgate_roles()
            if not main_pids:
                anomalies.append(
                    AnomalyFinding(
                        scenario=self.name,
                        kind="main_pid_not_found",
                        severity="FAIL",
                        message="Основной процесс ashgate.exe не найден перед фазой 2.",
                        ts=utc_now_iso(),
                    )
                )
            else:
                cursor2 = ctx.log_watcher.cursor()
                ctx.log_action(f"Фаза 2: принудительное убийство ashgate.exe (PID={main_pids})")
                for mpid in main_pids:
                    _kill_pid(mpid)

                # Немедленная проверка, что тестовый клиент заблокирован WFP
                probe_res = ctx.worker.run_job(
                    exe,
                    {
                        "mode": "external_ip",
                        "urls": FOREIGN_IP_ECHO_URLS,
                        "proxy_url": None,
                        "timeout": 4.0,
                    },
                    timeout=12.0,
                )
                probe_ip = str(probe_res.get("ip") or "").strip()
                probe_blocked = not bool(probe_ip)
                if probe_ip:
                    probe_ip_masked = mask_ip_partial(
                        probe_ip,
                        force_mask_private=ctx.is_bridge_ip(probe_ip),
                    )
                    anomalies.append(
                        AnomalyFinding(
                            scenario=self.name,
                            kind="killswitch_traffic_leaked",
                            severity="FAIL",
                            message=(
                                f"Трафик перехватываемого приложения прошёл при мёртвом ashgate.exe "
                                f"(получен IP={probe_ip_masked})!"
                            ),
                            ts=utc_now_iso(),
                        )
                    )

                deadline2 = time.monotonic() + 10.0
                while time.monotonic() < deadline2:
                    recs = ctx.log_watcher.read_new_jsonl(cursor2, advance=False)
                    for rec in recs:
                        if rec.get("event") == "killswitch.guard.triggered":
                            guard_triggered_seen = True
                            if isinstance(rec.get("apply_ms"), (int, float)):
                                apply_ms = int(rec["apply_ms"])
                            break
                    if guard_triggered_seen:
                        break
                    time.sleep(0.25)

                if not guard_triggered_seen:
                    anomalies.append(
                        AnomalyFinding(
                            scenario=self.name,
                            kind="guard_triggered_missing",
                            severity="FAIL",
                            message="В ashgate.jsonl не найдено событие killswitch.guard.triggered.",
                            ts=utc_now_iso(),
                        )
                    )
        finally:
            # Фаза 3: перезапуск ashgate.exe и чистое восстановление исходной конфигурации/WFP
            ctx.log_action("Фаза 3: перезапуск Ashgate и снятие временного правила / WFP-фильтров")
            if ashgate_exe is not None and ashgate_exe.is_file():
                try:
                    env = os.environ.copy()
                    env[DEBUG_ENV_VAR] = f"--remote-debugging-port={ctx.api_client.cdp_port}"
                    proc = subprocess.Popen(
                        [str(ashgate_exe)],
                        env=env,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    if ctx.api_client._launched_proc is not None:
                        ctx.api_client._launched_proc = proc

                    test_api_path: Path | None = getattr(
                        ctx.api_client, "test_api_file_path", None
                    )
                    if test_api_path is None and isinstance(
                        getattr(ctx.api_client, "test_api_info", None), dict
                    ):
                        raw_path = ctx.api_client.test_api_info.get("path")
                        if raw_path:
                            test_api_path = Path(str(raw_path))

                    reconn_deadline = time.monotonic() + 25.0
                    reconnected = False
                    while time.monotonic() < reconn_deadline:
                        try:
                            base_url, tok, info = discover_via_test_api_file(
                                path=test_api_path,
                                timeout=2.0,
                                masker=ctx.masker,
                            )
                            ctx.api_client.base_url = base_url.rstrip("/")
                            ctx.api_client._token = tok
                            ctx.api_client.test_api_info = info
                            ctx.api_client.available = True
                            reconnected = True
                            break
                        except Exception:
                            pass

                        if ctx.api_client.mechanism == "explicit":
                            try:
                                ctx.api_client.get_state()
                                reconnected = True
                                break
                            except Exception:
                                pass
                        else:
                            try:
                                base_url, tok = discover_via_cdp(
                                    cdp_port=ctx.api_client.cdp_port,
                                    timeout=2.0,
                                    masker=ctx.masker,
                                )
                                ctx.api_client.base_url = base_url.rstrip("/")
                                ctx.api_client._token = tok
                                ctx.api_client.available = True
                                reconnected = True
                                break
                            except Exception:
                                pass
                        time.sleep(0.4)

                    if reconnected:
                        restore_detailed_fn = getattr(
                            ctx.config_guard, "restore_detailed", None
                        )
                        if callable(restore_detailed_fn):
                            res = restore_detailed_fn(retries=3)
                            if res.ok:
                                recovery_ok = True
                            else:
                                recovery_err = ctx.masker.mask_text(
                                    res.error
                                    or "Не удалось откатить временное правило после Kill Switch"
                                )
                        else:
                            try:
                                recovery_ok = bool(ctx.config_guard.restore())
                                if not recovery_ok:
                                    recovery_err = (
                                        "Откат временного правила после Kill Switch вернул False"
                                    )
                            except APIError as exc:
                                if exc.is_forbidden:
                                    recovery_err = (
                                        "HTTP 403 forbidden при снятии временного правила с killSwitch=true "
                                        "(ограничение тестового токена — удалите временное правило в Ashgate вручную)"
                                    )
                                else:
                                    recovery_err = ctx.masker.mask_text(str(exc))
                    else:
                        ctx.api_client.available = False
                        recovery_err = "Не удалось переподключиться к API Ashgate после перезапуска"
                except Exception as exc:
                    recovery_err = ctx.masker.mask_text(str(exc))
            else:
                recovery_err = "Исполняемый файл ashgate.exe не найден для перезапуска"

            if not recovery_ok:
                anomalies.append(
                    AnomalyFinding(
                        scenario=self.name,
                        kind="killswitch_recovery_failed",
                        severity="WARN",
                        message=f"Проблема при восстановлении после Kill Switch: {recovery_err}",
                        ts=utc_now_iso(),
                    )
                )

        has_fail = (
            not guard_died_seen
            or not guard_restarted_seen
            or not guard_triggered_seen
            or not probe_blocked
            or any(a.severity == "FAIL" for a in anomalies)
        )
        if has_fail:
            status = Status.FAIL
        elif anomalies:
            status = Status.WARN
        else:
            status = Status.PASS

        what_done = (
            "1) Убит сторож killswitch-guard и проверен его перезапуск; "
            "2) Убит основной процесс ashgate.exe и выполнена немедленная сетевая проба; "
            "3) Ashgate перезапущен для снятия WFP-блокировки и отката временного правила."
        )
        expected = (
            "События killswitch.guard.died -> killswitch.guard.start, затем "
            "killswitch.guard.triggered с блокировкой сети для тестового клиента и чистым восстановлением."
        )
        actual = (
            f"died={guard_died_seen}, restarted={guard_restarted_seen}, "
            f"triggered={guard_triggered_seen}, apply_ms={apply_ms}, "
            f"сеть заблокирована={'да' if probe_blocked else f'НЕТ (IP={probe_ip_masked})'}, "
            f"восстановление={'ок' if recovery_ok else recovery_err}."
        )
        ctx.log_action(f"Kill Switch: {status.value} ({actual})")

        return ScenarioResult(
            name=self.name,
            title_ru=self.title_ru,
            status=status,
            duration_sec=round(max(0.0, time.monotonic() - started), 3),
            what_done=what_done,
            expected=expected,
            actual=actual,
            apply_ms=apply_ms,
            errors_count=1 if has_fail else 0,
            anomalies=anomalies,
            metrics={
                "guard_died_seen": guard_died_seen,
                "guard_restarted_seen": guard_restarted_seen,
                "guard_triggered_seen": guard_triggered_seen,
                "apply_ms": apply_ms,
                "probe_blocked": probe_blocked,
                "recovery_ok": recovery_ok,
            },
        )
