"""Isolated Windows worker client for launching disguised/sandboxed Python probes."""

from __future__ import annotations

import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import uuid
from pathlib import Path
from typing import Any, Callable

from .sanitizer import SecretMasker, default_masker

__all__ = ["WorkerClient", "estimate_job_timeout"]


def estimate_job_timeout(job: dict[str, Any]) -> float:
    """Estimate a generous, workload-aware subprocess timeout (in seconds) for a worker job."""
    mode = str(job.get("mode") or "")
    if mode == "batch_requests":
        reqs = job.get("requests") or []
        default_timeout = float(job.get("timeout") or 8.0)
        eff_timeouts: list[float] = []
        for req in reqs:
            if isinstance(req, dict):
                rt = float(req.get("timeout") or default_timeout)
                proto = str(req.get("protocol") or "h2").lower()
            else:
                rt = default_timeout
                proto = "h2"
            eff_timeouts.append(min(rt, 3.5) if proto in ("udp", "h3") else rt)
        mw = max(1, min(int(job.get("max_workers") or 8), 16))
        eff_par = max(1.0, min(float(mw), float(max(1, len(reqs)))) * 0.65)
        total_work = sum(eff_timeouts) + (len(reqs) * 0.35)
        return round(max(60.0, (total_work / eff_par) + 35.0), 1)

    if mode == "load_stress":
        conc = max(1, int(job.get("concurrency") or 60))
        long_c = max(0, int(job.get("long_conns") or 0))
        hold = max(0.0, float(job.get("hold_sec") or 0.0))
        reconn = max(0, int(job.get("reconnects") or 0))
        rt = float(job.get("timeout") or 10.0)
        parallel_workers = min(32, conc)
        phase1 = math.ceil(conc / max(1, parallel_workers)) * rt
        phase2 = (hold + rt) if long_c > 0 else 0.0
        phase3 = math.ceil(reconn / max(1, min(16, reconn))) * rt if reconn > 0 else 0.0
        return round(max(90.0, phase1 + phase2 + phase3 + 45.0), 1)

    if mode in ("external_ip", "spawn_download_child"):
        urls = job.get("urls") or []
        rt = float(job.get("timeout") or 10.0)
        return round(max(30.0, max(1, len(urls)) * rt + 20.0), 1)

    return round(max(60.0, float(job.get("timeout") or 60.0)), 1)


def _resolve_base_python() -> tuple[Path, Path]:
    """Return ``(base_executable, base_prefix)`` avoiding Windows venv launcher stubs."""
    base_prefix = Path(sys.base_prefix).resolve()
    base_exe_raw = getattr(sys, "_base_executable", None)
    if base_exe_raw:
        cand = Path(base_exe_raw).resolve()
        if cand.is_file():
            return cand, base_prefix

    exe_cand = base_prefix / Path(sys.executable).name
    if exe_cand.is_file():
        return exe_cand, base_prefix

    py_cand = base_prefix / "python.exe"
    if py_cand.is_file():
        return py_cand, base_prefix

    return Path(sys.executable).resolve(), base_prefix


def _collect_python_paths() -> list[str]:
    """Collect ``tools/stress`` and active site-packages paths for isolated workers."""
    stress_root = str(Path(__file__).resolve().parent.parent)
    candidates: list[str] = [stress_root]

    venv_site = Path(sys.prefix) / "Lib" / "site-packages"
    if venv_site.is_dir():
        candidates.append(str(venv_site.resolve()))

    for entry in sys.path:
        if not entry:
            continue
        p = Path(entry)
        if p.exists():
            candidates.append(str(p.resolve()))

    return list(dict.fromkeys(candidates))


class WorkerClient:
    """Prepares isolated Python executable copies and runs ``stress.worker_entry`` jobs."""

    def __init__(self, runtime_dir: Path, masker: SecretMasker | None = None) -> None:
        self.runtime_dir = Path(runtime_dir)
        self.masker = masker or default_masker
        self._lock = threading.Lock()
        self._active_procs: set[subprocess.Popen[str]] = set()
        self._created_files: list[Path] = []
        self._created_dirs: list[Path] = []

    def _copy_isolated_python(self, target_exe: Path) -> Path:
        target_exe = Path(target_exe)
        target_dir = target_exe.parent
        target_dir.mkdir(parents=True, exist_ok=True)

        base_exe, base_prefix = _resolve_base_python()
        shutil.copy2(base_exe, target_exe)
        created: list[Path] = [target_exe]

        # Copy python*.dll and vcruntime*.dll so the renamed exe runs directly without venv stub
        dll_dirs = list(dict.fromkeys([base_prefix, base_exe.parent]))
        for d in dll_dirs:
            if not d.is_dir():
                continue
            for dll in d.glob("*.dll"):
                low = dll.name.lower()
                if not (low.startswith("python") or low.startswith("vcruntime")):
                    continue
                dst_dll = target_dir / dll.name
                if not dst_dll.exists():
                    shutil.copy2(dll, dst_dll)
                    created.append(dst_dll)

        # Write <exe_stem>._pth so stdlib, DLLs, tools/stress, and .venv site-packages load cleanly
        pth_entries: list[str] = []
        for std_sub in (base_prefix / "Lib", base_prefix / "DLLs"):
            if std_sub.is_dir():
                pth_entries.append(str(std_sub))
        pth_entries.extend(_collect_python_paths())
        pth_entries = list(dict.fromkeys(pth_entries))
        pth_entries.append("import site")

        pth_path = target_dir / f"{target_exe.stem}._pth"
        pth_path.write_text("\n".join(pth_entries) + "\n", encoding="utf-8")
        created.append(pth_path)

        with self._lock:
            self._created_files.extend(created)
        return target_exe

    def prepare_client_exe(self, name: str = "ashgate_stress_client.exe") -> Path:
        """Create an isolated Python executable inside ``runtime_dir / name``."""
        return self._copy_isolated_python(self.runtime_dir / name)

    def prepare_browser_sim_exe(self, browser_name: str = "chromium.exe") -> Path:
        """Create a browser-named copy in ``runtime_dir / 'browser_sim' / browser_name``."""
        sim_dir = self.runtime_dir / "browser_sim"
        with self._lock:
            if sim_dir not in self._created_dirs:
                self._created_dirs.append(sim_dir)
        return self._copy_isolated_python(sim_dir / browser_name)

    def prepare_download_child_exe(self) -> Path:
        """Create ``%TEMP%/ashgate-stress-child/dl_child.exe`` matching ``IsDownloadOrTempPath``."""
        child_dir = Path(tempfile.gettempdir()) / "ashgate-stress-child"
        with self._lock:
            if child_dir not in self._created_dirs:
                self._created_dirs.append(child_dir)
        return self._copy_isolated_python(child_dir / "dl_child.exe")

    def _build_worker_env(self) -> dict[str, str]:
        env = os.environ.copy()
        _, base_prefix = _resolve_base_python()
        env["PYTHONHOME"] = str(base_prefix)
        existing_pp = [p for p in env.get("PYTHONPATH", "").split(os.pathsep) if p]
        merged_pp = list(dict.fromkeys(_collect_python_paths() + existing_pp))
        env["PYTHONPATH"] = os.pathsep.join(merged_pp)
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"
        return env

    def _recover_partial_timeout(
        self,
        exe_name: str,
        job: dict[str, Any],
        timeout: float,
        progress_file: Path | None,
    ) -> dict[str, Any]:
        mode = str(job.get("mode") or "")
        lines: list[str] = []
        if progress_file is not None and progress_file.is_file():
            try:
                raw_text = progress_file.read_text(encoding="utf-8", errors="replace")
                lines = [self.masker.mask_text(ln) for ln in raw_text.splitlines() if ln.strip()]
            except OSError:
                lines = []

        if mode == "batch_requests":
            reqs = job.get("requests") or []
            completed: dict[int, dict[str, Any]] = {}
            for ln in lines:
                try:
                    obj = json.loads(ln)
                except json.JSONDecodeError:
                    continue
                if (
                    isinstance(obj, dict)
                    and isinstance(obj.get("idx"), int)
                    and isinstance(obj.get("result"), dict)
                ):
                    completed[obj["idx"]] = self.masker.mask_value(obj["result"])
            ordered_partial_results = [completed[i] for i in sorted(completed)]
            return {
                "mode": "batch_requests",
                "ok": False,
                "timed_out": True,
                "timeout_sec": timeout,
                "requested_count": len(reqs),
                "completed_count": len(completed),
                "results": ordered_partial_results,
                "error": (
                    f"Worker {exe_name} timed out after {timeout:.1f}s "
                    f"({len(completed)}/{len(reqs)} probes completed)"
                ),
            }

        if mode == "load_stress":
            last_prog: dict[str, Any] = {}
            for ln in lines:
                try:
                    obj = json.loads(ln)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict) and obj.get("type") == "load_progress":
                    last_prog = obj
            return {
                "mode": "load_stress",
                "ok": False,
                "timed_out": True,
                "timeout_sec": timeout,
                "latencies_ms": list(last_prog.get("latencies_ms") or []),
                "ok_count": int(last_prog.get("ok_count") or 0),
                "error_count": int(last_prog.get("error_count") or 0),
                "timeout_count": int(last_prog.get("timeout_count") or 0),
                "errors_by_kind": dict(last_prog.get("errors_by_kind") or {}),
                "by_target_type": dict(last_prog.get("by_target_type") or {}),
                "errors_sample": list(
                    self.masker.mask_value(last_prog.get("errors_sample") or [])
                ),
                "error": f"Worker {exe_name} timed out after {timeout:.1f}s (partial metrics recovered)",
            }

        return {
            "mode": mode,
            "ok": False,
            "timed_out": True,
            "timeout_sec": timeout,
            "error": f"Worker {exe_name} timed out after {timeout:.1f}s",
        }

    def run_job(
        self,
        exe_path: Path,
        job: dict[str, Any],
        *,
        timeout: float | None = None,
        on_pid: Callable[[int], None] | None = None,
        allow_partial_on_timeout: bool = True,
    ) -> dict[str, Any]:
        """Run ``exe_path -m stress.worker_entry`` with ``job`` on stdin and parse JSON stdout."""
        exe = Path(exe_path)
        env = self._build_worker_env()
        if timeout is None:
            timeout = estimate_job_timeout(job)

        mode = str(job.get("mode") or "")
        job_to_send = dict(job)
        progress_file: Path | None = None
        if mode in ("batch_requests", "load_stress"):
            self.runtime_dir.mkdir(parents=True, exist_ok=True)
            progress_file = self.runtime_dir / f".worker_progress_{uuid.uuid4().hex}.jsonl"
            job_to_send["progress_file"] = str(progress_file)

        payload = json.dumps(job_to_send, ensure_ascii=False)

        proc = subprocess.Popen(
            [str(exe), "-m", "stress.worker_entry"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
        with self._lock:
            self._active_procs.add(proc)

        try:
            if on_pid is not None:
                try:
                    on_pid(proc.pid)
                except Exception:
                    pass

            try:
                stdout_text, stderr_text = proc.communicate(input=payload, timeout=timeout)
            except subprocess.TimeoutExpired as exc:
                try:
                    proc.kill()
                except Exception:
                    pass
                try:
                    proc.communicate(timeout=2.0)
                except Exception:
                    pass
                if allow_partial_on_timeout:
                    return self._recover_partial_timeout(
                        exe.name, job, timeout, progress_file
                    )
                raise TimeoutError(
                    f"Worker {exe.name} (pid={proc.pid}) timed out after {timeout}s"
                ) from exc

            if proc.returncode != 0:
                err_detail = self.masker.mask_text(
                    (stderr_text or stdout_text or f"exit code {proc.returncode}").strip()
                )
                raise RuntimeError(f"Worker {exe.name} failed ({proc.returncode}): {err_detail}")

            raw_out = (stdout_text or "").strip()
            if not raw_out:
                raise RuntimeError(f"Worker {exe.name} produced empty stdout")
            try:
                parsed = json.loads(raw_out)
            except json.JSONDecodeError as exc:
                masked_out = self.masker.mask_text(raw_out[:500])
                raise RuntimeError(
                    f"Worker {exe.name} emitted invalid JSON: {masked_out}"
                ) from exc
            if not isinstance(parsed, dict):
                raise RuntimeError(f"Worker {exe.name} returned non-object JSON")
            return parsed
        finally:
            with self._lock:
                self._active_procs.discard(proc)
            if progress_file is not None:
                try:
                    progress_file.unlink(missing_ok=True)
                except OSError:
                    pass

    def cleanup(self) -> None:
        """Terminate any active worker processes and remove prepared worker artifacts."""
        with self._lock:
            procs = list(self._active_procs)
            self._active_procs.clear()
            files = list(self._created_files)
            self._created_files.clear()
            dirs = list(self._created_dirs)
            self._created_dirs.clear()

        for proc in procs:
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=3.0)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass

        # Always ensure known temp dirs are removed if created
        for d in dirs:
            shutil.rmtree(d, ignore_errors=True)
        default_child_dir = Path(tempfile.gettempdir()) / "ashgate-stress-child"
        if default_child_dir.exists():
            shutil.rmtree(default_child_dir, ignore_errors=True)
        browser_sim_dir = self.runtime_dir / "browser_sim"
        if browser_sim_dir.exists():
            shutil.rmtree(browser_sim_dir, ignore_errors=True)

        for f in files:
            try:
                if f.is_file():
                    f.unlink()
            except OSError:
                pass
