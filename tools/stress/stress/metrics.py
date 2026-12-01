"""Latency percentile helpers and ashgate.exe resource sampler."""

from __future__ import annotations

import logging
import threading
import time
from typing import Any

import psutil

from .api_client import AshgateAPIClient
from .models import PerfSample, utc_now_iso

__all__ = ["ResourceSampler", "calc_percentiles", "find_ashgate_pids"]

log = logging.getLogger(__name__)


def _percentile(sorted_vals: list[float], q: float) -> float:
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 2)
    pos = (q / 100.0) * (len(sorted_vals) - 1)
    lo = int(pos)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = pos - lo
    val = sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac
    return round(val, 2)


def calc_percentiles(
    latencies_ms: list[float],
) -> tuple[float | None, float | None, float | None]:
    """Return ``(p50, p95, p99)`` in ms rounded to 2 decimals, or ``(None, None, None)``."""
    cleaned = sorted(float(x) for x in latencies_ms if x is not None)
    if not cleaned:
        return None, None, None
    return (
        _percentile(cleaned, 50.0),
        _percentile(cleaned, 95.0),
        _percentile(cleaned, 99.0),
    )


def find_ashgate_pids() -> list[int]:
    """Return sorted PIDs of running ``ashgate.exe`` processes."""
    pids: list[int] = []
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            name = (proc.info.get("name") or "").strip().lower()
            if name == "ashgate.exe":
                pid = proc.info.get("pid")
                if isinstance(pid, int):
                    pids.append(pid)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return sorted(set(pids))


def _get_proc_handles(proc: psutil.Process) -> int:
    num_handles = getattr(proc, "num_handles", None)
    if callable(num_handles):
        return int(num_handles())
    num_fds = getattr(proc, "num_fds", None)
    if callable(num_fds):
        return int(num_fds())
    return 0


def _opt_int(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


class ResourceSampler:
    """Periodic sampler of ``ashgate.exe`` (+ child processes) and Go runtime counters."""

    def __init__(
        self,
        api_client: AshgateAPIClient | None = None,
        interval_sec: float = 1.0,
    ) -> None:
        self.api_client = api_client
        self.interval_sec = max(0.1, float(interval_sec))
        self._lock = threading.Lock()
        self._samples: list[PerfSample] = []
        self._proc_cache: dict[int, psutil.Process] = {}
        self._last_cpu_mono: dict[int, float] = {}
        self._started_monotonic: float | None = None
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        """Start background sampling thread if not already running."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            if self._started_monotonic is None:
                self._started_monotonic = time.monotonic()
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run_loop,
                name="ashgate-resource-sampler",
                daemon=True,
            )
            self._thread.start()

    def stop(self) -> list[PerfSample]:
        """Stop background sampling thread and return all collected samples."""
        with self._lock:
            thread = self._thread
            self._stop_event.set()
        if thread is not None and thread.is_alive():
            thread.join(timeout=max(2.0, self.interval_sec * 2.0))
        with self._lock:
            self._thread = None
            return list(self._samples)

    def _run_loop(self) -> None:
        # If a baseline sample was already captured right before start(), wait
        # one sampling interval first so we never measure a ~15-20 ms sub-tick
        # window that produces a bogus CPU spike on sample #1.
        with self._lock:
            has_baseline = len(self._samples) > 0
        if has_baseline and self._stop_event.wait(self.interval_sec):
            return
        while not self._stop_event.is_set():
            try:
                self.sample_once()
            except Exception as exc:
                log.debug("ResourceSampler sample_once error: %s", exc)
            if self._stop_event.wait(self.interval_sec):
                break

    def _collect_process_tree(self, root_pids: list[int]) -> dict[int, psutil.Process]:
        active: dict[int, psutil.Process] = {}
        for pid in root_pids:
            try:
                proc = self._proc_cache.get(pid) or psutil.Process(pid)
                active[pid] = proc
                for child in proc.children(recursive=True):
                    cpid = child.pid
                    active[cpid] = self._proc_cache.get(cpid) or child
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        # Refresh cache so cpu_percent(interval=None) maintains per-PID history
        self._proc_cache = active
        return active

    def sample_once(self) -> PerfSample | None:
        """Capture a single resource sample for ``ashgate.exe`` and its children."""
        now_mono = time.monotonic()
        with self._lock:
            if self._started_monotonic is None:
                self._started_monotonic = now_mono
            t_sec = round(max(0.0, now_mono - self._started_monotonic), 3)

        root_pids = find_ashgate_pids()
        procs = self._collect_process_tree(root_pids)

        cpu_pct = 0.0
        rss_bytes = 0
        vms_bytes = 0
        handles = 0
        proc_sampled = 0
        active_pids = set(procs.keys())

        for pid, proc in procs.items():
            try:
                raw_cpu = float(proc.cpu_percent(interval=None))
                prev_t = self._last_cpu_mono.get(pid)
                self._last_cpu_mono[pid] = now_mono
                # Guard against priming calls and ultra-short (<100 ms) windows
                # where Windows' 15.6 ms scheduler tick inflates cpu_percent.
                if prev_t is not None and (now_mono - prev_t) >= 0.1:
                    cpu_pct += raw_cpu
                mem = proc.memory_info()
                rss_bytes += int(mem.rss)
                vms_bytes += int(mem.vms)
                handles += _get_proc_handles(proc)
                proc_sampled += 1
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        for stale_pid in list(self._last_cpu_mono.keys()):
            if stale_pid not in active_pids:
                self._last_cpu_mono.pop(stale_pid, None)

        goroutines: int | None = None
        active_tcp: int | None = None
        active_udp: int | None = None
        if self.api_client is not None and self.api_client.available:
            try:
                st = self.api_client.get_state()
                if isinstance(st, dict):
                    goroutines = _opt_int(st.get("goroutines"))
                    active_tcp = _opt_int(
                        st.get("tcp")
                        if "tcp" in st
                        else st.get("activeTcp", st.get("active_tcp"))
                    )
                    active_udp = _opt_int(
                        st.get("udp")
                        if "udp" in st
                        else st.get("activeUdp", st.get("active_udp"))
                    )
            except Exception as exc:
                log.debug("ResourceSampler /api/state failed: %s", exc)

        if (
            proc_sampled == 0
            and goroutines is None
            and active_tcp is None
            and active_udp is None
        ):
            return None

        sample = PerfSample(
            t_sec=t_sec,
            ts=utc_now_iso(),
            cpu_pct=round(cpu_pct, 2),
            rss_mb=round(rss_bytes / (1024 * 1024), 2),
            vms_mb=round(vms_bytes / (1024 * 1024), 2),
            handles=handles,
            goroutines=goroutines,
            active_tcp=active_tcp,
            active_udp=active_udp,
        )
        with self._lock:
            self._samples.append(sample)
        return sample

    def samples(self) -> list[PerfSample]:
        """Return a shallow copy of collected :class:`PerfSample` items."""
        with self._lock:
            return list(self._samples)

    def growth_summary(self) -> dict[str, Any]:
        """Return start/end/peak/delta summary across all collected samples."""
        with self._lock:
            items = list(self._samples)

        if not items:
            return {
                "cpu_avg": None,
                "cpu_peak": None,
                "rss_start_mb": None,
                "rss_end_mb": None,
                "rss_peak_mb": None,
                "rss_delta_mb": None,
                "handles_start": None,
                "handles_end": None,
                "handles_peak": None,
                "handles_delta": None,
                "goroutines_start": None,
                "goroutines_end": None,
                "goroutines_delta": None,
            }

        if len(items) > 1 and items[0].t_sec == 0.0 and items[0].cpu_pct == 0.0:
            cpu_vals = [s.cpu_pct for s in items[1:]]
        else:
            cpu_vals = [s.cpu_pct for s in items]
        rss_vals = [s.rss_mb for s in items]
        handle_vals = [s.handles for s in items]
        g_vals = [s.goroutines for s in items if s.goroutines is not None]

        if g_vals:
            g_start: int | None = g_vals[0]
            g_end: int | None = g_vals[-1]
            g_delta: int | None = g_vals[-1] - g_vals[0]
        else:
            g_start = None
            g_end = None
            g_delta = None

        return {
            "cpu_avg": round(sum(cpu_vals) / len(cpu_vals), 2),
            "cpu_peak": round(max(cpu_vals), 2),
            "rss_start_mb": round(rss_vals[0], 2),
            "rss_end_mb": round(rss_vals[-1], 2),
            "rss_peak_mb": round(max(rss_vals), 2),
            "rss_delta_mb": round(rss_vals[-1] - rss_vals[0], 2),
            "handles_start": handle_vals[0],
            "handles_end": handle_vals[-1],
            "handles_peak": max(handle_vals),
            "handles_delta": handle_vals[-1] - handle_vals[0],
            "goroutines_start": g_start,
            "goroutines_end": g_end,
            "goroutines_delta": g_delta,
        }
