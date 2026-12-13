from __future__ import annotations

import ipaddress
import json
import random
import re
import time
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

from ..api_client import AshgateAPIClient
from ..config_backup import ConfigGuard
from ..fixtures import FOREIGN_IP_ECHO_URLS, TLS_PROFILES, USER_AGENTS
from ..leak_detector import LeakDetector
from ..logs_watcher import LogWatcher
from ..models import (
    Capabilities,
    LeakFinding,
    PerfSample,
    ScenarioResult,
    Status,
    Target,
    VisitRecord,
    utc_now_iso,
)
from ..rubypass_local import RuBypassLocal
from ..sanitizer import SecretMasker, mask_ip_partial, split_host_port

if TYPE_CHECKING:
    from ..state_store import StateStore
    from ..target_discovery import TargetDiscovery
    from ..worker_client import WorkerClient

_RE_TRACE_IP = re.compile(r"(?m)^ip=([^\s\r\n]+)")
_RE_PLAIN_IP = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b|(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}"
)


@dataclass
class RunContext:
    """Shared execution context passed to every stress scenario and fuzz round."""

    seed: int
    rng: random.Random
    api_client: AshgateAPIClient
    config_guard: ConfigGuard
    log_watcher: LogWatcher
    rubypass: RuBypassLocal
    leak_detector: LeakDetector
    state_store: StateStore
    discovery: TargetDiscovery
    worker: WorkerClient
    masker: SecretMasker
    capabilities: Capabilities | None = None
    options: dict[str, Any] = field(default_factory=dict)
    client_exe: Path | None = None
    direct_external_ip: str | None = None
    bridge_ips: list[str] = field(default_factory=list)
    perf_samples: list[PerfSample] = field(default_factory=list)
    action_log: list[str] = field(default_factory=list)
    client_routed_via_proxy: bool = False
    on_step: Callable[[str], None] | None = None
    on_leak: Callable[[LeakFinding], None] | None = None
    on_incomplete_banner: Callable[[str, list[str]], None] | None = None

    def log_action(self, msg: str) -> str:
        """Timestamp, mask secrets/bridge IPs, record in action_log, and notify on_step."""
        ts = datetime.now().strftime("%H:%M:%S")
        masked = self.masker.mask_text(str(msg))
        line = f"[{ts}] {masked}"
        self.action_log.append(line)
        if self.on_step is not None:
            try:
                self.on_step(line)
            except Exception:
                pass
        return line

    def emit_leaks(self, leaks: list[LeakFinding]) -> None:
        """Immediately emit each detected LeakFinding to the live callback if set."""
        if self.on_leak is None:
            return
        for leak in leaks:
            try:
                self.on_leak(leak)
            except Exception:
                pass

    def pick_user_agent(self) -> str:
        """Return a deterministic-seeded User-Agent string."""
        return self.rng.choice(USER_AGENTS)

    def pick_tls_profile(self) -> str:
        """Return a deterministic-seeded TLS profile name."""
        profile = self.rng.choice(TLS_PROFILES)
        return str(profile["name"])

    def is_bridge_ip(self, ip_or_host: str | None) -> bool:
        """Return True if ip_or_host matches any known bridge IP/host in memory."""
        if not ip_or_host:
            return False
        host, _ = split_host_port(str(ip_or_host).strip())
        clean = host.strip("[]").strip().lower()
        if not clean:
            return False
        known = {h.strip("[]").strip().lower() for h in self.bridge_ips if h}
        known.update(h.strip("[]").strip().lower() for h in self.masker.get_bridge_hosts() if h)
        if clean in known:
            return True
        try:
            obs_addr = ipaddress.ip_address(clean)
            if isinstance(obs_addr, ipaddress.IPv6Address) and obs_addr.ipv4_mapped is not None:
                obs_addr = obs_addr.ipv4_mapped
            for k in known:
                try:
                    k_addr = ipaddress.ip_address(k)
                    if isinstance(k_addr, ipaddress.IPv6Address) and k_addr.ipv4_mapped is not None:
                        k_addr = k_addr.ipv4_mapped
                    if obs_addr == k_addr:
                        return True
                except ValueError:
                    continue
        except ValueError:
            pass
        return False

    def has_literal_bridge_ips(self) -> bool:
        """Return True if at least one known bridge entry is an IP literal."""
        for entry in self.bridge_ips:
            host, _ = split_host_port(str(entry).strip())
            clean = host.strip("[]").strip()
            try:
                ipaddress.ip_address(clean)
                return True
            except ValueError:
                continue
        return False


class BaseScenario(ABC):
    """Abstract base class for Ashgate stress and leak-detection scenarios."""

    name: str = ""
    title_ru: str = ""

    @abstractmethod
    def run(self, ctx: RunContext) -> ScenarioResult:
        """Execute the scenario against RunContext and return ScenarioResult."""


def make_skip_result(
    scenario: BaseScenario,
    *,
    what_done: str,
    expected: str,
    actual: str,
    started_at: float,
    metrics: dict[str, Any] | None = None,
) -> ScenarioResult:
    """Construct a consistent SKIP ScenarioResult."""
    return ScenarioResult(
        name=scenario.name,
        title_ru=scenario.title_ru,
        status=Status.SKIP,
        duration_sec=round(max(0.0, time.monotonic() - started_at), 3),
        what_done=what_done,
        expected=expected,
        actual=actual,
        metrics=metrics or {},
    )


def parse_ip_from_text(text: str) -> str | None:
    """Extract a valid IPv4/IPv6 address from plain text, JSON, or Cloudflare trace output."""
    raw = (text or "").strip()
    if not raw:
        return None

    m_trace = _RE_TRACE_IP.search(raw)
    if m_trace:
        cand = m_trace.group(1).strip().strip("[]")
        try:
            ipaddress.ip_address(cand)
            return cand
        except ValueError:
            pass

    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                for key in ("ip", "origin", "query", "address"):
                    val = obj.get(key)
                    if isinstance(val, str):
                        cand = val.split(",")[0].strip().strip("[]")
                        try:
                            ipaddress.ip_address(cand)
                            return cand
                        except ValueError:
                            pass
        except json.JSONDecodeError:
            pass

    for line in raw.splitlines():
        cand = line.strip().strip("[]")
        try:
            ipaddress.ip_address(cand)
            return cand
        except ValueError:
            pass

    for m in _RE_PLAIN_IP.finditer(raw):
        cand = m.group(0).strip("[]")
        try:
            ipaddress.ip_address(cand)
            return cand
        except ValueError:
            continue
    return None


def probe_direct_external_ip(
    urls: list[str] | None = None,
    *,
    timeout: float = 5.0,
) -> str | None:
    """Probe the current Python process's unproxied external IP via public echo URLs."""
    for url in urls or FOREIGN_IP_ECHO_URLS:
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": USER_AGENTS[0]},
                method="GET",
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read(4096).decode("utf-8", errors="replace")
            ip = parse_ip_from_text(body)
            if ip:
                return ip
        except (urllib.error.URLError, urllib.error.HTTPError, OSError, ValueError):
            continue
    return None


def ensure_client_exe(ctx: RunContext) -> Path:
    """Return prepared client_exe in ctx, creating it on demand if missing."""
    if ctx.client_exe is None:
        ctx.client_exe = ctx.worker.prepare_client_exe()
    return ctx.client_exe


def build_request_spec(
    target: Target,
    ctx: RunContext,
    *,
    proxy_url: str | None = None,
    timeout: float = 8.0,
    max_bytes: int = 32768,
) -> dict[str, Any]:
    """Build one worker_entry.py `batch_requests` request dictionary from a Target."""
    return {
        "host": target.host,
        "ip": target.ip,
        "port": int(target.port),
        "scheme": target.scheme,
        "protocol": target.protocol,
        "path": target.url_path or "/",
        "user_agent": ctx.pick_user_agent(),
        "tls_profile": ctx.pick_tls_profile(),
        "proxy_url": proxy_url,
        "timeout": float(timeout),
        "max_bytes": int(max_bytes),
    }


def _extract_valid_ip(value: str) -> str:
    clean = (value or "").strip().strip("[]").split("%", 1)[0]
    if not clean:
        return ""
    try:
        ipaddress.ip_address(clean)
        return clean
    except ValueError:
        return ""


def _classify_probe_noise(
    *,
    tgt: Target,
    res_proto: str,
    err_str: str | None,
    status_code: int | None,
    quic_fallback: bool,
    leaked_visit: bool,
    actual_route: str,
) -> tuple[bool, str]:
    """Return (is_noise, noise_reason) for expected non-actionable probe errors."""
    if status_code is not None or not err_str:
        return False, ""
    if leaked_visit or (tgt.expected_ru and actual_route == "proxy"):
        return False, ""

    err_low = err_str.lower()
    if tgt.source == "cidr" and (
        err_low == "udp_timeout_no_reply"
        or "timeout" in err_low
        or "timed out" in err_low
        or "refused" in err_low
        or "reset" in err_low
        or "10060" in err_low
        or "10061" in err_low
        or "10054" in err_low
        or "oserror" in err_low
        or "connecterror" in err_low
    ):
        return True, "cidr_random_ip_unreachable"

    if err_low == "udp_timeout_no_reply" and (
        quic_fallback or (res_proto == "udp" and (tgt.source != "control" or tgt.port != 53))
    ):
        return True, "quic_fallback_no_reply" if quic_fallback else "udp_no_reply"

    if (
        res_proto == "h3"
        and not quic_fallback
        and tgt.source != "control"
        and ("timeout" in err_low or "timed out" in err_low or "udp_timeout_no_reply" in err_low)
    ):
        return True, "quic_handshake_timeout_non_control"

    if tgt.source != "control" and (
        "getaddrinfo failed" in err_low
        or "nxdomain" in err_low
        or "name or service not known" in err_low
        or "no such host" in err_low
        or "could not resolve" in err_low
    ):
        return True, "dns_nxdomain_non_control"

    return False, ""


def reconcile_blocked_visits(
    visits: list[VisitRecord],
    blocked_items: list[dict[str, Any]],
) -> int:
    """Mark errored visits whose destination was blocked by Ashgate protection as actual_route='blocked'."""
    if not visits or not blocked_items:
        return 0
    blocked_hosts: set[str] = set()
    blocked_domains: set[str] = set()
    for item in blocked_items:
        dest_val = str(item.get("dest") or "").strip()
        if dest_val:
            host, _ = split_host_port(dest_val)
            clean_h = host.strip("[]").strip().lower()
            if clean_h:
                blocked_hosts.add(clean_h)
        dom_val = str(item.get("domain") or "").strip().rstrip(".").lower()
        if dom_val:
            blocked_domains.add(dom_val)

    marked = 0
    for v in visits:
        if v.actual_route != "error" or v.status_code is not None:
            continue
        v_dom = (v.target or "").strip().rstrip(".").lower()
        v_ip_r = (v.resolved_ip or "").strip().lower()
        v_ip_m = (v.ip_masked or "").strip().lower()
        if (
            (v_dom and (v_dom in blocked_hosts or v_dom in blocked_domains))
            or (v_ip_r and (v_ip_r in blocked_hosts or mask_ip_partial(v_ip_r).lower() in blocked_hosts))
            or (v_ip_m and v_ip_m in blocked_hosts)
        ):
            v.actual_route = "blocked"
            v.is_noise = False
            v.noise_reason = ""
            marked += 1
    return marked


def reconcile_visit_noise(
    visits: list[VisitRecord],
    leaks: list[LeakFinding],
) -> tuple[int, int]:
    """Ensure leaked visits are never marked noise and return (real_errors, noise_count)."""
    if leaks:
        leaked_domains = {
            (lk.domain or "").strip().rstrip(".").lower()
            for lk in leaks
            if (lk.domain or "").strip()
        }
        leaked_ips: set[str] = set()
        for lk in leaks:
            host, _ = split_host_port(str(lk.dest or ""))
            clean = host.strip("[]").strip().lower()
            if clean:
                leaked_ips.add(clean)
        for v in visits:
            if not v.is_noise:
                continue
            v_dom = (v.target or "").strip().rstrip(".").lower()
            v_ip_m = (v.ip_masked or "").strip().lower()
            v_ip_r = (v.resolved_ip or "").strip().lower()
            if (
                (v.expected_ru and v.actual_route == "proxy")
                or (v_dom and v_dom in leaked_domains)
                or (v_ip_m and v_ip_m in leaked_ips)
                or (v_ip_r and v_ip_r in leaked_ips)
            ):
                v.is_noise = False
                v.noise_reason = ""

    real_err_count = sum(
        1
        for v in visits
        if v.status_code is None and v.error and not v.is_noise and v.actual_route != "blocked"
    )
    noise_count = sum(1 for v in visits if v.is_noise)
    return real_err_count, noise_count


def results_to_visits(
    targets: list[Target],
    results: list[dict[str, Any]],
    ctx: RunContext,
    *,
    proxy_forced: bool = False,
) -> tuple[list[VisitRecord], list[tuple[str, str]], list[float]]:
    """Convert worker batch_requests results into VisitRecords, echo IPs, and latencies."""
    visits: list[VisitRecord] = []
    external_ru_ips: list[tuple[str, str]] = []
    latencies: list[float] = []

    target_by_key: dict[tuple[str, str], Target] = {}
    target_by_host: dict[str, Target] = {}
    for t in targets:
        target_by_key.setdefault((t.host.lower(), t.protocol.lower()), t)
        target_by_host.setdefault(t.host.lower(), t)

    for idx, res in enumerate(results):
        res_host = str(res.get("host") or "").strip().lower()
        res_proto = str(res.get("protocol") or "").strip().lower()
        if idx < len(targets) and (not res_host or targets[idx].host.lower() == res_host):
            tgt = targets[idx]
        elif (res_host, res_proto) in target_by_key:
            tgt = target_by_key[(res_host, res_proto)]
        elif res_host in target_by_host:
            tgt = target_by_host[res_host]
        else:
            tgt = Target(
                host=str(res.get("host") or ""),
                ip=res.get("ip"),
                protocol=str(res.get("protocol") or "h2"),
            )
        obs_ip = res.get("observed_ip")
        obs_ip_str = str(obs_ip).strip() if obs_ip else ""
        res_ip = str(res.get("ip") or tgt.ip or "").strip()
        resolved_ip_clean = _extract_valid_ip(res_ip)
        status_code = res.get("status_code")
        latency = res.get("latency_ms")
        err = res.get("error")
        err_str = ctx.masker.mask_text(str(err)) if err else None

        if isinstance(latency, (int, float)) and latency >= 0:
            latencies.append(float(latency))

        is_bridge = bool(obs_ip_str and ctx.is_bridge_ip(obs_ip_str))
        if tgt.expected_ru and obs_ip_str:
            external_ru_ips.append((tgt.host, obs_ip_str))

        if err_str and status_code is None and not obs_ip_str:
            actual_route = "error"
        elif is_bridge:
            actual_route = "proxy"
        elif proxy_forced and not tgt.expected_ru:
            actual_route = "proxy"
        elif obs_ip_str and ctx.direct_external_ip and obs_ip_str == ctx.direct_external_ip:
            actual_route = "direct"
        elif status_code is not None or (res.get("bytes_read") or 0) > 0:
            actual_route = "direct" if tgt.expected_ru else "unknown"
        else:
            actual_route = "unknown"

        discrepancy = bool(
            tgt.api_classified_ru is not None
            and tgt.local_classified_ru is not None
            and tgt.api_classified_ru != tgt.local_classified_ru
        )
        leaked_visit = bool(tgt.expected_ru and is_bridge)
        eff_proto = str(res.get("protocol") or tgt.protocol)
        is_noise, noise_reason = _classify_probe_noise(
            tgt=tgt,
            res_proto=eff_proto.lower(),
            err_str=err_str,
            status_code=int(status_code) if status_code is not None else None,
            quic_fallback=bool(res.get("quic_fallback", False)),
            leaked_visit=leaked_visit,
            actual_route=actual_route,
        )

        masked_ip = (
            mask_ip_partial(res_ip or obs_ip_str, force_mask_private=is_bridge)
            if (res_ip or obs_ip_str)
            else ""
        )
        visits.append(
            VisitRecord(
                target=ctx.masker.mask_text(tgt.host),
                ip_masked=ctx.masker.mask_text(masked_ip),
                source=tgt.source,
                protocol=eff_proto,
                expected_ru=tgt.expected_ru,
                api_ru=tgt.api_classified_ru,
                local_ru=tgt.local_classified_ru,
                actual_route=actual_route,
                status_code=int(status_code) if status_code is not None else None,
                latency_ms=round(float(latency), 2) if isinstance(latency, (int, float)) else None,
                error=err_str,
                discrepancy=discrepancy,
                ts=utc_now_iso(),
                is_noise=is_noise,
                noise_reason=noise_reason,
                resolved_ip=resolved_ip_clean,
            )
        )

        visit_key = tgt.host or res_ip
        if visit_key and not ctx.is_bridge_ip(visit_key):
            try:
                ctx.state_store.record_visit(
                    visit_key,
                    leaked=leaked_visit,
                    discrepancy=discrepancy,
                    source=tgt.source,
                    protocol=eff_proto,
                )
            except Exception:
                pass

    return visits, external_ru_ips, latencies


__all__ = [
    "BaseScenario",
    "RunContext",
    "build_request_spec",
    "ensure_client_exe",
    "make_skip_result",
    "parse_ip_from_text",
    "probe_direct_external_ip",
    "reconcile_blocked_visits",
    "reconcile_visit_noise",
    "results_to_visits",
]
