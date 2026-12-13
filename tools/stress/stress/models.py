from __future__ import annotations

from dataclasses import asdict, dataclass, field, is_dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from .sanitizer import mask_ip_partial


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format with millisecond precision."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _serialize(obj: Any) -> Any:
    """Recursively convert dataclasses, enums, and containers into JSON-safe primitives."""
    if isinstance(obj, Enum):
        return obj.value
    if is_dataclass(obj) and not isinstance(obj, type):
        data = {k: _serialize(v) for k, v in asdict(obj).items()}
        if isinstance(obj, VisitRecord):
            raw_ip = str(data.get("resolved_ip") or "").strip()
            if raw_ip:
                data["resolved_ip"] = str(data.get("ip_masked") or "") or mask_ip_partial(
                    raw_ip, force_mask_private=True
                )
        return data
    if isinstance(obj, dict):
        return {str(k): _serialize(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_serialize(v) for v in obj]
    return obj


class _SerializableMixin:
    """Mixin providing `.to_dict()` for all harness dataclasses."""

    def to_dict(self) -> dict[str, Any]:
        return _serialize(self)


class Status(str, Enum):
    """Outcome status for scenarios and checks."""

    PASS = "PASS"
    FAIL = "FAIL"
    WARN = "WARN"
    SKIP = "SKIP"


@dataclass
class Target(_SerializableMixin):
    """A network target tested during a stress or leak-detection scenario."""

    host: str
    ip: str | None = None
    port: int = 443
    scheme: str = "https"
    protocol: str = "h2"  # h1 / h2 / h3 / raw_tcp / udp / doh
    source: str = "control"  # control / tranco / cidr / crawl / non_ru_cdn / regression
    expected_ru: bool = True
    api_classified_ru: bool | None = None
    local_classified_ru: bool | None = None
    url_path: str = "/"


@dataclass
class VisitRecord(_SerializableMixin):
    """Observed routing and response record for a single target probe."""

    target: str
    ip_masked: str
    source: str
    protocol: str
    expected_ru: bool
    api_ru: bool | None
    local_ru: bool | None
    actual_route: str  # direct / proxy / blocked / error / unknown
    status_code: int | None = None
    latency_ms: float | None = None
    error: str | None = None
    discrepancy: bool = False
    ts: str = ""
    is_noise: bool = False
    noise_reason: str = ""
    resolved_ip: str = ""


@dataclass
class LeakFinding(_SerializableMixin):
    """Confirmed or suspected routing leak of Russian traffic through a proxy."""

    scenario: str
    process: str
    dest: str
    domain: str
    proxy: str
    reason: str
    source: str  # jsonl / legacy / ru_stats / external_ip / net_connections
    ts: str
    conn_id: str = ""
    raw_line: str = ""
    process_pid: int = 0
    proto: str = ""
    bytes_up: int | None = None
    bytes_down: int | None = None
    first_seen: str = ""
    sources: list[str] = field(default_factory=list)
    confirmations: int = 1


@dataclass
class AnomalyFinding(_SerializableMixin):
    """Non-leak operational anomaly, panic, stall, or classification discrepancy."""

    scenario: str
    kind: str
    severity: str  # WARN / ERROR / FAIL
    message: str
    ts: str
    seed: int | None = None
    step: int | None = None
    event: str = ""
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class PerfSample(_SerializableMixin):
    """Point-in-time resource sample for ashgate.exe during stress tests."""

    t_sec: float
    ts: str
    cpu_pct: float
    rss_mb: float
    vms_mb: float
    handles: int
    goroutines: int | None = None
    active_tcp: int | None = None
    active_udp: int | None = None


@dataclass
class Capabilities(_SerializableMixin):
    """Runtime capabilities probed from Ashgate's local API and environment."""

    api_available: bool = False
    version: str = ""
    build: str = ""
    running: bool = False
    admin: bool = False
    driver: bool = False
    has_ru_stats: bool = False
    has_ru_classify_process: bool = False
    has_ru_classify_domain_ip: bool = False
    ru_protection: bool = False
    ru_protect_published: bool = False
    kill_switch_on: bool = False
    log_dir: str = ""
    config_path: str = ""
    active_proxy_name: str = ""
    active_proxy_type: str = ""
    published_socks: str = ""
    published_http: str = ""
    bridge_ip_masked: str = ""
    hklm_policy_verified_clean: bool | None = None
    active_proxy_reason: str = ""
    available_proxies: list[str] = field(default_factory=list)
    client_routed_via_proxy: bool = False


@dataclass
class ScenarioResult(_SerializableMixin):
    """Structured result emitted by a single harness scenario."""

    name: str
    title_ru: str
    status: Status
    duration_sec: float
    what_done: str
    expected: str
    actual: str
    ru_via_proxy_delta: int = 0
    protected_delta: int = 0
    p50_ms: float | None = None
    p95_ms: float | None = None
    p99_ms: float | None = None
    errors_count: int = 0
    probe_noise_count: int = 0
    blocked_by_protection_count: int = 0
    quic_fallback_used: bool = False
    xhttp_rotations: int = 0
    xhttp_scales: int = 0
    xhttp_rotate_total: int = 0
    apply_ms: int | None = None
    leaks: list[LeakFinding] = field(default_factory=list)
    anomalies: list[AnomalyFinding] = field(default_factory=list)
    visits: list[VisitRecord] = field(default_factory=list)
    log_excerpt: list[str] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)
    started_at: str = ""
    finished_at: str = ""


@dataclass
class RunMetadata(_SerializableMixin):
    """Top-level metadata for a full harness execution."""

    run_id: str
    started_at: str
    finished_at: str
    duration_sec: float
    mode: str
    seed: int
    replay_cmd: str
    scenarios_requested: list[str]
    ashgate_version: str
    ashgate_build: str
    capabilities: dict[str, Any]
    verdict: str
    total_leaks: int
    exit_code: int
    policy_rollback_ok: bool | None = None
    proxy_route_verified: bool = True
    incomplete_run: bool = False
    incomplete_reason: str = ""
    active_proxy_name: str = ""
    active_proxy_reason: str = ""
    unremovable_temp_rules: list[dict[str, str]] = field(default_factory=list)
    config_rollback_error: str = ""


__all__ = [
    "AnomalyFinding",
    "Capabilities",
    "LeakFinding",
    "PerfSample",
    "RunMetadata",
    "ScenarioResult",
    "Status",
    "Target",
    "VisitRecord",
    "utc_now_iso",
]
