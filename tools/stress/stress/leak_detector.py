from __future__ import annotations

import ipaddress
import json
import re
import time
from collections import Counter
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from typing import Any

from .api_client import AshgateAPIClient
from .logs_watcher import LogCursor, LogWatcher, count_xhttp_rotations
from .models import AnomalyFinding, LeakFinding, VisitRecord, utc_now_iso
from .rubypass_local import RuBypassLocal
from .sanitizer import SecretMasker, default_masker, mask_ip_partial, split_host_port

_ANOMALY_EVENT_MAP: dict[str, tuple[str, str]] = {
    "runtime.panic": ("FAIL", "runtime_panic"),
    "watchdog.goroutine.stalled": ("FAIL", "goroutine_stalled"),
    "watchdog.op.slow": ("WARN", "watchdog_op_slow"),
    "perf.anomaly": ("WARN", "perf_anomaly"),
    "log.buffer.dropped": ("WARN", "log_buffer_dropped"),
    "driver.error": ("ERROR", "driver_error"),
    "vless.bridge.failed": ("ERROR", "vless_bridge_failed"),
    "tunnel.timeout": ("WARN", "tunnel_timeout"),
    "failover.suspect": ("WARN", "failover_suspect"),
    "failover.server.switch": ("WARN", "failover_server_switch"),
    "killswitch.firewall.disabled": ("WARN", "killswitch_firewall_disabled"),
}

_BRIDGE_LIFECYCLE_EVENTS = frozenset(
    {"vless.bridge.stop", "vless.bridge.start", "vless.bridge.restart"}
)

_EXPECTED_XHTTP_LIFECYCLE_EVENTS = frozenset({"vless.xhttp.rotate"})


@dataclass
class WindowSnapshot:
    """State and log baseline captured before a scenario or step runs."""

    started_at: str
    started_monotonic: float
    ru_stats: dict[str, Any]
    log_cursor: LogCursor
    ru_bypass_exclude: list[str] = field(default_factory=list)


@dataclass
class WindowVerdict:
    """Aggregated multi-layer leak and anomaly verdict for an inspected window."""

    scenario: str
    ru_via_proxy_delta: int = 0
    protected_delta: int = 0
    leaks: list[LeakFinding] = field(default_factory=list)
    anomalies: list[AnomalyFinding] = field(default_factory=list)
    log_excerpt: list[str] = field(default_factory=list)
    new_jsonl_count: int = 0
    new_legacy_count: int = 0
    ru_bypassed_count: int = 0
    dns_redirected_count: int = 0
    xhttp_rotations: int = 0
    xhttp_scales: int = 0
    xhttp_rotate_total: int = 0
    deferred_leaks: list[LeakFinding] = field(default_factory=list)
    blocked_by_protection: list[dict[str, Any]] = field(default_factory=list)
    blocked_by_protection_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario": self.scenario,
            "ru_via_proxy_delta": self.ru_via_proxy_delta,
            "protected_delta": self.protected_delta,
            "leaks": [lk.to_dict() for lk in self.leaks],
            "anomalies": [an.to_dict() for an in self.anomalies],
            "log_excerpt": list(self.log_excerpt),
            "new_jsonl_count": self.new_jsonl_count,
            "new_legacy_count": self.new_legacy_count,
            "ru_bypassed_count": self.ru_bypassed_count,
            "dns_redirected_count": self.dns_redirected_count,
            "xhttp_rotations": self.xhttp_rotations,
            "xhttp_scales": self.xhttp_scales,
            "xhttp_rotate_total": self.xhttp_rotate_total,
            "deferred_leaks": [lk.to_dict() for lk in self.deferred_leaks],
            "blocked_by_protection": list(self.blocked_by_protection),
            "blocked_by_protection_count": self.blocked_by_protection_count,
        }


_RE_ISO_FRAC = re.compile(r"\.(\d+)(?=(?:Z|[+-]\d{2}:?\d{2})?$)")


def _parse_iso_ts(ts_str: str) -> datetime | None:
    """Parse an RFC3339/ISO-8601 timestamp with Z, offset, or nanosecond precision."""
    raw = str(ts_str or "").strip()
    if not raw:
        return None
    norm = _RE_ISO_FRAC.sub(lambda m: "." + m.group(1)[:6], raw)
    if norm.endswith(("Z", "z")):
        norm = norm[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(norm)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _safe_int(value: Any, default: int = 0) -> int:
    """Convert numeric values (excluding bool) to int, falling back to default."""
    if value is None or isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _safe_opt_int(value: Any) -> int | None:
    """Convert optional numeric values (excluding bool) to int or None."""
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _collect_sources(leak: LeakFinding) -> list[str]:
    """Return unique ordered confirming source tags for a LeakFinding."""
    raw = list(leak.sources or [])
    if not raw and leak.source:
        raw = [leak.source]
    out: list[str] = []
    seen: set[str] = set()
    for s in raw:
        val = str(s or "").strip()
        if val and val not in seen:
            seen.add(val)
            out.append(val)
    return out


def _pick_earliest_ts(ts_a: str, ts_b: str) -> str:
    """Return the chronologically earlier timestamp string among two candidates."""
    a = (ts_a or "").strip()
    b = (ts_b or "").strip()
    if not a:
        return b
    if not b:
        return a
    dt_a = _parse_iso_ts(a)
    dt_b = _parse_iso_ts(b)
    if dt_a is not None and dt_b is not None:
        return a if dt_a <= dt_b else b
    return a


def _max_opt_int(a: int | None, b: int | None) -> int | None:
    if a is None:
        return b
    if b is None:
        return a
    return max(a, b)


def _leaks_match(a: LeakFinding, b: LeakFinding, window_sec: float) -> bool:
    """Return True if two LeakFindings describe the same connection within window_sec."""
    a_dest = (a.dest or "").strip().lower() or (a.domain or "").strip().lower()
    b_dest = (b.dest or "").strip().lower() or (b.domain or "").strip().lower()
    if a_dest != b_dest:
        return False

    a_pid = _safe_int(a.process_pid, 0)
    b_pid = _safe_int(b.process_pid, 0)
    a_proc = (a.process or "").strip().lower()
    b_proc = (b.process or "").strip().lower()

    if a_pid > 0 and b_pid > 0:
        if a_pid != b_pid:
            return False
    elif a_pid > 0 or b_pid > 0:
        if a_proc and b_proc:
            if a_proc != b_proc:
                return False
        elif a.conn_id and b.conn_id and a.conn_id == b.conn_id:
            pass
        else:
            return False
    else:
        if a_proc != b_proc:
            return False
        if not a_dest and not a_proc:
            if a.conn_id and b.conn_id:
                if a.conn_id != b.conn_id:
                    return False
            elif a.reason != b.reason:
                return False

    a_proto = (a.proto or "").strip().upper()
    b_proto = (b.proto or "").strip().upper()
    if a_proto and b_proto and a_proto != b_proto:
        return False

    a_dt = _parse_iso_ts(a.first_seen or a.ts)
    b_dt = _parse_iso_ts(b.first_seen or b.ts)
    if a_dt is not None and b_dt is not None:
        if abs((a_dt - b_dt).total_seconds()) > window_sec:
            return False

    return True


def _merge_leak_pair(base: LeakFinding, inc: LeakFinding) -> LeakFinding:
    """Merge two matching LeakFindings, enriching fields and combining sources."""
    merged_sources = _collect_sources(base)
    seen = set(merged_sources)
    for src in _collect_sources(inc):
        if src not in seen:
            seen.add(src)
            merged_sources.append(src)

    earliest_first_seen = _pick_earliest_ts(
        base.first_seen or base.ts,
        inc.first_seen or inc.ts,
    )
    earliest_ts = _pick_earliest_ts(base.ts, inc.ts)
    proto = (base.proto or inc.proto or "").strip().upper()
    pid = _safe_int(base.process_pid, 0) or _safe_int(inc.process_pid, 0)

    return replace(
        base,
        scenario=base.scenario or inc.scenario,
        process=base.process or inc.process,
        dest=base.dest or inc.dest,
        domain=base.domain or inc.domain,
        proxy=base.proxy or inc.proxy,
        reason=base.reason or inc.reason,
        source=base.source or inc.source,
        ts=earliest_ts,
        conn_id=base.conn_id or inc.conn_id,
        raw_line=base.raw_line or inc.raw_line,
        process_pid=pid,
        proto=proto,
        bytes_up=_max_opt_int(base.bytes_up, inc.bytes_up),
        bytes_down=_max_opt_int(base.bytes_down, inc.bytes_down),
        first_seen=earliest_first_seen,
        sources=merged_sources,
        confirmations=max(len(merged_sources), 1),
    )


def deduplicate_leaks(
    leaks: list[LeakFinding], *, window_sec: float = 15.0
) -> list[LeakFinding]:
    """Deduplicate leaks by (pid/process, proto, dest) within window_sec, merging sources and traffic."""
    merged: list[LeakFinding] = []
    for raw in leaks:
        sources = _collect_sources(raw)
        normalized = replace(
            raw,
            proto=(raw.proto or "").strip().upper(),
            first_seen=raw.first_seen or raw.ts,
            sources=sources,
            confirmations=max(len(sources), _safe_int(raw.confirmations, 1), 1),
        )
        matched_idx: int | None = None
        for idx, existing in enumerate(merged):
            if _leaks_match(existing, normalized, window_sec):
                matched_idx = idx
                break
        if matched_idx is not None:
            merged[matched_idx] = _merge_leak_pair(merged[matched_idx], normalized)
        else:
            merged.append(normalized)
    return merged


def _split_excludes(
    excludes: list[str] | None,
) -> tuple[list[str], list[ipaddress.IPv4Network | ipaddress.IPv6Network]]:
    domains: list[str] = []
    prefixes: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for raw in excludes or []:
        s = str(raw or "").strip()
        if not s:
            continue
        try:
            if "/" in s:
                prefixes.append(ipaddress.ip_network(s, strict=False))
            else:
                addr = ipaddress.ip_address(s)
                if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                    addr = addr.ipv4_mapped
                prefixes.append(ipaddress.ip_network(f"{addr}/{addr.max_prefixlen}", strict=False))
            continue
        except ValueError:
            pass
        dom = s.lstrip("*.").strip(".").lower()
        if dom:
            domains.append(dom)
    return domains, prefixes


def _is_excluded_target(
    dest_ip: str,
    domain: str,
    excl_domains: list[str],
    excl_prefixes: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    if domain:
        d = domain.strip().rstrip(".").lower()
        for pat in excl_domains:
            if d == pat or d.endswith("." + pat):
                return True
    if dest_ip:
        try:
            addr = ipaddress.ip_address(dest_ip.strip("[]"))
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                addr = addr.ipv4_mapped
            for net in excl_prefixes:
                if addr.version == net.version and addr in net:
                    return True
        except ValueError:
            pass
    return False


def _extract_ip_from_dest(dest: str) -> str:
    host, _ = split_host_port(str(dest or ""))
    clean = host.strip("[]").strip()
    try:
        ipaddress.ip_address(clean)
        return clean
    except ValueError:
        return ""


class LeakDetector:
    """Three-layer Russian traffic leak detector and log anomaly scanner."""

    def __init__(
        self,
        api_client: AshgateAPIClient | None,
        log_watcher: LogWatcher,
        rubypass_local: RuBypassLocal,
        masker: SecretMasker | None = None,
        bridge_ips: list[str] | set[str] | None = None,
    ) -> None:
        self.api = api_client
        self.logs = log_watcher
        self.rubypass = rubypass_local
        self.masker = masker or (api_client.masker if api_client else None) or default_masker
        self._bridge_ips: set[str] = set()
        self._deferred_leaks: list[LeakFinding] = []
        self._redirected_pid_keys: set[tuple[int, str, str]] = set()
        self._redirected_proc_keys: set[tuple[str, str]] = set()
        self._redirected_orig_dests: set[str] = set()
        self._yandex_doh_protected_seen: bool = False
        self.xhttp_rotations: int = 0
        self.xhttp_scales: int = 0
        self.xhttp_rotate_total: int = 0
        if bridge_ips:
            for ip in bridge_ips:
                self.add_bridge_ip(ip)
        if api_client is not None:
            for ip in api_client.bridge_ips:
                self.add_bridge_ip(ip)

    def drain_deferred_leaks(self) -> list[LeakFinding]:
        """Return and clear deferred leaks accumulated across inspected windows."""
        drained = list(self._deferred_leaks)
        self._deferred_leaks.clear()
        return drained

    def add_bridge_ip(self, ip_or_host: str) -> None:
        if not ip_or_host:
            return
        self.masker.register_bridge_ip(ip_or_host)
        host, _ = split_host_port(ip_or_host.strip())
        clean = host.strip("[]").strip()
        if clean:
            self._bridge_ips.add(clean)

    def _refresh_bridge_ips(self, state: dict[str, Any] | None) -> None:
        if self.api is not None and isinstance(state, dict):
            for ip in self.api.extract_bridge_ips(state):
                self.add_bridge_ip(ip)

    def _masked_leak(
        self,
        *,
        scenario: str,
        process: str,
        dest: str,
        domain: str,
        proxy: str,
        reason: str,
        source: str,
        ts: str,
        conn_id: str = "",
        raw_line: str = "",
        process_pid: int = 0,
        proto: str = "",
        bytes_up: int | None = None,
        bytes_down: int | None = None,
        first_seen: str = "",
        sources: list[str] | None = None,
        confirmations: int = 1,
    ) -> LeakFinding:
        m = self.masker.mask_text
        src_list = [m(s) for s in (sources or ([source] if source else [])) if s]
        return LeakFinding(
            scenario=m(scenario),
            process=m(process),
            dest=m(dest),
            domain=m(domain),
            proxy=m(proxy),
            reason=m(reason),
            source=m(source),
            ts=m(ts),
            conn_id=m(conn_id),
            raw_line=m(raw_line),
            process_pid=process_pid,
            proto=m(proto).upper(),
            bytes_up=bytes_up,
            bytes_down=bytes_down,
            first_seen=m(first_seen or ts),
            sources=src_list,
            confirmations=max(confirmations, len(src_list), 1),
        )

    def _masked_anomaly(
        self,
        *,
        scenario: str,
        kind: str,
        severity: str,
        message: str,
        ts: str,
        seed: int | None = None,
        step: int | None = None,
        event: str = "",
        details: dict[str, Any] | None = None,
    ) -> AnomalyFinding:
        m = self.masker.mask_text
        return AnomalyFinding(
            scenario=m(scenario),
            kind=m(kind),
            severity=m(severity),
            message=m(message),
            ts=m(ts),
            seed=seed,
            step=step,
            event=m(event),
            details=self.masker.mask_value(details or {}),
        )

    def begin_window(self) -> WindowSnapshot:
        ru_stats: dict[str, Any] = {}
        excludes: list[str] = []
        if self.api is not None and self.api.available:
            state = self.api.get_state()
            self._refresh_bridge_ips(state)
            if isinstance(state.get("ruStats"), dict):
                ru_stats = dict(state["ruStats"])
            cfg = state.get("config")
            if isinstance(cfg, dict) and isinstance(cfg.get("ruBypassExclude"), list):
                excludes = [str(x) for x in cfg["ruBypassExclude"]]
        return WindowSnapshot(
            started_at=utc_now_iso(),
            started_monotonic=time.monotonic(),
            ru_stats=ru_stats,
            log_cursor=self.logs.cursor(),
            ru_bypass_exclude=excludes,
        )

    def _analyze_bridge_and_tunnel_events(
        self,
        scenario: str,
        records: list[dict[str, Any]],
        *,
        expected_bridge_proxies: set[str] | None = None,
        seed: int | None = None,
        step: int | None = None,
    ) -> list[AnomalyFinding]:
        """Detect unexpected bridge stops/restarts on untouched proxies and aggregate tunnel.connect.failed bursts."""
        expected_set = {
            str(p).strip() for p in (expected_bridge_proxies or set()) if str(p).strip()
        }
        bridge_by_proxy: dict[str, list[dict[str, Any]]] = {}
        tunnel_failures: list[dict[str, Any]] = []

        for idx, rec in enumerate(records):
            if not isinstance(rec, dict):
                continue
            ev = str(rec.get("event") or "")
            ts_str = str(rec.get("ts") or utc_now_iso())
            dt = _parse_iso_ts(ts_str)
            proxy = str(rec.get("proxy") or "").strip()

            if ev in _BRIDGE_LIFECYCLE_EVENTS:
                if proxy in expected_set:
                    continue
                bridge_by_proxy.setdefault(proxy or "unknown", []).append(
                    {"idx": idx, "ev": ev, "ts": ts_str, "dt": dt, "rec": rec}
                )
            elif ev == "tunnel.connect.failed":
                tunnel_failures.append(
                    {
                        "idx": idx,
                        "ts": ts_str,
                        "dt": dt,
                        "proxy": proxy,
                        "process": str(rec.get("process") or "").strip() or "unknown",
                        "dest": str(rec.get("dest") or "").strip(),
                        "msg": str(rec.get("msg") or ev),
                        "err": str(rec.get("err") or ""),
                        "rec": rec,
                    }
                )

        findings: list[AnomalyFinding] = []
        consumed_fail_indices: set[int] = set()

        for proxy, ev_list in bridge_by_proxy.items():
            incidents: list[dict[str, Any]] = []
            cur: dict[str, Any] | None = None

            def _new_incident(entry: dict[str, Any]) -> dict[str, Any]:
                return {
                    "proxy": proxy,
                    "events": [entry["ev"]],
                    "stop_ts": entry["ts"] if entry["ev"] == "vless.bridge.stop" else None,
                    "stop_dt": entry["dt"] if entry["ev"] == "vless.bridge.stop" else None,
                    "start_ts": entry["ts"] if entry["ev"] == "vless.bridge.start" else None,
                    "start_dt": entry["dt"] if entry["ev"] == "vless.bridge.start" else None,
                    "restart_ts": entry["ts"] if entry["ev"] == "vless.bridge.restart" else None,
                    "stop_reason": (
                        str(entry["rec"].get("reason") or "")
                        if entry["ev"] == "vless.bridge.stop"
                        else ""
                    ),
                    "restart_reason": (
                        str(entry["rec"].get("reason") or "")
                        if entry["ev"] == "vless.bridge.restart"
                        else ""
                    ),
                    "mode": str(entry["rec"].get("mode") or ""),
                    "changed_fields": entry["rec"].get("changed_fields"),
                    "dts": [entry["dt"]] if entry["dt"] is not None else [],
                    "first_ts": entry["ts"],
                    "end_dt": entry["dt"],
                    "make_before_break": False,
                }

            for entry in ev_list:
                ev = entry["ev"]
                dt = entry["dt"]
                rec = entry["rec"]
                reason = str(rec.get("reason") or "")

                if cur is None:
                    cur = _new_incident(entry)
                    continue

                within_gap = (
                    dt is not None
                    and cur["end_dt"] is not None
                    and abs((dt - cur["end_dt"]).total_seconds()) <= 10.0
                )

                if ev == "vless.bridge.stop":
                    # Make-before-break closes the old bridge right after start/restart
                    if (
                        within_gap
                        and cur["start_ts"] is not None
                        and cur["stop_ts"] is None
                        and reason == "replaced"
                    ):
                        cur["events"].append(ev)
                        cur["stop_ts"] = entry["ts"]
                        cur["stop_dt"] = dt
                        if not cur["stop_reason"]:
                            cur["stop_reason"] = reason
                        cur["make_before_break"] = True
                        if dt is not None:
                            cur["dts"].append(dt)
                            cur["end_dt"] = dt
                    else:
                        incidents.append(cur)
                        cur = _new_incident(entry)
                elif ev in ("vless.bridge.start", "vless.bridge.restart"):
                    same_cycle = within_gap and not (
                        ev == "vless.bridge.start"
                        and cur["start_ts"] is not None
                        and cur["restart_ts"] is not None
                    )
                    if same_cycle:
                        cur["events"].append(ev)
                        if ev == "vless.bridge.start" and cur["start_ts"] is None:
                            cur["start_ts"] = entry["ts"]
                            cur["start_dt"] = dt
                        elif ev == "vless.bridge.restart":
                            cur["restart_ts"] = entry["ts"]
                            if reason:
                                cur["restart_reason"] = reason
                            if rec.get("mode"):
                                cur["mode"] = str(rec.get("mode") or "")
                            if rec.get("changed_fields") is not None:
                                cur["changed_fields"] = rec.get("changed_fields")
                        if dt is not None:
                            cur["dts"].append(dt)
                            cur["end_dt"] = dt
                    else:
                        incidents.append(cur)
                        cur = _new_incident(entry)

            if cur is not None:
                incidents.append(cur)

            for inc in incidents:
                duration_ms: int | None = None
                if inc["make_before_break"]:
                    duration_ms = 0
                elif inc["stop_dt"] is not None and inc["start_dt"] is not None:
                    duration_ms = max(
                        0, int(round((inc["start_dt"] - inc["stop_dt"]).total_seconds() * 1000.0))
                    )
                elif inc["restart_ts"] is not None and inc["stop_ts"] is None:
                    duration_ms = 0

                dts = inc["dts"]
                win_start = (min(dts) - timedelta(seconds=5.0)) if dts else None
                win_end = (max(dts) + timedelta(seconds=5.0)) if dts else None

                matched_fails: list[dict[str, Any]] = []
                for tf in tunnel_failures:
                    if tf["idx"] in consumed_fail_indices:
                        continue
                    if tf["proxy"] != proxy:
                        continue
                    tf_dt = tf["dt"]
                    if win_start is not None and win_end is not None and tf_dt is not None:
                        if not (win_start <= tf_dt <= win_end):
                            continue
                    consumed_fail_indices.add(tf["idx"])
                    matched_fails.append(tf)

                proc_counts: Counter[str] = Counter(tf["process"] for tf in matched_fails)
                sorted_procs = sorted(proc_counts.items(), key=lambda kv: (-kv[1], kv[0].lower()))
                procs_summary = ", ".join(f"{p} ×{c}" for p, c in sorted_procs)
                fail_total = len(matched_fails)

                reason = inc["restart_reason"] or inc["stop_reason"] or "unknown"
                if duration_ms is not None:
                    dur_label = f"{duration_ms} мс"
                else:
                    dur_label = "остановлен без перезапуска"

                if fail_total > 0:
                    message = (
                        f"Неожиданный перезапуск моста «{proxy}» ({dur_label}, reason={reason}); "
                        f"затронуто соединений: {fail_total} ({procs_summary})"
                    )
                    severity = "ERROR"
                else:
                    message = (
                        f"Неожиданный перезапуск моста «{proxy}» ({dur_label}, reason={reason}); "
                        "затронуто соединений: 0"
                    )
                    severity = "WARN"

                findings.append(
                    self._masked_anomaly(
                        scenario=scenario,
                        kind="unexpected_bridge_restart",
                        severity=severity,
                        message=message,
                        ts=str(inc["stop_ts"] or inc["restart_ts"] or inc["start_ts"] or inc["first_ts"]),
                        seed=seed,
                        step=step,
                        event=str(inc["events"][-1] if inc["events"] else "vless.bridge.restart"),
                        details={
                            "proxy": proxy,
                            "reason": reason,
                            "mode": inc["mode"],
                            "duration_ms": duration_ms,
                            "stop_ts": inc["stop_ts"],
                            "start_ts": inc["start_ts"],
                            "restart_ts": inc["restart_ts"],
                            "fail_count": fail_total,
                            "affected_processes": dict(sorted_procs),
                            "events": list(inc["events"]),
                            "changed_fields": inc["changed_fields"],
                        },
                    )
                )

        # Aggregate remaining tunnel.connect.failed events into 5s bursts per proxy without losing count
        remaining_fails = [
            tf for tf in tunnel_failures if tf["idx"] not in consumed_fail_indices
        ]
        burst_groups: list[list[dict[str, Any]]] = []
        last_group_by_proxy: dict[str, list[dict[str, Any]]] = {}
        for tf in remaining_fails:
            pkey = tf["proxy"]
            prev_group = last_group_by_proxy.get(pkey)
            tf_dt = tf["dt"]
            if prev_group is not None:
                prev_dt = prev_group[-1]["dt"]
                if prev_dt is not None and tf_dt is not None and abs((tf_dt - prev_dt).total_seconds()) <= 5.0:
                    prev_group.append(tf)
                    continue
                if prev_dt is None and tf_dt is None:
                    prev_group.append(tf)
                    continue
            new_group = [tf]
            burst_groups.append(new_group)
            last_group_by_proxy[pkey] = new_group

        for grp in burst_groups:
            first = grp[0]
            count = len(grp)
            if count == 1:
                rec = first["rec"]
                base_msg = first["msg"]
                err = first["err"]
                full_msg = f"{base_msg}: {err}" if err else base_msg
                details = {
                    k: v
                    for k, v in rec.items()
                    if k not in ("ts", "ts_local", "level", "event", "msg")
                }
                details.setdefault("count", 1)
                findings.append(
                    self._masked_anomaly(
                        scenario=scenario,
                        kind="tunnel_connect_failed",
                        severity="ERROR",
                        message=full_msg,
                        ts=first["ts"],
                        seed=seed,
                        step=step,
                        event="tunnel.connect.failed",
                        details=details,
                    )
                )
            else:
                proc_counts = Counter(tf["process"] for tf in grp)
                sorted_procs = sorted(proc_counts.items(), key=lambda kv: (-kv[1], kv[0].lower()))
                procs_summary = ", ".join(f"{p} ×{c}" for p, c in sorted_procs)
                sample_dests = list(dict.fromkeys(tf["dest"] for tf in grp if tf["dest"]))[:10]
                proxy_label = f" [{first['proxy']}]" if first["proxy"] else ""
                base_msg = f"{first['msg']}: {first['err']}" if first["err"] else first["msg"]
                findings.append(
                    self._masked_anomaly(
                        scenario=scenario,
                        kind="tunnel_connect_failed",
                        severity="ERROR",
                        message=f"{base_msg}{proxy_label} (×{count}: {procs_summary})",
                        ts=first["ts"],
                        seed=seed,
                        step=step,
                        event="tunnel.connect.failed",
                        details={
                            "proxy": first["proxy"],
                            "count": count,
                            "affected_processes": dict(sorted_procs),
                            "sample_dests": sample_dests,
                            "err": first["err"],
                        },
                    )
                )

        return findings

    def scan_log_anomalies(
        self,
        scenario: str,
        records: list[dict[str, Any]],
        legacy_lines: list[str] | None = None,
        *,
        seed: int | None = None,
        step: int | None = None,
        expected_bridge_proxies: set[str] | None = None,
    ) -> list[AnomalyFinding]:
        """Scan structured JSONL records (and optional legacy lines) for runtime anomalies."""
        xhttp_stats = count_xhttp_rotations(records)
        self.xhttp_rotations += xhttp_stats["xhttp_rotations"]
        self.xhttp_scales += xhttp_stats["xhttp_scales"]
        self.xhttp_rotate_total += xhttp_stats["xhttp_rotate_total"]

        anomalies: list[AnomalyFinding] = []
        anomalies.extend(
            self._analyze_bridge_and_tunnel_events(
                scenario,
                records,
                expected_bridge_proxies=expected_bridge_proxies,
                seed=seed,
                step=step,
            )
        )
        for rec in records:
            if not isinstance(rec, dict):
                continue
            event = str(rec.get("event") or "")
            level = str(rec.get("level") or "").upper()
            ts = str(rec.get("ts") or utc_now_iso())
            msg = str(rec.get("msg") or event)
            err = str(rec.get("err") or "")

            if event in _BRIDGE_LIFECYCLE_EVENTS or event == "tunnel.connect.failed":
                continue

            if event in _EXPECTED_XHTTP_LIFECYCLE_EVENTS and level not in ("ERROR", "FATAL", "PANIC"):
                continue

            if event in _ANOMALY_EVENT_MAP:
                severity, kind = _ANOMALY_EVENT_MAP[event]
                full_msg = f"{msg}: {err}" if err else msg
                details = {
                    k: v
                    for k, v in rec.items()
                    if k not in ("ts", "ts_local", "level", "event", "msg")
                }
                anomalies.append(
                    self._masked_anomaly(
                        scenario=scenario,
                        kind=kind,
                        severity=severity,
                        message=full_msg,
                        ts=ts,
                        seed=seed,
                        step=step,
                        event=event,
                        details=details,
                    )
                )
                continue

            if event == "process.unknown.drop" and level == "WARN":
                anomalies.append(
                    self._masked_anomaly(
                        scenario=scenario,
                        kind="process_unknown_drop_burst",
                        severity="WARN",
                        message=f"{msg}: {err}" if err else msg,
                        ts=ts,
                        seed=seed,
                        step=step,
                        event=event,
                        details={
                            k: v
                            for k, v in rec.items()
                            if k not in ("ts", "ts_local", "level", "event", "msg")
                        },
                    )
                )
                continue

            if level in ("ERROR", "FATAL", "PANIC") and event != "routing.ru_via_proxy":
                anomalies.append(
                    self._masked_anomaly(
                        scenario=scenario,
                        kind="log_error",
                        severity="ERROR",
                        message=f"{msg}: {err}" if err else msg,
                        ts=ts,
                        seed=seed,
                        step=step,
                        event=event,
                        details={
                            k: v
                            for k, v in rec.items()
                            if k not in ("ts", "ts_local", "level", "event", "msg")
                        },
                    )
                )

        for ln in legacy_lines or []:
            lower = ln.lower()
            if "panic:" in lower or "fatal error:" in lower:
                anomalies.append(
                    self._masked_anomaly(
                        scenario=scenario,
                        kind="legacy_panic",
                        severity="FAIL",
                        message=ln[:300],
                        ts=utc_now_iso(),
                        seed=seed,
                        step=step,
                        event="legacy.panic",
                    )
                )
        return anomalies

    def snapshot_process_connections(
        self,
        pid: int,
        *,
        relay_ports: tuple[int, ...] = (34010,),
    ) -> list[dict[str, Any]]:
        """Inspect live inet sockets of a test client PID via psutil."""
        try:
            import psutil  # type: ignore[import-not-found]
        except ImportError:
            return []

        try:
            proc = psutil.Process(pid)
            if hasattr(proc, "net_connections"):
                conns = proc.net_connections(kind="inet")
            else:
                conns = proc.connections(kind="inet")
        except Exception:
            return []

        out: list[dict[str, Any]] = []
        for c in conns:
            raddr = getattr(c, "raddr", None)
            if not raddr:
                continue
            r_ip = str(getattr(raddr, "ip", "") or "")
            r_port = int(getattr(raddr, "port", 0) or 0)
            laddr = getattr(c, "laddr", None)
            l_port = int(getattr(laddr, "port", 0) or 0) if laddr else 0
            is_loopback = r_ip in ("127.0.0.1", "::1")
            is_relay = is_loopback and (r_port in relay_ports or not relay_ports)
            is_ru = False if is_loopback else self.rubypass.is_russian_ip(r_ip)
            is_bridge = r_ip in self._bridge_ips
            masked_remote = (
                mask_ip_partial(f"{r_ip}:{r_port}", force_mask_private=is_bridge)
                if not is_loopback
                else f"{r_ip}:{r_port}"
            )
            out.append(
                {
                    "pid": pid,
                    "status": str(getattr(c, "status", "")),
                    "local_port": l_port,
                    "remote_masked": self.masker.mask_text(masked_remote),
                    "remote_port": r_port,
                    "is_loopback": is_loopback,
                    "is_relay": is_relay,
                    "is_ru_ip": is_ru,
                    "is_bridge_ip": is_bridge,
                }
            )
        return out

    def inspect_window(
        self,
        scenario: str,
        before: WindowSnapshot,
        *,
        visits: list[VisitRecord] | None = None,
        external_ru_ips_seen: list[tuple[str, str]] | None = None,
        excluded_domains: list[str] | None = None,
        excluded_prefixes: list[str] | None = None,
        seed: int | None = None,
        step: int | None = None,
        expected_bridge_proxies: set[str] | None = None,
        ru_resolved_ips: dict[str, str] | None = None,
    ) -> WindowVerdict:
        """Inspect JSONL, legacy log, ruStats delta, external IPs, and classification mismatches."""
        raw_jsonl_lines = self.logs.read_new_jsonl_lines(before.log_cursor, advance=False)
        raw_legacy_lines = self.logs.read_new_legacy_lines(before.log_cursor, advance=False)

        parsed_jsonl: list[tuple[dict[str, Any], str]] = []
        for ln in raw_jsonl_lines:
            try:
                obj = json.loads(ln)
                if isinstance(obj, dict):
                    parsed_jsonl.append((obj, ln))
            except json.JSONDecodeError:
                continue
        records = [obj for obj, _ in parsed_jsonl]

        combined_excludes = list(before.ru_bypass_exclude)
        if excluded_domains:
            combined_excludes.extend(excluded_domains)
        if excluded_prefixes:
            combined_excludes.extend(excluded_prefixes)
        excl_domains, excl_prefixes = _split_excludes(combined_excludes)

        ru_ip_to_domain: dict[str, str] = {}
        for ip_k, dom_v in (ru_resolved_ips or {}).items():
            clean_k = str(ip_k or "").strip().strip("[]").split("%", 1)[0]
            clean_d = str(dom_v or "").strip()
            if clean_k and clean_d:
                ru_ip_to_domain.setdefault(clean_k, clean_d)
        for v in visits or []:
            if not v.expected_ru:
                continue
            dom_v = str(v.target or "").strip()
            if not dom_v or _extract_ip_from_dest(dom_v):
                continue
            cand_ip = str(getattr(v, "resolved_ip", "") or "").strip().strip("[]").split("%", 1)[0]
            if not cand_ip:
                cand_ip = _extract_ip_from_dest(v.ip_masked or "")
            if cand_ip:
                try:
                    ipaddress.ip_address(cand_ip)
                    ru_ip_to_domain.setdefault(cand_ip, dom_v)
                except ValueError:
                    pass

        # Pre-scan dns.redirected events (plus cross-window memory) so redirected RU DNS:53 probes are treated as SAFE
        dns_redirected_count = 0
        redirected_pid_keys: set[tuple[int, str, str]] = set()
        redirected_proc_keys: set[tuple[str, str]] = set()
        redirected_orig_dests: set[str] = set()
        for rec in records:
            ev_name = str(rec.get("event") or "")
            if ev_name == "routing.decision":
                rec_reason = str(rec.get("reason") or "").lower()
                if "ru dns redirected" in rec_reason:
                    r_dest = str(rec.get("dest") or "").strip().lower()
                    if r_dest:
                        r_pid = _safe_int(rec.get("process_pid") or rec.get("pid"), 0)
                        r_proto = str(rec.get("proto") or "").strip().upper()
                        r_proc = str(rec.get("process") or "").strip().lower()
                        redirected_orig_dests.add(r_dest)
                        self._redirected_orig_dests.add(r_dest)
                        if r_pid > 0:
                            redirected_pid_keys.add((r_pid, "", r_dest))
                            self._redirected_pid_keys.add((r_pid, "", r_dest))
                            if r_proto:
                                redirected_pid_keys.add((r_pid, r_proto, r_dest))
                                self._redirected_pid_keys.add((r_pid, r_proto, r_dest))
                        if r_proc:
                            redirected_proc_keys.add((r_proc, r_dest))
                            self._redirected_proc_keys.add((r_proc, r_dest))
                continue
            if ev_name != "dns.redirected":
                continue
            dns_redirected_count += 1
            orig_dest = str(
                rec.get("orig_dest") or rec.get("origDest") or rec.get("dest") or ""
            ).strip()
            new_dest = str(rec.get("new_dest") or rec.get("newDest") or "").strip()
            if not orig_dest or not new_dest:
                continue
            new_ip = _extract_ip_from_dest(new_dest)
            new_host, _ = split_host_port(new_dest)
            new_host_clean = new_host.strip("[]").strip()
            new_is_ru = (bool(new_ip) and self.rubypass.is_russian_ip(new_ip)) or (
                bool(new_host_clean)
                and not new_ip
                and self.rubypass.is_russian_domain(new_host_clean)
            )
            if new_is_ru:
                continue
            r_pid = _safe_int(rec.get("process_pid") or rec.get("pid"), 0)
            r_proto = str(rec.get("proto") or "").strip().upper()
            r_proc = str(rec.get("process") or "").strip().lower()
            orig_norm = orig_dest.lower()
            redirected_orig_dests.add(orig_norm)
            self._redirected_orig_dests.add(orig_norm)
            if r_pid > 0:
                redirected_pid_keys.add((r_pid, "", orig_norm))
                self._redirected_pid_keys.add((r_pid, "", orig_norm))
                if r_proto:
                    redirected_pid_keys.add((r_pid, r_proto, orig_norm))
                    self._redirected_pid_keys.add((r_pid, r_proto, orig_norm))
            if r_proc:
                redirected_proc_keys.add((r_proc, orig_norm))
                self._redirected_proc_keys.add((r_proc, orig_norm))

        def _is_redirected_dns(
            dest_val: str,
            proto_val: str,
            pid_val: int,
            proc_val: str,
            reason_val: str,
            *,
            ev_name: str = "",
        ) -> bool:
            r_low = (reason_val or "").lower()
            if "ru dns redirected" in r_low or "ru_dns_redirect" in r_low:
                return True
            d_norm = (dest_val or "").strip().lower()
            if not d_norm:
                return False
            p_norm = (proto_val or "").strip().upper()
            for pid_set in (redirected_pid_keys, self._redirected_pid_keys):
                if pid_val > 0:
                    if p_norm and (pid_val, p_norm, d_norm) in pid_set:
                        return True
                    if (pid_val, "", d_norm) in pid_set:
                        return True
            proc_norm = (proc_val or "").strip().lower()
            for proc_set in (redirected_proc_keys, self._redirected_proc_keys):
                if proc_norm and (proc_norm, d_norm) in proc_set:
                    return True
            if d_norm in redirected_orig_dests or d_norm in self._redirected_orig_dests:
                return True
            # emitRoutingSummary in Ashgate 0.9.28 omits the "reason" field on
            # routing.decision.summary, and dns.redirected is rate-limited / may fall
            # in an earlier window after Yandex DoH block -> DNS:53 fallback.
            if ev_name == "routing.decision.summary":
                _, port_str = split_host_port(d_norm)
                dest_ip_val = _extract_ip_from_dest(d_norm)
                if (
                    port_str == "53"
                    and dest_ip_val
                    and self.rubypass.is_yandex_dns_ip(dest_ip_val)
                    and r_low not in ("protection_disabled", "excluded")
                    and (
                        self._yandex_doh_protected_seen
                        or bool(self._redirected_orig_dests)
                    )
                ):
                    return True
            return False

        def _is_zero_bytes(up: int | None, down: int | None) -> bool:
            return up is not None and down is not None and up == 0 and down == 0

        def _is_protection_block_context(
            dest_ip_val: str,
            eff_dom_val: str,
            reason_val: str,
            error_val: str = "",
        ) -> bool:
            if dest_ip_val and (
                self.rubypass.is_yandex_dns_ip(dest_ip_val)
                or self.rubypass.is_russian_ip(dest_ip_val)
                or dest_ip_val in ru_ip_to_domain
            ):
                return True
            if eff_dom_val and self.rubypass.is_russian_domain(eff_dom_val):
                return True
            blob = f"{reason_val} {error_val}".lower()
            return any(
                marker in blob
                for marker in (
                    "ru protection",
                    "yandex doh",
                    "yandex_doh",
                    "ru_protection",
                    "защит",
                )
            )

        # Pre-scan ambiguous CDN/anycast targets (routing.ru_ip_conflict and API-disagreed visits)
        conflict_ips: set[str] = set()
        conflict_domains: set[str] = set()
        for rec in records:
            if str(rec.get("event") or "") != "routing.ru_ip_conflict":
                continue
            c_ip = str(rec.get("ip") or "").strip().strip("[]").split("%", 1)[0]
            if c_ip:
                conflict_ips.add(c_ip.lower())
            c_dom = str(rec.get("ru_domain") or rec.get("domain") or "").strip().rstrip(".").lower()
            if c_dom:
                conflict_domains.add(c_dom)

        ambiguous_domains: set[str] = set()
        ambiguous_ips: set[str] = set()
        for v in visits or []:
            if v.expected_ru and v.api_ru is False:
                v_dom = str(v.target or "").strip().rstrip(".").lower()
                if v_dom and not _extract_ip_from_dest(v_dom):
                    ambiguous_domains.add(v_dom)
                v_ip = str(getattr(v, "resolved_ip", "") or "").strip().strip("[]").split("%", 1)[0]
                if not v_ip:
                    v_ip = _extract_ip_from_dest(v.ip_masked or "")
                if v_ip:
                    ambiguous_ips.add(v_ip.lower())

        def _is_ambiguous_target(dest_ip_val: str, eff_dom_val: str) -> tuple[bool, str]:
            d_clean = (eff_dom_val or "").strip().rstrip(".").lower()
            ip_clean = (dest_ip_val or "").strip().strip("[]").split("%", 1)[0].lower()
            if d_clean and d_clean in conflict_domains:
                return True, "ru_ip_conflict"
            if ip_clean and (
                ip_clean in conflict_ips or mask_ip_partial(ip_clean).lower() in conflict_ips
            ):
                return True, "ru_ip_conflict"
            if d_clean and d_clean in ambiguous_domains:
                return True, "api_classified_non_ru"
            if ip_clean and ip_clean in ambiguous_ips:
                return True, "api_classified_non_ru"
            return False, ""

        # Pre-scan legacy lines once and index blocked connections + nonzero-byte transfers
        parsed_legacy: list[tuple[str, dict[str, Any] | None]] = []
        for ln in raw_legacy_lines:
            parsed_obj: dict[str, Any] | None = None
            try:
                cand = json.loads(ln)
                if isinstance(cand, dict):
                    parsed_obj = cand
            except json.JSONDecodeError:
                parsed_obj = None
            parsed_legacy.append((ln, parsed_obj))

        blocked_pid_keys: set[tuple[int, str, str]] = set()
        blocked_proc_keys: set[tuple[str, str]] = set()
        blocked_dests: set[str] = set()
        nonzero_pid_keys: set[tuple[int, str, str]] = set()
        nonzero_proc_keys: set[tuple[str, str]] = set()
        nonzero_dests: set[str] = set()
        zero_pid_keys: set[tuple[int, str, str]] = set()
        zero_proc_keys: set[tuple[str, str]] = set()
        zero_dests: set[str] = set()
        raw_blocked_items: list[dict[str, Any]] = []

        def _register_key(
            pid_s: set[tuple[int, str, str]],
            proc_s: set[tuple[str, str]],
            dest_s: set[str],
            dest_val: str,
            proto_val: str,
            pid_val: int,
            proc_val: str,
        ) -> None:
            d_norm = (dest_val or "").strip().lower()
            if not d_norm:
                return
            p_norm = (proto_val or "").strip().upper()
            dest_s.add(d_norm)
            if pid_val > 0:
                pid_s.add((pid_val, "", d_norm))
                if p_norm:
                    pid_s.add((pid_val, p_norm, d_norm))
            proc_norm = (proc_val or "").strip().lower()
            if proc_norm:
                proc_s.add((proc_norm, d_norm))

        def _matches_conn_key(
            pid_s: set[tuple[int, str, str]],
            proc_s: set[tuple[str, str]],
            dest_s: set[str],
            dest_val: str,
            proto_val: str,
            pid_val: int,
            proc_val: str,
        ) -> bool:
            d_norm = (dest_val or "").strip().lower()
            if not d_norm:
                return False
            p_norm = (proto_val or "").strip().upper()
            if pid_val > 0:
                if p_norm and (pid_val, p_norm, d_norm) in pid_s:
                    return True
                if (pid_val, "", d_norm) in pid_s:
                    return True
            proc_norm = (proc_val or "").strip().lower()
            if proc_norm and (proc_norm, d_norm) in proc_s:
                return True
            return d_norm in dest_s

        def _record_blocked_item(
            *,
            process_val: str,
            pid_val: int,
            proto_val: str,
            dest_val: str,
            domain_val: str,
            proxy_val: str,
            reason_val: str,
            source_tag: str,
            ts_val: str,
        ) -> None:
            m = self.masker.mask_text
            raw_blocked_items.append(
                {
                    "process": m(process_val),
                    "process_pid": pid_val,
                    "proto": m(proto_val).upper(),
                    "dest": m(dest_val),
                    "domain": m(domain_val),
                    "proxy": m(proxy_val),
                    "reason": m(reason_val),
                    "sources": [m(source_tag)],
                    "ts": m(ts_val),
                    "count": 1,
                }
            )

        for rec, _ in parsed_jsonl:
            ev = str(rec.get("event") or "")
            ts = str(rec.get("ts") or utc_now_iso())
            dest = str(rec.get("dest") or "").strip()
            dest_ip = _extract_ip_from_dest(dest)
            domain = str(rec.get("domain_if_known") or rec.get("domain") or "").strip()
            eff_domain = domain or (ru_ip_to_domain.get(dest_ip, "") if dest_ip else "")
            process_name = str(rec.get("process") or "").strip()
            proc_pid = _safe_int(rec.get("process_pid") or rec.get("pid"), 0)
            proto = str(rec.get("proto") or "").strip().upper()
            bytes_up = _safe_opt_int(
                rec.get("bytesUp") if rec.get("bytesUp") is not None else rec.get("bytes_up")
            )
            bytes_down = _safe_opt_int(
                rec.get("bytesDown") if rec.get("bytesDown") is not None else rec.get("bytes_down")
            )
            if (bytes_up is not None and bytes_up > 0) or (bytes_down is not None and bytes_down > 0):
                _register_key(nonzero_pid_keys, nonzero_proc_keys, nonzero_dests, dest, proto, proc_pid, process_name)
            elif (
                _is_zero_bytes(bytes_up, bytes_down)
                and str(rec.get("status") or "").strip().lower() not in ("open", "blocked")
                and not bool(rec.get("blocked", False))
            ):
                _register_key(zero_pid_keys, zero_proc_keys, zero_dests, dest, proto, proc_pid, process_name)

            if ev in ("routing.decision", "routing.decision.summary", "routing.ru_via_proxy"):
                action = str(rec.get("action") or "").lower()
                status = str(rec.get("status") or "").lower()
                blocked_flag = bool(rec.get("blocked", False))
                reason = str(rec.get("reason") or "").strip()
                err = str(rec.get("error") or rec.get("err") or "").strip()
                is_blocked_ev = (
                    action in ("block", "drop")
                    or status == "blocked"
                    or blocked_flag
                )
                if is_blocked_ev:
                    _register_key(blocked_pid_keys, blocked_proc_keys, blocked_dests, dest, proto, proc_pid, process_name)
                    if dest_ip and self.rubypass.is_yandex_dns_ip(dest_ip):
                        self._yandex_doh_protected_seen = True
                    if _is_protection_block_context(dest_ip, eff_domain, reason, err):
                        _record_blocked_item(
                            process_val=process_name,
                            pid_val=proc_pid,
                            proto_val=proto,
                            dest_val=dest,
                            domain_val=eff_domain,
                            proxy_val=str(rec.get("proxy") or ""),
                            reason_val=reason or err or "blocked_by_protection",
                            source_tag=f"jsonl:{ev}",
                            ts_val=ts,
                        )
            elif ev == "dns.query.failed":
                reason = str(rec.get("reason") or "").strip()
                msg = str(rec.get("msg") or "").strip()
                if (
                    reason.lower() == "yandex_doh_ru_protection"
                    or "yandex doh" in msg.lower()
                    or "blocked" in reason.lower()
                ):
                    self._yandex_doh_protected_seen = True
                    _register_key(blocked_pid_keys, blocked_proc_keys, blocked_dests, dest, proto, proc_pid, process_name)
                    _record_blocked_item(
                        process_val=process_name,
                        pid_val=proc_pid,
                        proto_val=proto,
                        dest_val=dest,
                        domain_val=eff_domain,
                        proxy_val=str(rec.get("proxy") or ""),
                        reason_val=msg or reason or "yandex_doh_ru_protection",
                        source_tag="jsonl:dns.query.failed",
                        ts_val=ts,
                    )

        for ln, parsed in parsed_legacy:
            if parsed is not None:
                dest = str(parsed.get("dest") or "").strip()
                dest_ip = _extract_ip_from_dest(dest)
                domain = str(parsed.get("domain") or "").strip()
                eff_domain = domain or (ru_ip_to_domain.get(dest_ip, "") if dest_ip else "")
                process_name = str(parsed.get("process") or "").strip()
                proc_pid = _safe_int(parsed.get("pid") or parsed.get("process_pid"), 0)
                proto = str(parsed.get("proto") or "").strip().upper()
                via = str(parsed.get("via") or "").strip()
                status = str(parsed.get("status") or "").strip().lower()
                blocked_flag = bool(parsed.get("blocked", False))
                reason = str(parsed.get("reason") or "").strip()
                err = str(parsed.get("error") or "").strip()
                bytes_up = _safe_opt_int(
                    parsed.get("bytesUp") if parsed.get("bytesUp") is not None else parsed.get("bytes_up")
                )
                bytes_down = _safe_opt_int(
                    parsed.get("bytesDown") if parsed.get("bytesDown") is not None else parsed.get("bytes_down")
                )
                if (bytes_up is not None and bytes_up > 0) or (bytes_down is not None and bytes_down > 0):
                    _register_key(nonzero_pid_keys, nonzero_proc_keys, nonzero_dests, dest, proto, proc_pid, process_name)
                elif (
                    _is_zero_bytes(bytes_up, bytes_down)
                    and status not in ("open", "blocked")
                    and via.lower() not in ("", "direct", "block")
                    and not blocked_flag
                ):
                    _register_key(zero_pid_keys, zero_proc_keys, zero_dests, dest, proto, proc_pid, process_name)
                if status == "blocked" or via.lower() == "block" or blocked_flag:
                    _register_key(blocked_pid_keys, blocked_proc_keys, blocked_dests, dest, proto, proc_pid, process_name)
                    if dest_ip and self.rubypass.is_yandex_dns_ip(dest_ip):
                        self._yandex_doh_protected_seen = True
                    if _is_protection_block_context(dest_ip, eff_domain, reason, err):
                        legacy_ts = str(parsed.get("time") or parsed.get("ts") or utc_now_iso())
                        _record_blocked_item(
                            process_val=process_name,
                            pid_val=proc_pid,
                            proto_val=proto,
                            dest_val=dest,
                            domain_val=eff_domain,
                            proxy_val=via,
                            reason_val=err or reason or "blocked_by_protection",
                            source_tag="legacy:ashgate.log",
                            ts_val=legacy_ts,
                        )
            else:
                low = ln.lower()
                if ("blocked" in low or "заблокирован" in low) and (
                    "yandex doh" in low or "защит" in low or "ru protection" in low or "ru_protection" in low
                ):
                    if "yandex doh" in low:
                        self._yandex_doh_protected_seen = True
                    _record_blocked_item(
                        process_val="",
                        pid_val=0,
                        proto_val="",
                        dest_val="",
                        domain_val="",
                        proxy_val="",
                        reason_val="blocked_by_protection",
                        source_tag="legacy:ashgate.log",
                        ts_val=utc_now_iso(),
                    )

        leaks: list[LeakFinding] = []
        deferred_leaks: list[LeakFinding] = []
        ambiguous_anomalies: list[AnomalyFinding] = []
        seen_ambiguous_keys: set[tuple[str, str]] = set()
        no_data_anomalies: list[AnomalyFinding] = []
        seen_no_data_keys: set[tuple[str, str, str]] = set()
        jsonl_leak_count = 0
        ru_bypassed_count = 0
        excerpt_raw: list[str] = []
        window_start_dt = _parse_iso_ts(before.started_at)

        def _maybe_add_no_data_warn(
            *,
            dest_val: str,
            domain_val: str,
            proxy_val: str,
            process_val: str,
            reason_tag: str,
            ts_val: str,
            source_tag: str,
        ) -> None:
            nkey = (dest_val.lower(), domain_val.lower(), process_val.lower())
            if nkey in seen_no_data_keys:
                return
            seen_no_data_keys.add(nkey)
            label = domain_val or dest_val or "unknown"
            no_data_anomalies.append(
                self._masked_anomaly(
                    scenario=scenario,
                    kind="ru_proxy_route_no_data",
                    severity="WARN",
                    message=(
                        f"Маршрут RU через прокси без данных (соединение не установлено, 0/0 байт): "
                        f"target={label}, dest={dest_val or '—'}, proxy={proxy_val or '—'}"
                        + (f", reason={reason_tag}" if reason_tag else "")
                    ),
                    ts=ts_val,
                    seed=seed,
                    step=step,
                    event=source_tag,
                    details={
                        "target": domain_val,
                        "dest": dest_val,
                        "proxy": proxy_val,
                        "process": process_val,
                        "reason": reason_tag,
                        "bytes_up": 0,
                        "bytes_down": 0,
                    },
                )
            )

        def _maybe_add_ambiguous_warn(
            *,
            dest_val: str,
            domain_val: str,
            proxy_val: str,
            reason_tag: str,
            ts_val: str,
            source_tag: str,
        ) -> None:
            akey = (dest_val.lower(), domain_val.lower())
            if akey in seen_ambiguous_keys:
                return
            seen_ambiguous_keys.add(akey)
            label = domain_val or dest_val or "unknown"
            ambiguous_anomalies.append(
                self._masked_anomaly(
                    scenario=scenario,
                    kind="ambiguous_ru_target",
                    severity="WARN",
                    message=(
                        f"Неоднозначная цель пошла через прокси ({reason_tag}): "
                        f"target={label}, dest={dest_val or '—'}, proxy={proxy_val or '—'}"
                    ),
                    ts=ts_val,
                    seed=seed,
                    step=step,
                    event=source_tag,
                    details={
                        "target": domain_val,
                        "dest": dest_val,
                        "proxy": proxy_val,
                        "reason": reason_tag,
                    },
                )
            )

        # Layer 1a: Structured JSONL
        for rec, raw_ln in parsed_jsonl:
            ev = str(rec.get("event") or "")
            ts = str(rec.get("ts") or utc_now_iso())

            if ev == "routing.ru_bypassed":
                ru_bypassed_count += 1
                continue

            if ev in ("dns.redirected", "dns.query.failed", "routing.ru_ip_conflict"):
                continue

            if ev == "routing.ru_via_proxy":
                status = str(rec.get("status") or "").strip().lower()
                blocked_flag = bool(rec.get("blocked", False))
                dest = str(rec.get("dest") or "")
                domain = str(rec.get("domain_if_known") or rec.get("domain") or "")
                process_name = str(rec.get("process") or "")
                proc_pid = _safe_int(rec.get("process_pid") or rec.get("pid"), 0)
                proto = str(rec.get("proto") or "").strip().upper()
                bytes_up = _safe_opt_int(
                    rec.get("bytesUp") if rec.get("bytesUp") is not None else rec.get("bytes_up")
                )
                bytes_down = _safe_opt_int(
                    rec.get("bytesDown")
                    if rec.get("bytesDown") is not None
                    else rec.get("bytes_down")
                )
                if status == "blocked" or blocked_flag:
                    continue
                if _is_zero_bytes(bytes_up, bytes_down) and status != "open":
                    if _matches_conn_key(
                        blocked_pid_keys,
                        blocked_proc_keys,
                        blocked_dests,
                        dest,
                        proto,
                        proc_pid,
                        process_name,
                    ) and not _matches_conn_key(
                        nonzero_pid_keys,
                        nonzero_proc_keys,
                        nonzero_dests,
                        dest,
                        proto,
                        proc_pid,
                        process_name,
                    ):
                        continue
                    _maybe_add_no_data_warn(
                        dest_val=dest,
                        domain_val=domain,
                        proxy_val=str(rec.get("proxy") or ""),
                        process_val=process_name,
                        reason_tag=str(rec.get("reason") or "ru_via_proxy"),
                        ts_val=ts,
                        source_tag="jsonl:routing.ru_via_proxy",
                    )
                    continue
                first_seen = str(rec.get("first_seen") or rec.get("firstSeen") or ts)
                jsonl_leak_count += 1
                leaks.append(
                    self._masked_leak(
                        scenario=scenario,
                        process=process_name,
                        dest=dest,
                        domain=domain,
                        proxy=str(rec.get("proxy") or ""),
                        reason=str(rec.get("reason") or "ru_via_proxy"),
                        source="jsonl",
                        ts=ts,
                        conn_id=str(rec.get("conn_id") or ""),
                        raw_line=raw_ln,
                        process_pid=proc_pid,
                        proto=proto,
                        bytes_up=bytes_up,
                        bytes_down=bytes_down,
                        first_seen=first_seen,
                        sources=["jsonl:routing.ru_via_proxy"],
                        confirmations=1,
                    )
                )
                excerpt_raw.append(raw_ln)
                continue

            if ev in ("routing.decision", "routing.decision.summary"):
                action = str(rec.get("action") or "").lower()
                status = str(rec.get("status") or "").strip().lower()
                blocked_flag = bool(rec.get("blocked", False))
                if action == "proxy" and status != "blocked" and not blocked_flag:
                    dest = str(rec.get("dest") or "")
                    dest_ip = _extract_ip_from_dest(dest)
                    domain = str(rec.get("domain_if_known") or rec.get("domain") or "")
                    process_name = str(rec.get("process") or "")
                    proc_pid = _safe_int(rec.get("process_pid") or rec.get("pid"), 0)
                    proto = str(rec.get("proto") or "").strip().upper()
                    reason = str(rec.get("reason") or f"{ev}:proxy_on_ru")
                    bytes_up = _safe_opt_int(
                        rec.get("bytesUp")
                        if rec.get("bytesUp") is not None
                        else rec.get("bytes_up")
                    )
                    bytes_down = _safe_opt_int(
                        rec.get("bytesDown")
                        if rec.get("bytesDown") is not None
                        else rec.get("bytes_down")
                    )
                    has_nonzero = _matches_conn_key(
                        nonzero_pid_keys,
                        nonzero_proc_keys,
                        nonzero_dests,
                        dest,
                        proto,
                        proc_pid,
                        process_name,
                    )
                    if (
                        bytes_up is None
                        and bytes_down is None
                        and _matches_conn_key(
                            blocked_pid_keys,
                            blocked_proc_keys,
                            blocked_dests,
                            dest,
                            proto,
                            proc_pid,
                            process_name,
                        )
                        and not has_nonzero
                    ):
                        continue
                    if _is_redirected_dns(
                        dest, proto, proc_pid, process_name, reason, ev_name=ev
                    ):
                        continue
                    mapped_domain = ru_ip_to_domain.get(dest_ip, "") if dest_ip else ""
                    eff_domain = domain or mapped_domain
                    if not _is_excluded_target(dest_ip, eff_domain, excl_domains, excl_prefixes):
                        is_ru = (
                            (bool(dest_ip) and self.rubypass.is_russian_ip(dest_ip))
                            or (bool(eff_domain) and self.rubypass.is_russian_domain(eff_domain))
                            or (bool(dest_ip) and dest_ip in ru_ip_to_domain)
                        )
                        if is_ru:
                            is_ambig, ambig_reason = _is_ambiguous_target(dest_ip, eff_domain)
                            if is_ambig:
                                _maybe_add_ambiguous_warn(
                                    dest_val=dest,
                                    domain_val=eff_domain,
                                    proxy_val=str(rec.get("proxy") or ""),
                                    reason_tag=ambig_reason,
                                    ts_val=ts,
                                    source_tag=f"jsonl:{ev}",
                                )
                                continue
                            is_zero_route = (
                                _is_zero_bytes(bytes_up, bytes_down) and status != "open"
                            ) or (
                                bytes_up is None
                                and bytes_down is None
                                and _matches_conn_key(
                                    zero_pid_keys,
                                    zero_proc_keys,
                                    zero_dests,
                                    dest,
                                    proto,
                                    proc_pid,
                                    process_name,
                                )
                                and not has_nonzero
                            )
                            if is_zero_route:
                                _maybe_add_no_data_warn(
                                    dest_val=dest,
                                    domain_val=eff_domain,
                                    proxy_val=str(rec.get("proxy") or ""),
                                    process_val=process_name,
                                    reason_tag=reason,
                                    ts_val=ts,
                                    source_tag=f"jsonl:{ev}",
                                )
                                continue
                            first_seen_str = str(
                                rec.get("first_seen") or rec.get("firstSeen") or ""
                            ).strip()
                            finding = self._masked_leak(
                                scenario=scenario,
                                process=process_name,
                                dest=dest,
                                domain=eff_domain,
                                proxy=str(rec.get("proxy") or ""),
                                reason=reason,
                                source="jsonl",
                                ts=ts,
                                conn_id=str(rec.get("conn_id") or ""),
                                raw_line=raw_ln,
                                process_pid=proc_pid,
                                proto=proto,
                                bytes_up=bytes_up,
                                bytes_down=bytes_down,
                                first_seen=first_seen_str or ts,
                                sources=[f"jsonl:{ev}"],
                                confirmations=1,
                            )
                            if ev == "routing.decision.summary" and first_seen_str:
                                first_seen_dt = _parse_iso_ts(first_seen_str)
                                if (
                                    first_seen_dt is not None
                                    and window_start_dt is not None
                                    and first_seen_dt < window_start_dt
                                ):
                                    deferred_leaks.append(finding)
                                    continue
                            jsonl_leak_count += 1
                            leaks.append(finding)
                            excerpt_raw.append(raw_ln)

        # Layer 1b: Legacy ashgate.log (JSON-lines logbuf.Event or plain text)
        for ln, parsed in parsed_legacy:
            if parsed is not None:
                via = str(parsed.get("via") or "")
                status = str(parsed.get("status") or "").strip().lower()
                blocked_flag = bool(parsed.get("blocked", False))
                dest = str(parsed.get("dest") or "")
                domain = str(parsed.get("domain") or "")
                process_name = str(parsed.get("process") or "")
                proc_pid = _safe_int(parsed.get("pid") or parsed.get("process_pid"), 0)
                proto = str(parsed.get("proto") or "").strip().upper()
                reason = str(parsed.get("reason") or "")
                ru_via_proxy = bool(parsed.get("ruViaProxy", False))
                ru_bypassed = bool(parsed.get("ruBypassed", False))
                bytes_up = _safe_opt_int(
                    parsed.get("bytesUp")
                    if parsed.get("bytesUp") is not None
                    else parsed.get("bytes_up")
                )
                bytes_down = _safe_opt_int(
                    parsed.get("bytesDown")
                    if parsed.get("bytesDown") is not None
                    else parsed.get("bytes_down")
                )
                if status == "blocked" or via.strip().lower() == "block" or blocked_flag:
                    continue
                dest_ip = _extract_ip_from_dest(dest)
                mapped_domain = ru_ip_to_domain.get(dest_ip, "") if dest_ip else ""
                eff_domain = domain or mapped_domain
                is_ru = (
                    (bool(dest_ip) and self.rubypass.is_russian_ip(dest_ip))
                    or (bool(eff_domain) and self.rubypass.is_russian_domain(eff_domain))
                    or (bool(dest_ip) and dest_ip in ru_ip_to_domain)
                )
                excluded = _is_excluded_target(dest_ip, eff_domain, excl_domains, excl_prefixes)
                if _is_redirected_dns(dest, proto, proc_pid, process_name, reason, ev_name="legacy"):
                    continue
                if ru_via_proxy or (
                    via not in ("", "direct", "block")
                    and is_ru
                    and not ru_bypassed
                    and not excluded
                ):
                    legacy_ts = str(parsed.get("time") or parsed.get("ts") or utc_now_iso())
                    if not ru_via_proxy:
                        is_ambig, ambig_reason = _is_ambiguous_target(dest_ip, eff_domain)
                        if is_ambig:
                            _maybe_add_ambiguous_warn(
                                dest_val=dest,
                                domain_val=eff_domain,
                                proxy_val=via,
                                reason_tag=ambig_reason,
                                ts_val=legacy_ts,
                                source_tag="legacy:ashgate.log",
                            )
                            continue
                    if status in ("closed", "error", "") and _is_zero_bytes(bytes_up, bytes_down):
                        has_nonzero = _matches_conn_key(
                            nonzero_pid_keys,
                            nonzero_proc_keys,
                            nonzero_dests,
                            dest,
                            proto,
                            proc_pid,
                            process_name,
                        )
                        is_blk = _matches_conn_key(
                            blocked_pid_keys,
                            blocked_proc_keys,
                            blocked_dests,
                            dest,
                            proto,
                            proc_pid,
                            process_name,
                        )
                        if is_blk and not has_nonzero:
                            continue
                        if not has_nonzero:
                            _maybe_add_no_data_warn(
                                dest_val=dest,
                                domain_val=eff_domain,
                                proxy_val=via,
                                process_val=process_name,
                                reason_tag=reason or ("ruViaProxy" if ru_via_proxy else "legacy_ru_via_proxy"),
                                ts_val=legacy_ts,
                                source_tag="legacy:ashgate.log",
                            )
                            continue
                    leaks.append(
                        self._masked_leak(
                            scenario=scenario,
                            process=process_name,
                            dest=dest,
                            domain=eff_domain,
                            proxy=via,
                            reason=reason or ("ruViaProxy" if ru_via_proxy else "legacy_ru_via_proxy"),
                            source="legacy:ashgate.log",
                            ts=legacy_ts,
                            raw_line=ln,
                            process_pid=proc_pid,
                            proto=proto,
                            bytes_up=bytes_up,
                            bytes_down=bytes_down,
                            first_seen=legacy_ts,
                            sources=["legacy:ashgate.log"],
                            confirmations=1,
                        )
                    )
                    excerpt_raw.append(ln)
            else:
                low = ln.lower()
                if "ru dns redirected" in low or "blocked" in low or "заблокирован" in low:
                    continue
                if "ru_via_proxy" in low or "ruviaproxy" in low or "russian ip or domain routed through a proxy" in low:
                    now_ts = utc_now_iso()
                    leaks.append(
                        self._masked_leak(
                            scenario=scenario,
                            process="",
                            dest="",
                            domain="",
                            proxy="",
                            reason="legacy_text_marker",
                            source="legacy:ashgate.log",
                            ts=now_ts,
                            raw_line=ln,
                            first_seen=now_ts,
                            sources=["legacy:ashgate.log"],
                            confirmations=1,
                        )
                    )
                    excerpt_raw.append(ln)

        # Layer 2: /api/state ruStats deltas
        delta_via_proxy = 0
        delta_protected = 0
        if self.api is not None and self.api.available:
            after_state = self.api.get_state()
            self._refresh_bridge_ips(after_state)
            after_ru = after_state.get("ruStats")
            if isinstance(after_ru, dict):
                before_via = int(before.ru_stats.get("ruViaProxy") or 0)
                after_via = int(after_ru.get("ruViaProxy") or 0)
                before_prot = int(before.ru_stats.get("protectedCount") or 0)
                after_prot = int(after_ru.get("protectedCount") or 0)
                delta_via_proxy = max(0, after_via - before_via)
                delta_protected = max(0, after_prot - before_prot)

                if delta_via_proxy > 0 and jsonl_leak_count == 0:
                    last_leak = after_ru.get("lastLeak")
                    if isinstance(last_leak, dict):
                        stat_ts = str(last_leak.get("time") or utc_now_iso())
                        leaks.append(
                            self._masked_leak(
                                scenario=scenario,
                                process=str(last_leak.get("process") or ""),
                                dest=str(last_leak.get("dest") or ""),
                                domain=str(last_leak.get("domain") or ""),
                                proxy=str(last_leak.get("proxy") or ""),
                                reason=str(last_leak.get("reason") or f"ruViaProxy_delta={delta_via_proxy}"),
                                source="ru_stats",
                                ts=stat_ts,
                                process_pid=_safe_int(
                                    last_leak.get("process_pid") or last_leak.get("pid"), 0
                                ),
                                proto=str(last_leak.get("proto") or "").strip().upper(),
                                first_seen=stat_ts,
                                sources=["ru_stats"],
                                confirmations=1,
                            )
                        )
                    else:
                        by_proc = after_ru.get("ruViaProxyByProcess") or {}
                        by_proxy = after_ru.get("ruViaProxyByProxy") or {}
                        proc_hint = ", ".join(str(k) for k in by_proc.keys()) if isinstance(by_proc, dict) else ""
                        proxy_hint = ", ".join(str(k) for k in by_proxy.keys()) if isinstance(by_proxy, dict) else ""
                        now_ts = utc_now_iso()
                        leaks.append(
                            self._masked_leak(
                                scenario=scenario,
                                process=proc_hint,
                                dest="",
                                domain="",
                                proxy=proxy_hint,
                                reason=f"ruViaProxy_delta={delta_via_proxy}",
                                source="ru_stats",
                                ts=now_ts,
                                first_seen=now_ts,
                                sources=["ru_stats"],
                                confirmations=1,
                            )
                        )

        # Layer 3: External IP matches bridge IP on RU targets
        for target_name, observed_ip in external_ru_ips_seen or []:
            clean_obs = (observed_ip or "").strip().strip("[]")
            if not clean_obs:
                continue
            if clean_obs in self._bridge_ips:
                masked_ip = mask_ip_partial(clean_obs, force_mask_private=True)
                now_ts = utc_now_iso()
                leaks.append(
                    self._masked_leak(
                        scenario=scenario,
                        process="external_probe",
                        dest=masked_ip,
                        domain=target_name,
                        proxy="bridge",
                        reason="external_ip_matches_bridge",
                        source="external_ip",
                        ts=now_ts,
                        raw_line=f"target={target_name} external_ip={masked_ip}",
                        first_seen=now_ts,
                        sources=["external_ip"],
                        confirmations=1,
                    )
                )

        # Deduplicate leaks within this window (15 s window, enriching proto/traffic/sources)
        deduped_leaks = deduplicate_leaks(leaks, window_sec=15.0)
        deduped_deferred = deduplicate_leaks(deferred_leaks, window_sec=15.0)
        self._deferred_leaks.extend(deduped_deferred)

        # General log anomalies + classification discrepancies + ambiguous warnings
        anomalies = self.scan_log_anomalies(
            scenario,
            records,
            raw_legacy_lines,
            seed=seed,
            step=step,
            expected_bridge_proxies=expected_bridge_proxies,
        )
        anomalies.extend(ambiguous_anomalies)
        anomalies.extend(no_data_anomalies)

        # Deduplicate blocked-by-protection items within this window
        deduped_blocked: list[dict[str, Any]] = []
        for item in raw_blocked_items:
            matched_b: dict[str, Any] | None = None
            i_dest = str(item.get("dest") or "").strip().lower()
            i_pid = _safe_int(item.get("process_pid"), 0)
            i_proc = str(item.get("process") or "").strip().lower()
            i_proto = str(item.get("proto") or "").strip().upper()
            for existing in deduped_blocked:
                e_dest = str(existing.get("dest") or "").strip().lower()
                if i_dest != e_dest:
                    continue
                e_pid = _safe_int(existing.get("process_pid"), 0)
                e_proc = str(existing.get("process") or "").strip().lower()
                if i_pid > 0 and e_pid > 0 and i_pid != e_pid:
                    continue
                if (i_pid == 0 or e_pid == 0) and i_proc and e_proc and i_proc != e_proc:
                    continue
                e_proto = str(existing.get("proto") or "").strip().upper()
                if i_proto and e_proto and i_proto != e_proto:
                    continue
                matched_b = existing
                break
            if matched_b is None:
                deduped_blocked.append(item)
            else:
                if not matched_b.get("process") and item.get("process"):
                    matched_b["process"] = item["process"]
                if not matched_b.get("process_pid") and item.get("process_pid"):
                    matched_b["process_pid"] = item["process_pid"]
                if not matched_b.get("proto") and item.get("proto"):
                    matched_b["proto"] = item["proto"]
                if not matched_b.get("domain") and item.get("domain"):
                    matched_b["domain"] = item["domain"]
                if not matched_b.get("proxy") and item.get("proxy"):
                    matched_b["proxy"] = item["proxy"]
                if len(str(item.get("reason") or "")) > len(str(matched_b.get("reason") or "")):
                    matched_b["reason"] = item["reason"]
                for s in item.get("sources") or []:
                    if s not in matched_b["sources"]:
                        matched_b["sources"].append(s)
                matched_b["count"] = max(int(matched_b.get("count") or 1), len(matched_b["sources"]))

        for v in visits or []:
            has_cls_diff = (
                v.api_ru is not None
                and v.local_ru is not None
                and v.api_ru != v.local_ru
            )
            has_route_diff = v.expected_ru and v.actual_route == "proxy"
            if has_cls_diff or v.discrepancy or has_route_diff:
                msg = (
                    f"Расхождение классификации: target={v.target} "
                    f"expected_ru={v.expected_ru} api_ru={v.api_ru} "
                    f"local_ru={v.local_ru} actual_route={v.actual_route}"
                )
                anomalies.append(
                    self._masked_anomaly(
                        scenario=scenario,
                        kind="classification_discrepancy",
                        severity="WARN",
                        message=msg,
                        ts=v.ts or utc_now_iso(),
                        seed=seed,
                        step=step,
                        details={
                            "target": v.target,
                            "ip_masked": v.ip_masked,
                            "source": v.source,
                            "protocol": v.protocol,
                            "expected_ru": v.expected_ru,
                            "api_ru": v.api_ru,
                            "local_ru": v.local_ru,
                            "actual_route": v.actual_route,
                        },
                    )
                )

        # Build bounded, masked log excerpt (prioritize leak lines + WARN/ERROR lines)
        for rec, raw_ln in parsed_jsonl:
            if len(excerpt_raw) >= 40:
                break
            lvl = str(rec.get("level") or "").upper()
            if lvl in ("WARN", "ERROR", "FATAL", "PANIC") and raw_ln not in excerpt_raw:
                excerpt_raw.append(raw_ln)

        masked_excerpt = [self.masker.mask_text(ln) for ln in excerpt_raw[:40]]
        xhttp_stats = count_xhttp_rotations(records)

        return WindowVerdict(
            scenario=self.masker.mask_text(scenario),
            ru_via_proxy_delta=delta_via_proxy,
            protected_delta=delta_protected,
            leaks=deduped_leaks,
            anomalies=anomalies,
            log_excerpt=masked_excerpt,
            new_jsonl_count=len(raw_jsonl_lines),
            new_legacy_count=len(raw_legacy_lines),
            ru_bypassed_count=ru_bypassed_count,
            dns_redirected_count=dns_redirected_count,
            xhttp_rotations=xhttp_stats["xhttp_rotations"],
            xhttp_scales=xhttp_stats["xhttp_scales"],
            xhttp_rotate_total=xhttp_stats["xhttp_rotate_total"],
            deferred_leaks=deduped_deferred,
            blocked_by_protection=deduped_blocked,
            blocked_by_protection_count=len(deduped_blocked),
        )


__all__ = [
    "LeakDetector",
    "WindowSnapshot",
    "WindowVerdict",
    "deduplicate_leaks",
]
