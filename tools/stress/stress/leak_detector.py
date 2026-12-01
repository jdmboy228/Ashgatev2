from __future__ import annotations

import ipaddress
import json
import time
from dataclasses import asdict, dataclass, field
from typing import Any

from .api_client import AshgateAPIClient
from .logs_watcher import LogCursor, LogWatcher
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
    "tunnel.connect.failed": ("ERROR", "tunnel_connect_failed"),
    "tunnel.timeout": ("WARN", "tunnel_timeout"),
    "failover.suspect": ("WARN", "failover_suspect"),
    "failover.server.switch": ("WARN", "failover_server_switch"),
    "killswitch.firewall.disabled": ("WARN", "killswitch_firewall_disabled"),
}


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
        }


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
        if bridge_ips:
            for ip in bridge_ips:
                self.add_bridge_ip(ip)
        if api_client is not None:
            for ip in api_client.bridge_ips:
                self.add_bridge_ip(ip)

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
    ) -> LeakFinding:
        m = self.masker.mask_text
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

    def scan_log_anomalies(
        self,
        scenario: str,
        records: list[dict[str, Any]],
        legacy_lines: list[str] | None = None,
        *,
        seed: int | None = None,
        step: int | None = None,
    ) -> list[AnomalyFinding]:
        """Scan structured JSONL records (and optional legacy lines) for runtime anomalies."""
        anomalies: list[AnomalyFinding] = []
        for rec in records:
            if not isinstance(rec, dict):
                continue
            event = str(rec.get("event") or "")
            level = str(rec.get("level") or "").upper()
            ts = str(rec.get("ts") or utc_now_iso())
            msg = str(rec.get("msg") or event)
            err = str(rec.get("err") or "")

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
    ) -> WindowVerdict:
        """Inspect JSONL, legacy log, ruStats delta, external IPs, and classification mismatches."""
        raw_jsonl_lines = self.logs.read_new_jsonl_lines(before.log_cursor, advance=False)
        raw_legacy_lines = self.logs.read_new_legacy_lines(before.log_cursor, advance=False)

        records: list[dict[str, Any]] = []
        for ln in raw_jsonl_lines:
            try:
                obj = json.loads(ln)
                if isinstance(obj, dict):
                    records.append(obj)
            except json.JSONDecodeError:
                continue

        combined_excludes = list(before.ru_bypass_exclude)
        if excluded_domains:
            combined_excludes.extend(excluded_domains)
        if excluded_prefixes:
            combined_excludes.extend(excluded_prefixes)
        excl_domains, excl_prefixes = _split_excludes(combined_excludes)

        leaks: list[LeakFinding] = []
        jsonl_leak_count = 0
        ru_bypassed_count = 0
        excerpt_raw: list[str] = []

        # Layer 1a: Structured JSONL
        for rec, raw_ln in zip(records, raw_jsonl_lines):
            ev = str(rec.get("event") or "")
            ts = str(rec.get("ts") or utc_now_iso())

            if ev == "routing.ru_bypassed":
                ru_bypassed_count += 1
                continue

            if ev == "routing.ru_via_proxy":
                jsonl_leak_count += 1
                leaks.append(
                    self._masked_leak(
                        scenario=scenario,
                        process=str(rec.get("process") or ""),
                        dest=str(rec.get("dest") or ""),
                        domain=str(rec.get("domain_if_known") or rec.get("domain") or ""),
                        proxy=str(rec.get("proxy") or ""),
                        reason=str(rec.get("reason") or "ru_via_proxy"),
                        source="jsonl",
                        ts=ts,
                        conn_id=str(rec.get("conn_id") or ""),
                        raw_line=raw_ln,
                    )
                )
                excerpt_raw.append(raw_ln)
                continue

            if ev in ("routing.decision", "routing.decision.summary"):
                action = str(rec.get("action") or "").lower()
                if action == "proxy":
                    dest = str(rec.get("dest") or "")
                    dest_ip = _extract_ip_from_dest(dest)
                    domain = str(rec.get("domain_if_known") or rec.get("domain") or "")
                    if not _is_excluded_target(dest_ip, domain, excl_domains, excl_prefixes):
                        is_ru = (bool(dest_ip) and self.rubypass.is_russian_ip(dest_ip)) or (
                            bool(domain) and self.rubypass.is_russian_domain(domain)
                        )
                        if is_ru:
                            jsonl_leak_count += 1
                            leaks.append(
                                self._masked_leak(
                                    scenario=scenario,
                                    process=str(rec.get("process") or ""),
                                    dest=dest,
                                    domain=domain,
                                    proxy=str(rec.get("proxy") or ""),
                                    reason=str(rec.get("reason") or f"{ev}:proxy_on_ru"),
                                    source="jsonl",
                                    ts=ts,
                                    conn_id=str(rec.get("conn_id") or ""),
                                    raw_line=raw_ln,
                                )
                            )
                            excerpt_raw.append(raw_ln)

        # Layer 1b: Legacy ashgate.log (JSON-lines logbuf.Event or plain text)
        for ln in raw_legacy_lines:
            parsed: dict[str, Any] | None = None
            try:
                cand = json.loads(ln)
                if isinstance(cand, dict):
                    parsed = cand
            except json.JSONDecodeError:
                parsed = None

            if parsed is not None:
                via = str(parsed.get("via") or "")
                dest = str(parsed.get("dest") or "")
                domain = str(parsed.get("domain") or "")
                ru_via_proxy = bool(parsed.get("ruViaProxy", False))
                ru_bypassed = bool(parsed.get("ruBypassed", False))
                dest_ip = _extract_ip_from_dest(dest)
                is_ru = (
                    (bool(dest_ip) and self.rubypass.is_russian_ip(dest_ip))
                    or (bool(domain) and self.rubypass.is_russian_domain(domain))
                )
                excluded = _is_excluded_target(dest_ip, domain, excl_domains, excl_prefixes)
                if ru_via_proxy or (
                    via not in ("", "direct", "block")
                    and is_ru
                    and not ru_bypassed
                    and not excluded
                ):
                    leaks.append(
                        self._masked_leak(
                            scenario=scenario,
                            process=str(parsed.get("process") or ""),
                            dest=dest,
                            domain=domain,
                            proxy=via,
                            reason="ruViaProxy" if ru_via_proxy else "legacy_ru_via_proxy",
                            source="jsonl",
                            ts=str(parsed.get("time") or utc_now_iso()),
                            raw_line=ln,
                        )
                    )
                    excerpt_raw.append(ln)
            else:
                low = ln.lower()
                if "ru_via_proxy" in low or "ruviaproxy" in low or "russian ip or domain routed through a proxy" in low:
                    leaks.append(
                        self._masked_leak(
                            scenario=scenario,
                            process="",
                            dest="",
                            domain="",
                            proxy="",
                            reason="legacy_text_marker",
                            source="jsonl",
                            ts=utc_now_iso(),
                            raw_line=ln,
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
                        leaks.append(
                            self._masked_leak(
                                scenario=scenario,
                                process=str(last_leak.get("process") or ""),
                                dest=str(last_leak.get("dest") or ""),
                                domain=str(last_leak.get("domain") or ""),
                                proxy=str(last_leak.get("proxy") or ""),
                                reason=str(last_leak.get("reason") or f"ruViaProxy_delta={delta_via_proxy}"),
                                source="ru_stats",
                                ts=str(last_leak.get("time") or utc_now_iso()),
                            )
                        )
                    else:
                        by_proc = after_ru.get("ruViaProxyByProcess") or {}
                        by_proxy = after_ru.get("ruViaProxyByProxy") or {}
                        proc_hint = ", ".join(str(k) for k in by_proc.keys()) if isinstance(by_proc, dict) else ""
                        proxy_hint = ", ".join(str(k) for k in by_proxy.keys()) if isinstance(by_proxy, dict) else ""
                        leaks.append(
                            self._masked_leak(
                                scenario=scenario,
                                process=proc_hint,
                                dest="",
                                domain="",
                                proxy=proxy_hint,
                                reason=f"ruViaProxy_delta={delta_via_proxy}",
                                source="ru_stats",
                                ts=utc_now_iso(),
                            )
                        )

        # Layer 3: External IP matches bridge IP on RU targets
        for target_name, observed_ip in external_ru_ips_seen or []:
            clean_obs = (observed_ip or "").strip().strip("[]")
            if not clean_obs:
                continue
            if clean_obs in self._bridge_ips:
                masked_ip = mask_ip_partial(clean_obs, force_mask_private=True)
                leaks.append(
                    self._masked_leak(
                        scenario=scenario,
                        process="external_probe",
                        dest=masked_ip,
                        domain=target_name,
                        proxy="bridge",
                        reason="external_ip_matches_bridge",
                        source="external_ip",
                        ts=utc_now_iso(),
                        raw_line=f"target={target_name} external_ip={masked_ip}",
                    )
                )

        # General log anomalies + classification discrepancies
        anomalies = self.scan_log_anomalies(
            scenario, records, raw_legacy_lines, seed=seed, step=step
        )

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
        for rec, raw_ln in zip(records, raw_jsonl_lines):
            if len(excerpt_raw) >= 40:
                break
            lvl = str(rec.get("level") or "").upper()
            if lvl in ("WARN", "ERROR", "FATAL", "PANIC") and raw_ln not in excerpt_raw:
                excerpt_raw.append(raw_ln)

        masked_excerpt = [self.masker.mask_text(ln) for ln in excerpt_raw[:40]]

        return WindowVerdict(
            scenario=self.masker.mask_text(scenario),
            ru_via_proxy_delta=delta_via_proxy,
            protected_delta=delta_protected,
            leaks=leaks,
            anomalies=anomalies,
            log_excerpt=masked_excerpt,
            new_jsonl_count=len(raw_jsonl_lines),
            new_legacy_count=len(raw_legacy_lines),
            ru_bypassed_count=ru_bypassed_count,
        )


__all__ = [
    "LeakDetector",
    "WindowSnapshot",
    "WindowVerdict",
]
