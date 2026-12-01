"""Safe, rate-limited target discovery and dual classification for the Ashgate stress harness."""

from __future__ import annotations

import ipaddress
import logging
import random
import socket
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import httpx

from .api_client import AshgateAPIClient
from .fixtures import (
    FALLBACK_RUNET_DOMAINS,
    FIXED_FOREIGN_CONTROL_DOMAINS,
    FIXED_RU_CONTROL_DOMAINS,
    USER_AGENTS,
    is_stop_listed,
)
from .models import AnomalyFinding, Target, utc_now_iso
from .rubypass_local import RuBypassLocal
from .sanitizer import SecretMasker, default_masker
from .state_store import StateStore
from .tranco import load_tranco_domains

__all__ = ["RateLimiter", "TargetDiscovery"]

log = logging.getLogger(__name__)

_DEFAULT_PROTOCOLS: tuple[str, ...] = ("h1", "h2", "h3", "raw_tcp", "udp")
_RU_TLDS: tuple[str, ...] = (".ru", ".рф", ".su", ".xn--p1ai")
_MAX_HTML_BYTES = 65536


def _is_ip_literal(value: str) -> bool:
    s = (value or "").strip().strip("[]")
    if "%" in s:
        s = s.split("%", 1)[0]
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _normalize_host(host: str) -> str:
    s = (host or "").strip().lower().rstrip(".")
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    return s


def _subnet_key(ip_str: str) -> str:
    s = (ip_str or "").strip().strip("[]")
    if not s:
        return ""
    if "%" in s:
        s = s.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(s)
    except ValueError:
        return ""
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if isinstance(addr, ipaddress.IPv4Address):
        return str(ipaddress.IPv4Network(f"{addr}/24", strict=False))
    return str(ipaddress.IPv6Network(f"{addr}/64", strict=False))


def _is_ru_tld(domain: str) -> bool:
    norm = _normalize_host(domain)
    if not norm:
        return False
    try:
        ascii_dom = norm.encode("idna").decode("ascii").lower()
    except UnicodeError:
        ascii_dom = norm
    return norm.endswith(_RU_TLDS) or ascii_dom.endswith(_RU_TLDS)


def _resolve_ip(host: str) -> str | None:
    """Resolve ``host`` to a single IPv4 (preferred) or IPv6 string, or None."""
    clean = _normalize_host(host)
    if not clean:
        return None
    if _is_ip_literal(clean):
        return clean
    try:
        lookup = clean if clean.isascii() else clean.encode("idna").decode("ascii")
        infos = socket.getaddrinfo(lookup, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return None
    v6_fallback: str | None = None
    for family, _, _, _, sockaddr in infos:
        ip = str(sockaddr[0]).split("%", 1)[0]
        if family == socket.AF_INET:
            return ip
        if family == socket.AF_INET6 and v6_fallback is None:
            v6_fallback = ip
    return v6_fallback


class _LinkExtractor(HTMLParser):
    """Extract URLs from <img src>, <script src>, <link href>, and <a href> only."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.urls: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        target_attr = ""
        if t in ("img", "script"):
            target_attr = "src"
        elif t in ("link", "a"):
            target_attr = "href"
        if not target_attr:
            return
        for k, v in attrs:
            if k.lower() == target_attr and v:
                self.urls.append(v.strip())


def _extract_hosts_from_html(html_text: str, base_url: str) -> list[str]:
    parser = _LinkExtractor()
    try:
        parser.feed(html_text)
        parser.close()
    except Exception:
        pass

    hosts: list[str] = []
    seen: set[str] = set()
    for raw_url in parser.urls:
        if not raw_url or raw_url.startswith(("#", "data:", "javascript:", "mailto:", "tel:")):
            continue
        joined = urllib.parse.urljoin(base_url, raw_url)
        parsed = urllib.parse.urlparse(joined)
        if parsed.scheme not in ("http", "https"):
            continue
        host = _normalize_host(parsed.hostname or "")
        if not host or "." not in host or _is_ip_literal(host):
            continue
        if is_stop_listed(host) or host in seen:
            continue
        seen.add(host)
        hosts.append(host)
    return hosts


class RateLimiter:
    """Thread-safe per-domain (>= 1.0s) and per-/24-subnet (>= 0.5s) rate limiter."""

    def __init__(
        self,
        domain_interval: float = 1.0,
        subnet_interval: float = 0.5,
    ) -> None:
        self.domain_interval = max(1.0, float(domain_interval))
        self.subnet_interval = max(0.5, float(subnet_interval))
        self._lock = threading.Lock()
        self._domain_next: dict[str, float] = {}
        self._subnet_next: dict[str, float] = {}

    def wait(self, domain: str = "", ip: str = "") -> float:
        """Reserve the next allowed slot for ``domain`` and ``ip``, sleeping if needed."""
        dom_key = _normalize_host(domain)
        if dom_key and _is_ip_literal(dom_key):
            if not ip:
                ip = dom_key
            dom_key = ""
        net_key = _subnet_key(ip)

        with self._lock:
            now = time.monotonic()
            ready_at = now
            if dom_key:
                ready_at = max(ready_at, self._domain_next.get(dom_key, 0.0))
            if net_key:
                ready_at = max(ready_at, self._subnet_next.get(net_key, 0.0))

            if dom_key:
                self._domain_next[dom_key] = ready_at + self.domain_interval
            if net_key:
                self._subnet_next[net_key] = ready_at + self.subnet_interval
            delay = max(0.0, ready_at - now)

        if delay > 0.0:
            time.sleep(delay)
        return delay

    def acquire(self, domain: str = "", ip: str = "") -> float:
        """Alias for :meth:`wait`."""
        return self.wait(domain=domain, ip=ip)


class TargetDiscovery:
    """Discovers RU and foreign test targets across control, regression, Tranco, CIDR, and HTML crawl."""

    def __init__(
        self,
        rng: random.Random,
        rubypass: RuBypassLocal,
        state_store: StateStore,
        state_dir: Path,
        api_client: AshgateAPIClient | None = None,
        masker: SecretMasker | None = None,
        allow_network: bool = True,
    ) -> None:
        self.rng = rng
        self.rubypass = rubypass
        self.state_store = state_store
        self.state_dir = Path(state_dir)
        self.api_client = api_client
        self.masker = masker or default_masker
        self.allow_network = allow_network
        self.rate_limiter = RateLimiter()

    def _classify_target(
        self,
        *,
        domain: str,
        ip: str | None,
        anomalies: list[AnomalyFinding] | None = None,
    ) -> tuple[bool | None, bool | None]:
        """Classify target using both local tables and Ashgate's /api/ru/classify."""
        dom_arg = "" if (not domain or _is_ip_literal(domain)) else _normalize_host(domain)
        ip_arg = (ip or "").strip().strip("[]")

        local_dom_ru: bool | None = (
            self.rubypass.is_russian_domain(dom_arg) if dom_arg else None
        )
        local_ip_ru: bool | None = (
            self.rubypass.is_russian_ip(ip_arg) if ip_arg else None
        )
        if local_dom_ru is not None or local_ip_ru is not None:
            local_ru: bool | None = bool(local_dom_ru) or bool(local_ip_ru)
        else:
            local_ru = None

        api_ru: bool | None = None
        api_dom_ru: bool | None = None
        api_ip_ru: bool | None = None
        if (
            self.api_client is not None
            and self.api_client.available
            and (dom_arg or ip_arg)
        ):
            try:
                status, data = self.api_client.classify_ru(domain=dom_arg, ip=ip_arg)
                if status == 200 and isinstance(data, dict):
                    if "russianDomain" in data and data["russianDomain"] is not None:
                        api_dom_ru = bool(data["russianDomain"])
                    if "russianIP" in data and data["russianIP"] is not None:
                        api_ip_ru = bool(data["russianIP"])
                    if api_dom_ru is not None or api_ip_ru is not None:
                        api_ru = bool(api_dom_ru) or bool(api_ip_ru)
            except Exception as exc:
                log.debug("classify_ru failed for %s (%s): %s", dom_arg, ip_arg, exc)

        dom_mismatch = (
            api_dom_ru is not None
            and local_dom_ru is not None
            and api_dom_ru != local_dom_ru
        )
        ip_mismatch = (
            api_ip_ru is not None
            and local_ip_ru is not None
            and api_ip_ru != local_ip_ru
        )
        overall_mismatch = (
            api_ru is not None and local_ru is not None and api_ru != local_ru
        )

        if anomalies is not None and (dom_mismatch or ip_mismatch or overall_mismatch):
            label = dom_arg or ip_arg
            msg = self.masker.mask_text(
                f"Расхождение классификации: {label} "
                f"(api={api_ru}, local={local_ru})"
            )
            anomalies.append(
                AnomalyFinding(
                    scenario="target_discovery",
                    kind="classification_discrepancy",
                    severity="WARN",
                    message=msg,
                    ts=utc_now_iso(),
                    details={
                        "domain": dom_arg,
                        "ip": ip_arg,
                        "api_ru": api_ru,
                        "local_ru": local_ru,
                        "api_domain_ru": api_dom_ru,
                        "local_domain_ru": local_dom_ru,
                        "api_ip_ru": api_ip_ru,
                        "local_ip_ru": local_ip_ru,
                    },
                )
            )

        return api_ru, local_ru

    def _pick_protocol(
        self,
        protocols: list[str] | None,
        *,
        preferred_port: int | None = None,
    ) -> tuple[str, int, str]:
        pool = [p for p in (protocols or list(_DEFAULT_PROTOCOLS)) if p]
        if not pool:
            pool = list(_DEFAULT_PROTOCOLS)
        proto = self.rng.choice(pool)
        if preferred_port == 80 and proto in ("h1", "raw_tcp"):
            return proto, 80, "http"
        if proto in ("h2", "h3", "doh"):
            return proto, 443, "https"
        if proto == "udp":
            return proto, 443, "https"
        port = preferred_port if preferred_port in (80, 443) else 443
        scheme = "http" if port == 80 else "https"
        return proto, port, scheme

    def _build_target(
        self,
        *,
        host: str,
        ip: str | None,
        source: str,
        expected_ru: bool,
        protocols: list[str] | None,
        preferred_port: int | None = None,
        anomalies: list[AnomalyFinding] | None = None,
    ) -> Target:
        proto, port, scheme = self._pick_protocol(protocols, preferred_port=preferred_port)
        resolved_ip = ip
        if resolved_ip is None and self.allow_network:
            resolved_ip = _resolve_ip(host)
        api_ru, local_ru = self._classify_target(
            domain=host, ip=resolved_ip, anomalies=anomalies
        )
        return Target(
            host=host,
            ip=resolved_ip,
            port=port,
            scheme=scheme,
            protocol=proto,
            source=source,
            expected_ru=expected_ru,
            api_classified_ru=api_ru,
            local_classified_ru=local_ru,
            url_path="/",
        )

    def _probe_cidr_ip(self, ip: str) -> tuple[str, int, str | None] | None:
        """Perform a lightweight TCP connect (1.5s) on port 443 or 80 and optional rDNS."""
        self.rate_limiter.wait(ip=ip)
        open_port: int | None = None
        for port in (443, 80):
            try:
                with socket.create_connection((ip, port), timeout=1.5):
                    open_port = port
                    break
            except OSError:
                continue
        if open_port is None:
            return None

        rdns: str | None = None
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            cand = _normalize_host(hostname)
            if cand and "." in cand and not _is_ip_literal(cand) and not is_stop_listed(cand):
                rdns = cand
        except OSError:
            pass
        return ip, open_port, rdns

    def _discover_cidr_targets(
        self,
        *,
        limit: int,
        protocols: list[str] | None,
        anomalies: list[AnomalyFinding],
    ) -> list[Target]:
        if limit <= 0:
            return []
        candidates = self.rubypass.sample_random_ru_v4(self.rng, limit * 4)
        if not candidates:
            return []

        targets: list[Target] = []
        if not self.allow_network:
            for ip in candidates[:limit]:
                targets.append(
                    self._build_target(
                        host=ip,
                        ip=ip,
                        source="cidr",
                        expected_ru=True,
                        protocols=protocols,
                        preferred_port=443,
                        anomalies=anomalies,
                    )
                )
            return targets

        live_hosts: list[tuple[str, int, str | None]] = []
        with ThreadPoolExecutor(max_workers=min(4, len(candidates))) as pool:
            futures = {pool.submit(self._probe_cidr_ip, ip): ip for ip in candidates}
            for fut in as_completed(futures):
                try:
                    res = fut.result()
                except Exception:
                    res = None
                if res is not None:
                    live_hosts.append(res)
                    if len(live_hosts) >= limit:
                        break

        for ip, open_port, rdns in live_hosts[:limit]:
            targets.append(
                self._build_target(
                    host=rdns or ip,
                    ip=ip,
                    source="cidr",
                    expected_ru=True,
                    protocols=protocols,
                    preferred_port=open_port,
                    anomalies=anomalies,
                )
            )
        return targets

    def _fetch_html_links(self, domain: str) -> list[str]:
        ip = _resolve_ip(domain)
        self.rate_limiter.wait(domain=domain, ip=ip or "")
        ua = self.rng.choice(USER_AGENTS)
        url = f"https://{domain}/"
        chunks: list[bytes] = []
        total = 0
        try:
            with httpx.Client(
                follow_redirects=False,
                timeout=4.0,
                headers={"User-Agent": ua, "Accept": "text/html,application/xhtml+xml"},
            ) as client:
                with client.stream("GET", url) as resp:
                    if resp.status_code >= 400:
                        return []
                    ctype = (resp.headers.get("content-type") or "").lower()
                    if ctype and "html" not in ctype and "text" not in ctype:
                        return []
                    for part in resp.iter_bytes():
                        chunks.append(part)
                        total += len(part)
                        if total >= _MAX_HTML_BYTES:
                            break
        except Exception:
            return []

        raw = b"".join(chunks)[:_MAX_HTML_BYTES]
        html_text = raw.decode("utf-8", errors="replace")
        return _extract_hosts_from_html(html_text, url)

    def _crawl_ru_pages(
        self,
        seed_domains: list[str],
        *,
        crawl_depth: int,
        existing_hosts: set[str],
        protocols: list[str] | None,
        anomalies: list[AnomalyFinding],
    ) -> list[Target]:
        depth = min(max(int(crawl_depth), 0), 2)
        if not self.allow_network or depth <= 0:
            return []

        pages = [
            d for d in seed_domains if not _is_ip_literal(d) and not is_stop_listed(d)
        ][:3]
        if not pages:
            return []

        discovered_hosts: list[str] = []
        seen_crawl: set[str] = set(existing_hosts)

        level1_candidates: list[str] = []
        for page in pages:
            for found in self._fetch_html_links(page):
                if found not in seen_crawl and not is_stop_listed(found):
                    seen_crawl.add(found)
                    discovered_hosts.append(found)
                    if _is_ru_tld(found) or self.rubypass.is_russian_domain(found):
                        level1_candidates.append(found)
                if len(discovered_hosts) >= 24:
                    break

        if depth >= 2 and level1_candidates:
            for sub_page in level1_candidates[:2]:
                for found in self._fetch_html_links(sub_page):
                    if found not in seen_crawl and not is_stop_listed(found):
                        seen_crawl.add(found)
                        discovered_hosts.append(found)
                    if len(discovered_hosts) >= 32:
                        break

        targets: list[Target] = []
        for dom in discovered_hosts:
            ip = _resolve_ip(dom)
            dom_ru = self.rubypass.is_russian_domain(dom)
            ip_ru = self.rubypass.is_russian_ip(ip) if ip else False
            if not dom_ru and not ip_ru:
                continue
            source = "non_ru_cdn" if (not _is_ru_tld(dom) and ip_ru) else "crawl"
            targets.append(
                self._build_target(
                    host=dom,
                    ip=ip,
                    source=source,
                    expected_ru=True,
                    protocols=protocols,
                    anomalies=anomalies,
                )
            )
            if len(targets) >= 6:
                break
        return targets

    def _discover_non_ru_cdn_from_tranco(
        self,
        other_domains: list[str],
        *,
        existing_hosts: set[str],
        limit: int,
        protocols: list[str] | None,
        anomalies: list[AnomalyFinding],
    ) -> list[Target]:
        if not self.allow_network or limit <= 0 or not other_domains:
            return []

        candidates = [
            d
            for d in other_domains
            if _normalize_host(d) not in existing_hosts
            and not is_stop_listed(d)
            and not _is_ru_tld(d)
        ]
        self.rng.shuffle(candidates)

        found: list[Target] = []
        for dom in candidates[:25]:
            ip = _resolve_ip(dom)
            if not ip:
                continue
            if self.rubypass.is_russian_ip(ip):
                found.append(
                    self._build_target(
                        host=_normalize_host(dom),
                        ip=ip,
                        source="non_ru_cdn",
                        expected_ru=True,
                        protocols=protocols,
                        anomalies=anomalies,
                    )
                )
                if len(found) >= limit:
                    break
        return found

    def discover_ru_targets(
        self,
        *,
        count: int = 18,
        include_cidr_ips: int = 4,
        crawl_depth: int = 1,
        protocols: list[str] | None = None,
    ) -> tuple[list[Target], list[AnomalyFinding]]:
        """Discover a seeded mix of RU targets from control, regression, Tranco, CIDR, and crawl."""
        anomalies: list[AnomalyFinding] = []
        targets: list[Target] = []
        seen_hosts: set[str] = set()

        # 1) Fixed RU control domains (always included)
        for dom in FIXED_RU_CONTROL_DOMAINS:
            if is_stop_listed(dom):
                continue
            norm = _normalize_host(dom)
            seen_hosts.add(norm)
            targets.append(
                self._build_target(
                    host=dom,
                    ip=None,
                    source="control",
                    expected_ru=True,
                    protocols=protocols,
                    anomalies=anomalies,
                )
            )

        # 2) Regression targets from StateStore (always included with source="regression")
        seen_regression: set[str] = set()
        for entry in self.state_store.get_regression_targets():
            key = _normalize_host(str(entry.get("key") or ""))
            if not key or key in seen_regression or is_stop_listed(key):
                continue
            seen_regression.add(key)
            seen_hosts.add(key)
            ip_val = key if _is_ip_literal(key) else None
            targets.append(
                self._build_target(
                    host=key,
                    ip=ip_val,
                    source="regression",
                    expected_ru=True,
                    protocols=protocols,
                    anomalies=anomalies,
                )
            )

        # 3) Load Tranco Top-1M + FALLBACK_RUNET_DOMAINS
        tranco_ru, tranco_other = load_tranco_domains(
            self.state_dir,
            self.rng,
            allow_network=self.allow_network,
        )

        # 4) Random RU CIDR IPs
        cidr_targets = self._discover_cidr_targets(
            limit=max(0, include_cidr_ips),
            protocols=protocols,
            anomalies=anomalies,
        )
        for tgt in cidr_targets:
            seen_hosts.add(_normalize_host(tgt.host))
            targets.append(tgt)

        # 5) Lightweight 1-2 level HTML crawl on 2-3 live RU pages
        crawl_seeds = [d for d in FIXED_RU_CONTROL_DOMAINS if d.isascii()]
        crawl_targets = self._crawl_ru_pages(
            crawl_seeds,
            crawl_depth=crawl_depth,
            existing_hosts=seen_hosts,
            protocols=protocols,
            anomalies=anomalies,
        )
        for tgt in crawl_targets:
            norm = _normalize_host(tgt.host)
            if norm not in seen_hosts:
                seen_hosts.add(norm)
                targets.append(tgt)

        # 6) Non-.ru domains from Tranco whose DNS resolves to a Russian IP
        non_ru_cdn_targets = self._discover_non_ru_cdn_from_tranco(
            tranco_other,
            existing_hosts=seen_hosts,
            limit=3,
            protocols=protocols,
            anomalies=anomalies,
        )
        for tgt in non_ru_cdn_targets:
            norm = _normalize_host(tgt.host)
            if norm not in seen_hosts:
                seen_hosts.add(norm)
                targets.append(tgt)

        # Fill remaining budget up to `count` from Tranco RU + FALLBACK_RUNET_DOMAINS
        remaining = max(0, count - len(targets))
        if remaining > 0:
            raw_pool: list[str] = []
            for dom in tranco_ru + FALLBACK_RUNET_DOMAINS:
                norm = _normalize_host(dom)
                if not norm or norm in seen_hosts or is_stop_listed(norm):
                    continue
                raw_pool.append(norm)
            prioritized = self.state_store.prioritize_unseen(raw_pool, self.rng)
            for dom in prioritized[:remaining]:
                seen_hosts.add(dom)
                targets.append(
                    self._build_target(
                        host=dom,
                        ip=None,
                        source="tranco",
                        expected_ru=True,
                        protocols=protocols,
                        anomalies=anomalies,
                    )
                )

        return targets, anomalies

    def discover_foreign_targets(self, *, count: int = 6) -> list[Target]:
        """Return fixed foreign control domains plus verified non-RU Tranco domains."""
        targets: list[Target] = []
        seen_hosts: set[str] = set()

        for dom in FIXED_FOREIGN_CONTROL_DOMAINS:
            if is_stop_listed(dom):
                continue
            norm = _normalize_host(dom)
            seen_hosts.add(norm)
            targets.append(
                self._build_target(
                    host=dom,
                    ip=None,
                    source="control",
                    expected_ru=False,
                    protocols=None,
                    anomalies=None,
                )
            )

        remaining = max(0, count - len(targets))
        if remaining > 0:
            _, tranco_other = load_tranco_domains(
                self.state_dir,
                self.rng,
                allow_network=self.allow_network,
            )
            candidates = [
                _normalize_host(d)
                for d in tranco_other
                if _normalize_host(d) not in seen_hosts
                and not is_stop_listed(d)
                and not _is_ru_tld(d)
                and not self.rubypass.is_russian_domain(d)
            ]
            prioritized = self.state_store.prioritize_unseen(candidates, self.rng)
            for dom in prioritized:
                if len(targets) >= count:
                    break
                ip = _resolve_ip(dom) if self.allow_network else None
                if ip and self.rubypass.is_russian_ip(ip):
                    continue
                api_ru, local_ru = self._classify_target(domain=dom, ip=ip)
                if api_ru is True or local_ru is True:
                    continue
                proto, port, scheme = self._pick_protocol(None)
                seen_hosts.add(dom)
                targets.append(
                    Target(
                        host=dom,
                        ip=ip,
                        port=port,
                        scheme=scheme,
                        protocol=proto,
                        source="tranco",
                        expected_ru=False,
                        api_classified_ru=api_ru,
                        local_classified_ru=local_ru,
                        url_path="/",
                    )
                )

        return targets
