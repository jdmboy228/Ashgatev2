"""Isolated worker subprocess entrypoint for Ashgate stress harness network probes."""

from __future__ import annotations

import asyncio
import importlib.util
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    __package__ = "stress"

import httpx

from .fixtures import FIXED_RU_CONTROL_DOMAINS, FOREIGN_IP_ECHO_URLS, TLS_PROFILES, USER_AGENTS
from .models import utc_now_iso
from .sanitizer import SecretMasker, mask_ip_partial
from .target_discovery import RateLimiter

__all__ = ["execute_job", "main"]

_DEFAULT_MAX_BYTES = 65536
_RE_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_RE_HTTP_STATUS = re.compile(rb"^HTTP/\d(?:\.\d)?\s+(\d{3})\b")


def _format_host_for_url(host: str) -> str:
    h = (host or "").strip().strip("[]")
    if ":" in h:
        return f"[{h}]"
    return h


def _build_url(scheme: str, host: str, port: int, path: str) -> str:
    formatted_host = _format_host_for_url(host)
    clean_path = path if path.startswith("/") else f"/{path}"
    default_port = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    port_part = "" if default_port else f":{port}"
    return f"{scheme}://{formatted_host}{port_part}{clean_path}"


def _build_ssl_context(tls_profile: Any) -> ssl.SSLContext | bool:
    if not tls_profile:
        return True
    profile: dict[str, Any] | None = None
    if isinstance(tls_profile, dict):
        profile = tls_profile
    elif isinstance(tls_profile, str):
        for item in TLS_PROFILES:
            if item.get("name") == tls_profile:
                profile = item
                break
    if not profile:
        return True

    ctx = ssl.create_default_context()
    min_name = str(profile.get("min_version") or "")
    max_name = str(profile.get("max_version") or "")
    if min_name and hasattr(ssl.TLSVersion, min_name):
        ctx.minimum_version = getattr(ssl.TLSVersion, min_name)
    if max_name and hasattr(ssl.TLSVersion, max_name):
        ctx.maximum_version = getattr(ssl.TLSVersion, max_name)
    ciphers = profile.get("ciphers")
    if isinstance(ciphers, str) and ciphers:
        try:
            ctx.set_ciphers(ciphers)
        except ssl.SSLError:
            pass
    alpn = profile.get("alpn")
    if isinstance(alpn, (list, tuple)) and alpn:
        try:
            ctx.set_alpn_protocols([str(x) for x in alpn])
        except (ssl.SSLError, NotImplementedError):
            pass
    return ctx


def _build_quic_initial_packet(total_len: int = 1200) -> bytes:
    """Build a minimal RFC 9000 QUIC v1 Initial UDP datagram padded to ``total_len`` bytes."""
    dcid = os.urandom(8)
    scid = os.urandom(8)
    # Header: Long header (1) | Fixed bit (1) | Initial (00) | Reserved (00) | PN len (00)
    header = bytearray()
    header.append(0xC0)
    header.extend(struct.pack("!I", 1))  # QUIC v1
    header.append(len(dcid))
    header.extend(dcid)
    header.append(len(scid))
    header.extend(scid)
    header.append(0x00)  # Token length = 0 (varint)

    # Reserve 2-byte varint payload length so total packet equals total_len
    payload_len = max(16, total_len - len(header) - 2)
    header.extend(struct.pack("!H", 0x4000 | (payload_len & 0x3FFF)))
    pkt = bytes(header) + b"\x00" * payload_len
    return pkt[:total_len] if len(pkt) >= total_len else pkt + b"\x00" * (total_len - len(pkt))


def _build_dns_query(qname: str = "example.com") -> bytes:
    txid = os.urandom(2)
    flags = b"\x01\x00"  # standard recursive query
    counts = struct.pack("!HHHH", 1, 0, 0, 0)
    qname_bytes = bytearray()
    for label in qname.strip(".").split("."):
        encoded = label.encode("idna")[:63]
        qname_bytes.append(len(encoded))
        qname_bytes.extend(encoded)
    qname_bytes.append(0)
    qtype_qclass = struct.pack("!HH", 1, 1)  # A / IN
    return txid + flags + counts + bytes(qname_bytes) + qtype_qclass


def _is_ip_literal(value: str) -> bool:
    clean = (value or "").strip().strip("[]").split("%", 1)[0]
    if not clean:
        return False
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def _resolve_target_ip_str(target_host: str, port: int) -> str | None:
    clean = (target_host or "").strip().strip("[]")
    if not clean:
        return None
    if _is_ip_literal(clean):
        return clean.split("%", 1)[0]
    try:
        lookup = clean if clean.isascii() else clean.encode("idna").decode("ascii")
        infos = socket.getaddrinfo(lookup, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return None
    v6_fallback: str | None = None
    for fam, _, _, _, sa in infos:
        ip_str = str(sa[0]).split("%", 1)[0]
        if fam == socket.AF_INET:
            return ip_str
        if fam == socket.AF_INET6 and v6_fallback is None:
            v6_fallback = ip_str
    return v6_fallback


def _resolve_target_addr(target_host: str, port: int, family_hint: int = socket.AF_UNSPEC) -> tuple[int, tuple[Any, ...]] | None:
    clean = (target_host or "").strip().strip("[]")
    if not clean:
        return None
    try:
        ip_obj = ipaddress.ip_address(clean.split("%", 1)[0])
        fam = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
        sa = (clean, port, 0, 0) if fam == socket.AF_INET6 else (clean, port)
        return fam, sa
    except ValueError:
        pass
    lookup = clean if clean.isascii() else clean.encode("idna").decode("ascii")
    infos = socket.getaddrinfo(lookup, port, family_hint, socket.SOCK_DGRAM)
    for fam, _, _, _, sa in infos:
        if fam == socket.AF_INET:
            return fam, sa
    if infos:
        return infos[0][0], infos[0][4]
    return None


def _run_http_request(
    spec: dict[str, Any],
    *,
    protocol: str,
    masker: SecretMasker,
) -> dict[str, Any]:
    host = str(spec.get("host") or "")
    ip = spec.get("ip")
    port = int(spec.get("port") or 443)
    scheme = str(spec.get("scheme") or ("http" if port == 80 else "https"))
    path = str(spec.get("path") or "/")
    proxy_url = spec.get("proxy_url")
    timeout = float(spec.get("timeout") or 8.0)
    max_bytes = int(spec.get("max_bytes") or _DEFAULT_MAX_BYTES)
    method = str(spec.get("method") or "GET").upper()
    ua = str(spec.get("user_agent") or USER_AGENTS[0])

    if not ip and host and not proxy_url:
        ip = _resolve_target_ip_str(host, port)

    url = _build_url(scheme, host or str(ip or ""), port, path)
    verify = _build_ssl_context(spec.get("tls_profile"))
    headers = {"User-Agent": ua}
    if protocol == "doh":
        headers["Accept"] = "application/dns-json"
        target_host = str(ip or host)
        url = _build_url("https", target_host, port or 443, "/dns-query?name=example.com&type=A")
        method = "GET"

    t0 = time.perf_counter()
    bytes_read = 0
    status_code: int | None = None
    http_version: str | None = None
    err: str | None = None
    ok = False

    try:
        client_kwargs: dict[str, Any] = {
            "http2": (protocol in ("h2", "doh")),
            "timeout": timeout,
            "verify": verify,
            "follow_redirects": False,
        }
        if proxy_url:
            client_kwargs["proxy"] = str(proxy_url)

        with httpx.Client(**client_kwargs) as client:
            if method == "HEAD":
                resp = client.head(url, headers=headers)
                status_code = resp.status_code
                http_version = resp.http_version
                ok = True
            else:
                with client.stream(method, url, headers=headers) as resp:
                    status_code = resp.status_code
                    http_version = resp.http_version
                    for chunk in resp.iter_bytes():
                        bytes_read += len(chunk)
                        if bytes_read >= max_bytes:
                            break
                    ok = True
    except Exception as exc:
        err = masker.mask_text(f"{type(exc).__name__}: {exc}")

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "host": host,
        "ip": ip,
        "ip_masked": mask_ip_partial(str(ip or host)),
        "port": port,
        "scheme": scheme,
        "protocol": protocol,
        "ok": ok,
        "status_code": status_code,
        "http_version": http_version,
        "bytes_read": bytes_read,
        "latency_ms": latency_ms,
        "error": err,
        "ts": utc_now_iso(),
    }


async def _h3_aioquic_probe(
    connect_host: str,
    port: int,
    path: str,
    timeout: float,
    *,
    sni_host: str | None = None,
    authority: str = "",
) -> tuple[int | None, int]:
    """Perform a genuine RFC 9000 QUIC v1 + TLS 1.3 ClientHello (ALPN h3) handshake and H3 HEAD."""
    from aioquic.asyncio.client import connect  # type: ignore[import-not-found]
    from aioquic.asyncio.protocol import QuicConnectionProtocol  # type: ignore[import-not-found]
    from aioquic.h3.connection import H3Connection  # type: ignore[import-not-found]
    from aioquic.h3.events import DataReceived, HeadersReceived  # type: ignore[import-not-found]
    from aioquic.quic.configuration import QuicConfiguration  # type: ignore[import-not-found]

    class _H3ClientProtocol(QuicConnectionProtocol):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self._h3 = H3Connection(self._quic)
            self._waiter: asyncio.Future[tuple[int | None, int]] | None = None
            self._status: int | None = None
            self._bytes: int = 0

        def quic_event_received(self, event: Any) -> None:
            for http_event in self._h3.handle_event(event):
                if isinstance(http_event, HeadersReceived):
                    for k, v in http_event.headers:
                        if k == b":status":
                            try:
                                self._status = int(v.decode("ascii"))
                            except ValueError:
                                pass
                    if http_event.stream_ended and self._waiter is not None and not self._waiter.done():
                        self._waiter.set_result((self._status, self._bytes))
                elif isinstance(http_event, DataReceived):
                    self._bytes += len(http_event.data)
                    if http_event.stream_ended and self._waiter is not None and not self._waiter.done():
                        self._waiter.set_result((self._status, self._bytes))
            super().quic_event_received(event)

    config = QuicConfiguration(
        is_client=True,
        alpn_protocols=["h3"],
        verify_mode=ssl.CERT_NONE,
        server_name=sni_host,
    )

    async def _do() -> tuple[int | None, int]:
        async with connect(
            connect_host,
            port,
            configuration=config,
            create_protocol=_H3ClientProtocol,
        ) as protocol:
            h3_proto = protocol  # type: ignore[assignment]
            loop = asyncio.get_running_loop()
            h3_proto._waiter = loop.create_future()
            stream_id = h3_proto._quic.get_next_available_stream_id()
            auth_val = (authority or sni_host or connect_host).encode("ascii", errors="replace")
            h3_proto._h3.send_headers(
                stream_id=stream_id,
                headers=[
                    (b":method", b"HEAD"),
                    (b":scheme", b"https"),
                    (b":authority", auth_val),
                    (b":path", (path or "/").encode("utf-8")),
                ],
                end_stream=True,
            )
            h3_proto.transmit()
            try:
                return await asyncio.wait_for(
                    h3_proto._waiter,
                    timeout=min(2.5, max(0.5, timeout * 0.5)),
                )
            except (TimeoutError, asyncio.TimeoutError):
                return h3_proto._status, h3_proto._bytes

    return await asyncio.wait_for(_do(), timeout=timeout)


def _run_udp_or_h3_probe(
    spec: dict[str, Any],
    *,
    protocol: str,
    masker: SecretMasker,
) -> dict[str, Any]:
    host = str(spec.get("host") or "")
    ip = spec.get("ip")
    port = int(spec.get("port") or 443)
    scheme = str(spec.get("scheme") or "https")
    path = str(spec.get("path") or "/")
    timeout = float(spec.get("timeout") or 5.0)
    target = str(ip or host)

    if not ip and host:
        ip = _resolve_target_ip_str(host, port or 443)

    clean_host = host.strip().strip("[]")
    try:
        ascii_host = (
            clean_host
            if not clean_host or clean_host.isascii()
            else clean_host.encode("idna").decode("ascii")
        )
    except UnicodeError:
        ascii_host = clean_host
    sni_host = None if (not ascii_host or _is_ip_literal(ascii_host)) else ascii_host
    connect_host = str(ip).strip().strip("[]") if ip else ascii_host

    t0 = time.perf_counter()
    status_code: int | None = None
    bytes_read = 0
    ok = False
    err: str | None = None

    if protocol == "h3" and importlib.util.find_spec("aioquic") is not None and connect_host:
        try:
            status_code, bytes_read = asyncio.run(
                _h3_aioquic_probe(
                    connect_host,
                    port or 443,
                    path,
                    min(timeout, 5.0),
                    sni_host=sni_host,
                    authority=sni_host or connect_host,
                )
            )
            ok = True
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return {
                "host": host,
                "ip": ip,
                "ip_masked": mask_ip_partial(str(ip or host)),
                "port": port or 443,
                "scheme": scheme,
                "protocol": protocol,
                "ok": ok,
                "status_code": status_code,
                "http_version": "h3",
                "quic_fallback": False,
                "bytes_read": bytes_read,
                "latency_ms": latency_ms,
                "error": None,
                "ts": utc_now_iso(),
            }
        except ImportError:
            pass
        except Exception as exc:
            err = masker.mask_text(f"{type(exc).__name__}: {exc}".strip())
            if err.endswith(":"):
                err = f"{type(exc).__name__}"
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return {
                "host": host,
                "ip": ip,
                "ip_masked": mask_ip_partial(str(ip or host)),
                "port": port or 443,
                "scheme": scheme,
                "protocol": protocol,
                "ok": False,
                "status_code": None,
                "http_version": "h3",
                "quic_fallback": False,
                "bytes_read": 0,
                "latency_ms": latency_ms,
                "error": err,
                "ts": utc_now_iso(),
            }

    # Fallback (when aioquic is genuinely unavailable) or raw UDP mode
    pkt = (
        _build_dns_query(host or "example.com")
        if (protocol == "udp" and port == 53)
        else _build_quic_initial_packet(1200)
    )
    try:
        resolved = _resolve_target_addr(target, port or 443)
        if resolved is None:
            raise OSError(f"Could not resolve UDP target {target}")
        fam, sa = resolved
        if not ip and sa:
            ip = str(sa[0]).split("%", 1)[0]
        with socket.socket(fam, socket.SOCK_DGRAM) as sock:
            sock.settimeout(min(timeout, 3.0))
            sock.sendto(pkt, sa)
            try:
                data, _ = sock.recvfrom(4096)
                bytes_read = len(data)
                ok = True
                err = None
            except TimeoutError:
                # UDP probe sent cleanly; remote QUIC server may drop unencrypted dummy Initial
                ok = False
                err = "udp_timeout_no_reply"
    except Exception as exc:
        err = masker.mask_text(f"{type(exc).__name__}: {exc}")

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    is_quic_fallback = protocol == "h3"
    return {
        "host": host,
        "ip": ip,
        "ip_masked": mask_ip_partial(str(ip or host)),
        "port": port or 443,
        "scheme": scheme,
        "protocol": protocol,
        "ok": ok,
        "status_code": status_code,
        "http_version": "quic-initial-fallback" if is_quic_fallback else "udp",
        "quic_fallback": is_quic_fallback,
        "bytes_read": bytes_read,
        "latency_ms": latency_ms,
        "error": err,
        "ts": utc_now_iso(),
    }


def _run_raw_tcp_probe(spec: dict[str, Any], masker: SecretMasker) -> dict[str, Any]:
    host = str(spec.get("host") or "")
    ip = spec.get("ip")
    port = int(spec.get("port") or 443)
    scheme = str(spec.get("scheme") or ("http" if port == 80 else "https"))
    path = str(spec.get("path") or "/")
    timeout = float(spec.get("timeout") or 8.0)
    target = str(ip or host)

    if not ip and host:
        ip = _resolve_target_ip_str(host, port)

    t0 = time.perf_counter()
    status_code: int | None = None
    bytes_read = 0
    ok = False
    err: str | None = None

    try:
        lookup = target if target.isascii() else target.encode("idna").decode("ascii")
        raw_sock = socket.create_connection((lookup, port), timeout=timeout)
        raw_sock.settimeout(timeout)
        try:
            if port == 443 or scheme == "https":
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                conn: socket.socket = ctx.wrap_socket(raw_sock, server_hostname=None)
            else:
                conn = raw_sock
            with conn:
                host_hdr = host or target
                req = (
                    f"HEAD {path} HTTP/1.1\r\n"
                    f"Host: {host_hdr}\r\n"
                    f"User-Agent: {USER_AGENTS[0]}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii", errors="replace")
                conn.sendall(req)
                data = conn.recv(4096)
                bytes_read = len(data)
                m = _RE_HTTP_STATUS.match(data)
                if m:
                    status_code = int(m.group(1))
                ok = True
        finally:
            try:
                raw_sock.close()
            except OSError:
                pass
    except Exception as exc:
        err = masker.mask_text(f"{type(exc).__name__}: {exc}")

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "host": host,
        "ip": ip,
        "ip_masked": mask_ip_partial(str(ip or host)),
        "port": port,
        "scheme": scheme,
        "protocol": "raw_tcp",
        "ok": ok,
        "status_code": status_code,
        "http_version": "raw_tcp",
        "bytes_read": bytes_read,
        "latency_ms": latency_ms,
        "error": err,
        "ts": utc_now_iso(),
    }


def _handle_batch_requests(job: dict[str, Any], masker: SecretMasker) -> dict[str, Any]:
    requests_list = job.get("requests") or []
    enforce_rl = bool(job.get("enforce_rate_limit", True))
    limiter = RateLimiter() if enforce_rl else None
    default_proxy = job.get("proxy_url")
    default_timeout = float(job.get("timeout") or 8.0)
    default_max_bytes = int(job.get("max_bytes") or _DEFAULT_MAX_BYTES)
    max_workers = max(1, min(int(job.get("max_workers") or 8), 16))
    progress_file = job.get("progress_file")
    progress_lock = threading.Lock()

    valid_specs: list[dict[str, Any]] = []
    for raw_spec in requests_list:
        if not isinstance(raw_spec, dict):
            continue
        spec = dict(raw_spec)
        if "proxy_url" not in spec and default_proxy:
            spec["proxy_url"] = default_proxy
        spec.setdefault("timeout", default_timeout)
        spec.setdefault("max_bytes", default_max_bytes)
        valid_specs.append(spec)

    if not valid_specs:
        return {
            "mode": "batch_requests",
            "ok": True,
            "count": 0,
            "results": [],
        }

    def _run_one(idx: int, spec: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        host = str(spec.get("host") or "")
        ip = str(spec.get("ip") or "")
        if limiter is not None:
            limiter.wait(domain=host, ip=ip)

        protocol = str(spec.get("protocol") or "h2").lower()
        if protocol in ("h1", "h2", "doh"):
            res = _run_http_request(spec, protocol=protocol, masker=masker)
        elif protocol in ("h3", "udp"):
            res = _run_udp_or_h3_probe(spec, protocol=protocol, masker=masker)
        elif protocol == "raw_tcp":
            res = _run_raw_tcp_probe(spec, masker=masker)
        else:
            res = _run_http_request(spec, protocol="h2", masker=masker)

        masked_res = masker.mask_value(res)
        if progress_file:
            line = masker.mask_json({"idx": idx, "result": masked_res}) + "\n"
            try:
                with progress_lock:
                    with open(progress_file, "a", encoding="utf-8") as pf:
                        pf.write(line)
                        pf.flush()
            except OSError:
                pass
        return idx, masked_res

    ordered_results: list[dict[str, Any] | None] = [None] * len(valid_specs)
    with ThreadPoolExecutor(max_workers=min(max_workers, len(valid_specs))) as pool:
        futs = [pool.submit(_run_one, i, spec) for i, spec in enumerate(valid_specs)]
        for fut in as_completed(futs):
            idx, res = fut.result()
            ordered_results[idx] = res

    results = [r for r in ordered_results if r is not None]
    return {
        "mode": "batch_requests",
        "ok": True,
        "count": len(results),
        "results": results,
    }


def _extract_ip_from_body(body: str) -> str | None:
    text = (body or "").strip()
    if not text:
        return None

    # 1) Try JSON payloads (e.g. {"ip": "..."} or Yandex internet api)
    try:
        obj = json.loads(text)
        if isinstance(obj, str):
            ip_obj = ipaddress.ip_address(obj.strip())
            return str(ip_obj)
        if isinstance(obj, dict):
            for key in ("ip", "ipv4", "ipv6", "client_ip", "origin"):
                val = obj.get(key)
                if isinstance(val, str):
                    cand = val.split(",")[0].strip()
                    try:
                        return str(ipaddress.ip_address(cand))
                    except ValueError:
                        pass
            data = obj.get("data")
            if isinstance(data, dict):
                for key in ("ip", "ipv4", "ipv6"):
                    val = data.get(key)
                    if isinstance(val, str):
                        try:
                            return str(ipaddress.ip_address(val.strip()))
                        except ValueError:
                            pass
    except (json.JSONDecodeError, ValueError):
        pass

    # 2) Cloudflare trace format: ip=1.2.3.4
    for line in text.splitlines():
        line_s = line.strip()
        if line_s.startswith("ip="):
            cand = line_s[3:].strip()
            try:
                return str(ipaddress.ip_address(cand))
            except ValueError:
                pass

    # 3) Exact single-line IPv4/IPv6
    first_line = text.splitlines()[0].strip()
    try:
        return str(ipaddress.ip_address(first_line))
    except ValueError:
        pass

    # 4) Embedded IPv4 anywhere in short body
    m = _RE_IPV4.search(text)
    if m:
        try:
            return str(ipaddress.ip_address(m.group(0)))
        except ValueError:
            pass
    return None


def _handle_external_ip(job: dict[str, Any], masker: SecretMasker) -> dict[str, Any]:
    urls = [str(u) for u in (job.get("urls") or FOREIGN_IP_ECHO_URLS) if u]
    proxy_url = job.get("proxy_url")
    timeout = float(job.get("timeout") or 8.0)
    ua = str(job.get("user_agent") or USER_AGENTS[0])

    attempts: list[dict[str, Any]] = []
    found_ip: str | None = None
    url_used: str | None = None
    latency_ms: float | None = None
    last_error: str | None = None

    client_kwargs: dict[str, Any] = {
        "timeout": timeout,
        "follow_redirects": True,
        "headers": {"User-Agent": ua},
    }
    if proxy_url:
        client_kwargs["proxy"] = str(proxy_url)

    with httpx.Client(**client_kwargs) as client:
        for url in urls:
            t0 = time.perf_counter()
            try:
                resp = client.get(url)
                elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
                body = resp.text[:_DEFAULT_MAX_BYTES]
                ip_val = _extract_ip_from_body(body) if resp.status_code < 400 else None
                attempts.append(
                    {
                        "url": masker.mask_text(url),
                        "status_code": resp.status_code,
                        "ip": ip_val,
                        "latency_ms": elapsed,
                        "error": None if ip_val else f"no_ip_in_response(status={resp.status_code})",
                    }
                )
                if ip_val:
                    found_ip = ip_val
                    url_used = masker.mask_text(url)
                    latency_ms = elapsed
                    last_error = None
                    break
            except Exception as exc:
                elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
                err_s = masker.mask_text(f"{type(exc).__name__}: {exc}")
                last_error = err_s
                attempts.append(
                    {
                        "url": masker.mask_text(url),
                        "status_code": None,
                        "ip": None,
                        "latency_ms": elapsed,
                        "error": err_s,
                    }
                )

    return {
        "mode": "external_ip",
        "ok": found_ip is not None,
        "ip": found_ip,
        "url_used": url_used,
        "latency_ms": latency_ms,
        "attempts": attempts,
        "error": last_error,
    }


def _normalize_stress_url(item: Any) -> str:
    if isinstance(item, str):
        s = item.strip()
        return s if "://" in s else f"https://{s}/"
    if isinstance(item, dict):
        if item.get("url"):
            return str(item["url"])
        host = str(item.get("host") or item.get("ip") or "")
        port = int(item.get("port") or 443)
        scheme = str(item.get("scheme") or ("http" if port == 80 else "https"))
        path = str(item.get("path") or item.get("url_path") or "/")
        return _build_url(scheme, host, port, path)
    return "https://ya.ru/"


def _classify_load_error(exc: Exception) -> str:
    """Classify a load_stress exception into timeout / connect_refused / reset / dns / other."""
    if isinstance(exc, (httpx.TimeoutException, TimeoutError, socket.timeout)):
        return "timeout"
    msg = f"{type(exc).__name__}: {exc}".lower()
    if any(tok in msg for tok in ("timeout", "timed out", "10060")):
        return "timeout"
    if any(tok in msg for tok in ("refused", "10061", "connectionrefused")):
        return "connect_refused"
    if any(tok in msg for tok in ("getaddrinfo", "nxdomain", "name or service not known", "no such host", "11001", "11004")):
        return "dns"
    if any(tok in msg for tok in ("reset", "10054", "connectionreset", "remoteprotocolerror", "broken pipe", "eof", "closed")):
        return "reset"
    return "other"


def _stress_target_entry(item: Any) -> tuple[str, str]:
    """Return (url, target_type) where target_type is 'ru_direct' or 'foreign_bridge'."""
    url = _normalize_stress_url(item)
    if isinstance(item, dict) and "expected_ru" in item:
        return url, ("ru_direct" if bool(item.get("expected_ru")) else "foreign_bridge")
    host = ""
    if isinstance(item, dict):
        host = str(item.get("host") or "").strip().lower()
    elif isinstance(item, str):
        host = urllib.parse.urlparse(url).hostname or item.strip().lower()
    if host in FIXED_RU_CONTROL_DOMAINS or host.endswith((".ru", ".su", ".xn--p1ai")):
        return url, "ru_direct"
    return url, "foreign_bridge"


def _handle_load_stress(job: dict[str, Any], masker: SecretMasker) -> dict[str, Any]:
    raw_targets = job.get("targets") or list(FIXED_RU_CONTROL_DOMAINS)
    target_entries = [_stress_target_entry(t) for t in raw_targets if t]
    if not target_entries:
        target_entries = [("https://ya.ru/", "ru_direct")]

    concurrency = max(1, int(job.get("concurrency") or 8))
    total_requests = max(1, int(job.get("total_requests") or (concurrency * 2)))
    long_conns = max(0, int(job["long_conns"]) if job.get("long_conns") is not None else 2)
    hold_sec = max(0.0, float(job["hold_sec"]) if job.get("hold_sec") is not None else 2.0)
    reconnects = max(0, int(job["reconnects"]) if job.get("reconnects") is not None else 4)
    timeout = float(job.get("timeout") or 8.0)
    proxy_url = job.get("proxy_url")

    latencies_ms: list[float] = []
    ok_count = 0
    error_count = 0
    timeout_count = 0
    errors_sample: list[str] = []
    completed_ops = 0
    errors_by_kind: dict[str, int] = {
        "timeout": 0,
        "connect_refused": 0,
        "reset": 0,
        "dns": 0,
        "other": 0,
    }
    by_target_type: dict[str, dict[str, Any]] = {
        "ru_direct": {
            "ok": 0,
            "error": 0,
            "timeout": 0,
            "errors_by_kind": {"timeout": 0, "connect_refused": 0, "reset": 0, "dns": 0, "other": 0},
        },
        "foreign_bridge": {
            "ok": 0,
            "error": 0,
            "timeout": 0,
            "errors_by_kind": {"timeout": 0, "connect_refused": 0, "reset": 0, "dns": 0, "other": 0},
        },
    }
    stats_lock = threading.Lock()
    progress_file = job.get("progress_file")

    def _emit_progress(phase: str, *, force: bool = False) -> None:
        if not progress_file:
            return
        with stats_lock:
            if not force and (completed_ops == 0 or completed_ops % 10 != 0):
                return
            payload = {
                "type": "load_progress",
                "latencies_ms": list(latencies_ms),
                "ok_count": ok_count,
                "error_count": error_count,
                "timeout_count": timeout_count,
                "errors_by_kind": dict(errors_by_kind),
                "by_target_type": {
                    k: {
                        "ok": v["ok"],
                        "error": v["error"],
                        "timeout": v["timeout"],
                        "errors_by_kind": dict(v["errors_by_kind"]),
                    }
                    for k, v in by_target_type.items()
                },
                "errors_sample": list(errors_sample),
                "phase": phase,
            }
        line = masker.mask_json(payload) + "\n"
        try:
            with open(progress_file, "a", encoding="utf-8") as pf:
                pf.write(line)
                pf.flush()
        except OSError:
            pass

    def _record_outcome(target_type: str, ok: bool, lat: float, exc: Exception | None) -> None:
        nonlocal ok_count, error_count, timeout_count, completed_ops
        with stats_lock:
            latencies_ms.append(lat)
            bucket = by_target_type.setdefault(
                target_type,
                {
                    "ok": 0,
                    "error": 0,
                    "timeout": 0,
                    "errors_by_kind": {"timeout": 0, "connect_refused": 0, "reset": 0, "dns": 0, "other": 0},
                },
            )
            if ok:
                ok_count += 1
                bucket["ok"] += 1
            elif exc is not None:
                error_count += 1
                bucket["error"] += 1
                kind = _classify_load_error(exc)
                errors_by_kind[kind] = errors_by_kind.get(kind, 0) + 1
                bucket["errors_by_kind"][kind] = bucket["errors_by_kind"].get(kind, 0) + 1
                if kind == "timeout":
                    timeout_count += 1
                    bucket["timeout"] += 1
                if len(errors_sample) < 20:
                    errors_sample.append(masker.mask_text(f"{type(exc).__name__}: {exc}"))
            completed_ops += 1

    def _short_probe(url: str) -> tuple[bool, float, Exception | None]:
        t0 = time.perf_counter()
        try:
            kw: dict[str, Any] = {
                "http2": True,
                "timeout": timeout,
                "follow_redirects": False,
                "headers": {"User-Agent": USER_AGENTS[0]},
            }
            if proxy_url:
                kw["proxy"] = str(proxy_url)
            with httpx.Client(**kw) as client:
                with client.stream("GET", url) as resp:
                    _ = resp.status_code
                    total = 0
                    for chunk in resp.iter_bytes():
                        total += len(chunk)
                        if total >= 16384:
                            break
            return True, round((time.perf_counter() - t0) * 1000.0, 2), None
        except Exception as exc:
            return False, round((time.perf_counter() - t0) * 1000.0, 2), exc

    # 1) Parallel short-lived requests
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        futs = {
            pool.submit(_short_probe, target_entries[i % len(target_entries)][0]): target_entries[
                i % len(target_entries)
            ][1]
            for i in range(total_requests)
        }
        for fut in as_completed(futs):
            t_type = futs[fut]
            ok, lat, exc = fut.result()
            _record_outcome(t_type, ok, lat, exc)
            _emit_progress("parallel_burst")
    _emit_progress("parallel_burst", force=True)

    # 2) Long keep-alive connections held for hold_sec
    if long_conns > 0:
        def _long_conn_worker(url: str) -> list[tuple[bool, float, Exception | None]]:
            outcomes: list[tuple[bool, float, Exception | None]] = []
            kw: dict[str, Any] = {
                "http2": True,
                "timeout": timeout,
                "follow_redirects": False,
                "headers": {"User-Agent": USER_AGENTS[0], "Connection": "keep-alive"},
            }
            if proxy_url:
                kw["proxy"] = str(proxy_url)
            try:
                with httpx.Client(**kw) as client:
                    for step_idx in range(2):
                        t0 = time.perf_counter()
                        try:
                            with client.stream("GET", url) as resp:
                                _ = resp.status_code
                                for chunk in resp.iter_bytes():
                                    if chunk:
                                        break
                            outcomes.append(
                                (True, round((time.perf_counter() - t0) * 1000.0, 2), None)
                            )
                        except Exception as exc:
                            outcomes.append(
                                (False, round((time.perf_counter() - t0) * 1000.0, 2), exc)
                            )
                        if step_idx == 0 and hold_sec > 0:
                            time.sleep(hold_sec)
            except Exception as exc:
                outcomes.append((False, 0.0, exc))
            return outcomes

        with ThreadPoolExecutor(max_workers=long_conns) as pool:
            futs = {
                pool.submit(_long_conn_worker, target_entries[i % len(target_entries)][0]): target_entries[
                    i % len(target_entries)
                ][1]
                for i in range(long_conns)
            }
            for fut in as_completed(futs):
                t_type = futs[fut]
                for ok, lat, exc in fut.result():
                    _record_outcome(t_type, ok, lat, exc)
                    _emit_progress("long_conns")
        _emit_progress("long_conns", force=True)

    # 3) Rapid connect/close reconnect cycles
    if reconnects > 0:
        for i in range(reconnects):
            url, t_type = target_entries[i % len(target_entries)]
            ok, lat, exc = _short_probe(url)
            _record_outcome(t_type, ok, lat, exc)
            _emit_progress("reconnects")
        _emit_progress("reconnects", force=True)

    return {
        "mode": "load_stress",
        "ok": ok_count > 0 and error_count == 0,
        "latencies_ms": latencies_ms,
        "ok_count": ok_count,
        "error_count": error_count,
        "timeout_count": timeout_count,
        "errors_by_kind": errors_by_kind,
        "by_target_type": by_target_type,
        "errors_sample": errors_sample,
    }


def _handle_spawn_download_child(job: dict[str, Any], masker: SecretMasker) -> dict[str, Any]:
    child_exe = str(job.get("child_exe") or "")
    if not child_exe or not Path(child_exe).is_file():
        return {
            "mode": "spawn_download_child",
            "ok": False,
            "child_pid": None,
            "child_path": child_exe,
            "external_ip": None,
            "error": f"Child executable not found: {child_exe}",
        }

    child_job = job.get("child_job")
    if not isinstance(child_job, dict):
        child_job = {
            "mode": "external_ip",
            "urls": job.get("urls") or FOREIGN_IP_ECHO_URLS,
            "proxy_url": job.get("proxy_url"),
            "timeout": float(job.get("timeout") or 10.0),
        }

    timeout = float(job.get("timeout") or 30.0)
    child_pid: int | None = None
    try:
        proc = subprocess.Popen(
            [child_exe, "-m", "stress.worker_entry"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        child_pid = proc.pid
        stdout_text, stderr_text = proc.communicate(
            input=json.dumps(child_job, ensure_ascii=False),
            timeout=timeout,
        )
        if proc.returncode != 0:
            err_msg = masker.mask_text(
                (stderr_text or stdout_text or f"exit code {proc.returncode}").strip()
            )
            return {
                "mode": "spawn_download_child",
                "ok": False,
                "child_pid": child_pid,
                "child_path": child_exe,
                "external_ip": None,
                "error": err_msg,
            }
        parsed = json.loads(stdout_text)
        return {
            "mode": "spawn_download_child",
            "ok": bool(parsed.get("ok", False)),
            "child_pid": child_pid,
            "child_path": child_exe,
            "external_ip": parsed.get("ip"),
            "child_result": parsed,
            "error": parsed.get("error"),
        }
    except subprocess.TimeoutExpired:
        try:
            proc.kill()  # type: ignore[possibly-undefined]
        except Exception:
            pass
        return {
            "mode": "spawn_download_child",
            "ok": False,
            "child_pid": child_pid,
            "child_path": child_exe,
            "external_ip": None,
            "error": f"Child timed out after {timeout}s",
        }
    except Exception as exc:
        return {
            "mode": "spawn_download_child",
            "ok": False,
            "child_pid": child_pid,
            "child_path": child_exe,
            "external_ip": None,
            "error": masker.mask_text(f"{type(exc).__name__}: {exc}"),
        }


def execute_job(job: dict[str, Any], masker: SecretMasker | None = None) -> dict[str, Any]:
    """Execute one worker job dict and return a masked JSON-serializable result dict."""
    m = masker or SecretMasker()
    for sec in job.get("secrets") or []:
        if isinstance(sec, str):
            m.register_secret(sec)
    proxy_url = job.get("proxy_url")
    if isinstance(proxy_url, str) and "@" in proxy_url:
        m.register_secret(proxy_url)

    mode = str(job.get("mode") or "")
    if mode == "batch_requests":
        res = _handle_batch_requests(job, m)
    elif mode == "external_ip":
        res = _handle_external_ip(job, m)
    elif mode == "load_stress":
        res = _handle_load_stress(job, m)
    elif mode == "spawn_download_child":
        res = _handle_spawn_download_child(job, m)
    else:
        res = {"mode": mode, "ok": False, "error": f"Unsupported worker mode: {mode!r}"}

    return m.mask_value(res)


def main() -> int:
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    masker = SecretMasker()
    raw_input = sys.stdin.read()
    try:
        job = json.loads(raw_input) if raw_input.strip() else {}
        if not isinstance(job, dict):
            raise ValueError("Worker job input must be a JSON object")
        result = execute_job(job, masker=masker)
        sys.stdout.write(masker.mask_json(result) + "\n")
        sys.stdout.flush()
        return 0
    except Exception as exc:
        err_payload = {
            "ok": False,
            "error": masker.mask_text(f"{type(exc).__name__}: {exc}"),
        }
        sys.stdout.write(masker.mask_json(err_payload) + "\n")
        sys.stdout.flush()
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
