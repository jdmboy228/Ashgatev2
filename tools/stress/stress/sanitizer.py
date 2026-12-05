from __future__ import annotations

import ipaddress
import json
import re
import threading
from typing import Any

REDACTED = "[REDACTED]"
REDACTED_PROXY_LINK = "[REDACTED_PROXY_LINK]"
REDACTED_UUID = "[REDACTED_UUID]"
REDACTED_SUB_URL = "[REDACTED_SUB_URL]"

_MAX_DEPTH = 32

_RE_PROXY_LINK = re.compile(
    r"(?i)\b(?:vless|vmess|trojan|ssr|ss|hysteria2|hy2|tuic)://[^\s\"'<>()\[\]{},;]+"
)
_RE_CRED_URL = re.compile(
    r"(?i)\b(?:socks5h?|https?)://[^\s/@\"'<>]+:[^\s/@\"'<>]+@[^\s\"'<>()\[\]{},;]+"
)
_RE_SUB_URL = re.compile(
    r"(?i)\bhttps?://[^\s\"'<>\\]+/(?:sub|subscription)(?:/[^\s\"'<>\\]*)?(?:\?[^\s\"'<>\\]*)?"
)
_RE_UUID = re.compile(
    r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"
)
_RE_DPAPI = re.compile(r"(?i)\bdpapi:[a-z0-9+/=_\-]{8,}")

_RE_HEADER_TOKEN = re.compile(r"(?i)(x-ashgate-token\s*:\s*)[^\s\"',;]+")
_RE_HEADER_AUTH = re.compile(
    r"(?i)(authorization\s*:\s*)(?:(?:bearer|basic|digest|negotiate)\s+)?[^\s,;]+"
)
_RE_HEADER_COOKIE = re.compile(r"(?i)((?:set-)?cookie\s*:\s*)[^\r\n\"'<]+")

_KV_KEYS = (
    r"password|passwd|pwd|local[_-]?pass|local[_-]?auth[_-]?pass|pub[_-]?pass|"
    r"pass|token|x[_-]?ashgate[_-]?token|access[_-]?token|refresh[_-]?token|"
    r"api[_-]?key|secret|private[_-]?key|sealed|pbk|sid|spx|pcs|"
    r"public[_-]?key|short[_-]?id|spider[_-]?x|link|uuid|"
    r"local[_-]?user|local[_-]?auth[_-]?user|pub[_-]?user|username|credentials|credential"
)
_RE_KV_DOUBLE = re.compile(
    rf'(?i)(["\']?(?:{_KV_KEYS})["\']?\s*[:=]\s*)"([^"]*)"'
)
_RE_KV_SINGLE = re.compile(
    rf"(?i)(['\"]?(?:{_KV_KEYS})['\"]?\s*[:=]\s*)'([^']*)'"
)
_RE_KV_PLAIN = re.compile(
    rf"(?i)\b({ _KV_KEYS })(\s*[:=]\s*)((?:dpapi:)?\[REDACTED(?:_[A-Z_]+)?\]|[^\s,;&}}\]\"']+)"
)

_RE_QUERY_PARAM = re.compile(
    r"(?i)([?&](?:pbk|sid|spx|pcs|t|token|password|passwd|pwd|pass|key|secret|auth|uuid)=)[^&\s\"'<>]+"
)

_SENSITIVE_KEY_NAMES = frozenset(
    {
        "password",
        "pass",
        "passwd",
        "pwd",
        "localpass",
        "localauthpass",
        "pubpass",
        "secret",
        "token",
        "apikey",
        "accesstoken",
        "refreshtoken",
        "authorization",
        "cookie",
        "setcookie",
        "xashgatetoken",
        "uuid",
        "pbk",
        "publickey",
        "privatekey",
        "sid",
        "shortid",
        "spx",
        "spiderx",
        "sealed",
        "link",
        "suburl",
        "subscriptionurl",
        "pcs",
        "pinnedpeercertsha256",
        "pinnedsha256",
        "credential",
        "credentials",
        "auth",
        "key",
        "username",
        "user",
        "localuser",
        "localauthuser",
        "pubuser",
    }
)

_ADDRESS_KEY_NAMES = frozenset(
    {
        "server",
        "serveraddr",
        "proxyaddr",
        "proxyaddress",
        "remoteserver",
        "upstreamaddr",
        "endpoint",
        "address",
    }
)


def _normalize_key(key: str) -> str:
    return "".join(ch.lower() for ch in key if ch not in ("_", "-", " "))


def _is_sensitive_key(norm: str) -> bool:
    if not norm:
        return False
    if norm in _SENSITIVE_KEY_NAMES:
        return True
    if norm.endswith(("password", "passwd", "token", "secret")):
        return True
    if norm.endswith("pass") and not norm.endswith("bypass"):
        return True
    if norm.endswith(
        ("apikey", "publickey", "privatekey", "secretkey", "accesskey", "masterkey")
    ):
        return True
    if norm.endswith("auth") and not norm.endswith("oauth"):
        return True
    return False


def split_host_port(addr: str) -> tuple[str, str]:
    """Split 'host:port' or '[v6]:port' loosely into (host, port)."""
    s = addr.strip()
    if not s:
        return "", ""
    if s.startswith("["):
        end = s.find("]")
        if end != -1:
            host = s[1:end]
            rest = s[end + 1 :]
            if rest.startswith(":") and rest[1:].isdigit():
                return host, rest[1:]
            return host, ""
    if s.count(":") == 1:
        host, port = s.split(":", 1)
        if port.isdigit():
            return host, port
    return s, ""


def _ipv6_hextets(ip_obj: ipaddress.IPv6Address) -> list[str]:
    exploded = ip_obj.exploded.split(":")
    return [format(int(part, 16), "x") for part in exploded]


def mask_ip_partial(ip_or_host: str, *, force_mask_private: bool = False) -> str:
    """Mask an IP or hostname partially while preserving optional :port.

    - IPv4 `a.b.c.d` -> `a.b.*.*`
    - IPv6 -> `x:y::*` (first 2 hextets)
    - Hostname -> first label masked (`x***` or `***` if empty/non-ASCII-start), remaining labels preserved
    - Loopback / private addresses remain readable unless `force_mask_private=True`.
    """
    raw = (ip_or_host or "").strip()
    if not raw:
        return raw

    has_brackets = raw.startswith("[")
    host, port = split_host_port(raw)
    clean_host = host.strip("[]").strip()
    if not clean_host:
        return raw

    if "*" in clean_host:
        return raw

    try:
        ip_obj = ipaddress.ip_address(clean_host)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        if not force_mask_private and (
            ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_unspecified
        ):
            return raw
        if isinstance(ip_obj, ipaddress.IPv4Address):
            octets = str(ip_obj).split(".")
            masked_host = f"{octets[0]}.{octets[1]}.*.*"
        else:
            hextets = _ipv6_hextets(ip_obj)
            masked_host = f"{hextets[0]}:{hextets[1]}::*"
            if has_brackets or port:
                masked_host = f"[{masked_host}]"
        return f"{masked_host}:{port}" if port else masked_host

    if not force_mask_private and clean_host.lower() == "localhost":
        return raw

    labels = clean_host.split(".")
    if len(labels) == 1:
        masked_host = "***" if len(labels[0]) <= 1 else f"{labels[0][0]}***"
    else:
        first = labels[0]
        masked_first = "***" if not first else f"{first[0]}***"
        masked_host = f"{masked_first}." + ".".join(labels[1:])
    return f"{masked_host}:{port}" if port else masked_host


class SecretMasker:
    """Thread-safe secret & bridge-IP masker aligned with Ashgate's logging/sanitize.go."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._secrets: set[str] = set()
        self._bridge_hosts: dict[str, str] = {}  # raw_host -> masked_host

    def register_secret(self, value: str | None) -> None:
        if not isinstance(value, str):
            return
        trimmed = value.strip()
        if len(trimmed) < 4:
            return
        with self._lock:
            self._secrets.add(trimmed)

    def clear_secrets(self) -> None:
        with self._lock:
            self._secrets.clear()

    def register_bridge_ip(self, ip_or_host: str | None) -> str:
        """Store raw bridge IP/host in memory only and return its masked representation."""
        if not isinstance(ip_or_host, str):
            return ""
        raw = ip_or_host.strip()
        if not raw:
            return ""
        host, _ = split_host_port(raw)
        clean_host = host.strip("[]").strip()
        if not clean_host or clean_host.lower() in ("localhost", "127.0.0.1", "::1"):
            return raw
        masked_host = mask_ip_partial(clean_host, force_mask_private=True)
        # Strip brackets for bare-host mapping; mask_text preserves brackets/ports
        bare_masked = masked_host.strip("[]")
        with self._lock:
            self._bridge_hosts[clean_host] = bare_masked
            # If it's an IPv6 address, also register canonical exploded/compressed forms
            try:
                ip_obj = ipaddress.ip_address(clean_host)
                self._bridge_hosts[str(ip_obj)] = bare_masked
                if isinstance(ip_obj, ipaddress.IPv6Address):
                    self._bridge_hosts[ip_obj.compressed] = bare_masked
                    self._bridge_hosts[ip_obj.exploded] = bare_masked
            except ValueError:
                pass
        return mask_ip_partial(raw, force_mask_private=True)

    def get_bridge_hosts(self) -> set[str]:
        with self._lock:
            return set(self._bridge_hosts.keys())

    def register_from_config(self, cfg: dict[str, Any] | None) -> None:
        if not isinstance(cfg, dict):
            return
        proxies = cfg.get("proxies")
        if isinstance(proxies, list):
            for p in proxies:
                if not isinstance(p, dict):
                    continue
                addr = p.get("address")
                if isinstance(addr, str) and addr.strip():
                    self.register_bridge_ip(addr)
                for key in (
                    "username",
                    "password",
                    "link",
                    "localUser",
                    "localPass",
                    "localAuthUser",
                    "localAuthPass",
                ):
                    self.register_secret(p.get(key))
                vless = p.get("vless")
                if isinstance(vless, dict):
                    for vk in (
                        "uuid",
                        "pbk",
                        "sid",
                        "spx",
                        "pcs",
                        "publicKey",
                        "shortId",
                        "spiderX",
                        "pinnedPeerCertSha256",
                    ):
                        self.register_secret(vless.get(vk))
                sub = p.get("subscription")
                if isinstance(sub, dict):
                    self.register_secret(sub.get("sealed"))
                    sub_host = sub.get("host")
                    if isinstance(sub_host, str) and sub_host.strip():
                        self.register_bridge_ip(sub_host)

    def register_from_state(self, state: dict[str, Any] | None) -> None:
        if not isinstance(state, dict):
            return
        self.register_secret(state.get("token"))
        cfg = state.get("config")
        if isinstance(cfg, dict):
            self.register_from_config(cfg)
        bridges = state.get("bridges")
        if isinstance(bridges, dict):
            for b in bridges.values():
                if not isinstance(b, dict):
                    continue
                for bk in ("user", "pass", "pubUser", "pubPass"):
                    self.register_secret(b.get(bk))
                srv = b.get("server")
                if isinstance(srv, str) and srv.strip():
                    self.register_bridge_ip(srv)
        subs = state.get("subs")
        if isinstance(subs, dict):
            for s in subs.values():
                if not isinstance(s, dict):
                    continue
                for sk in ("url", "link"):
                    self.register_secret(s.get(sk))

    def _mask_registered_bridge_hosts(self, text: str) -> str:
        with self._lock:
            items = sorted(self._bridge_hosts.items(), key=lambda kv: len(kv[0]), reverse=True)
        for raw_host, masked_host in items:
            if raw_host not in text:
                continue
            # Match bare host or host inside [host], avoiding substring corruption of larger IPs/domains
            escaped = re.escape(raw_host)
            pattern = re.compile(rf"(?<![A-Za-z0-9.\-]){escaped}(?![A-Za-z0-9.\-])")
            text = pattern.sub(masked_host, text)
        return text

    def _mask_registered_secrets(self, text: str) -> str:
        with self._lock:
            secrets = sorted(self._secrets, key=len, reverse=True)
        for sec in secrets:
            if sec in text:
                text = text.replace(sec, REDACTED)
        return text

    def mask_text(self, text: str) -> str:
        if not text:
            return text
        # 1) Registered bridge IPs -> a.b.*.* / x:y::* / masked host (preserving :port)
        s = self._mask_registered_bridge_hosts(text)
        # 2) Registered runtime secrets -> [REDACTED]
        s = self._mask_registered_secrets(s)
        # 3) Proxy share links and credentialed URLs -> [REDACTED_PROXY_LINK]
        s = _RE_PROXY_LINK.sub(REDACTED_PROXY_LINK, s)
        s = _RE_CRED_URL.sub(REDACTED_PROXY_LINK, s)
        s = _RE_SUB_URL.sub(lambda m: m.group(0).split("/sub")[0] + "/" + REDACTED_SUB_URL, s)
        # 4) UUIDs -> [REDACTED_UUID]
        s = _RE_UUID.sub(REDACTED_UUID, s)
        # 5) HTTP headers -> <header>: [REDACTED]
        s = _RE_HEADER_TOKEN.sub(rf"\1{REDACTED}", s)
        s = _RE_HEADER_AUTH.sub(rf"\1{REDACTED}", s)
        s = _RE_HEADER_COOKIE.sub(rf"\1{REDACTED}", s)
        # 5b) DPAPI blobs
        s = _RE_DPAPI.sub(f"dpapi:{REDACTED}", s)
        # 6) JSON / key=value sensitive patterns (keep empty "" empty)
        s = _RE_KV_DOUBLE.sub(
            lambda m: m.group(1) + ('""' if m.group(2) == "" else f'"{REDACTED}"'),
            s,
        )
        s = _RE_KV_SINGLE.sub(
            lambda m: m.group(1) + ("''" if m.group(2) == "" else f"'{REDACTED}'"),
            s,
        )
        s = _RE_KV_PLAIN.sub(
            lambda m: m.group(0)
            if (
                m.group(3) in ('""', "''", "null", "None", "true", "false")
                or m.group(3).startswith("[REDACTED")
            )
            else f"{m.group(1)}{m.group(2)}{REDACTED}",
            s,
        )
        # 7) Query params -> [REDACTED]
        s = _RE_QUERY_PARAM.sub(rf"\1{REDACTED}", s)
        return s

    def _is_known_bridge_value(self, s: str) -> bool:
        host, _ = split_host_port(s)
        clean = host.strip("[]").strip()
        with self._lock:
            return clean in self._bridge_hosts

    def mask_value(self, obj: Any, *, _key: str = "", _depth: int = 0) -> Any:
        if obj is None:
            return None
        if _depth > _MAX_DEPTH:
            return REDACTED

        norm = _normalize_key(_key)
        if norm and _is_sensitive_key(norm):
            if isinstance(obj, str) and obj == "":
                return ""
            return REDACTED

        if norm and norm in _ADDRESS_KEY_NAMES and isinstance(obj, str):
            if "://" in obj:
                return self.mask_text(obj)
            return mask_ip_partial(obj, force_mask_private=self._is_known_bridge_value(obj))

        if isinstance(obj, str):
            return self.mask_text(obj)
        if isinstance(obj, dict):
            return {
                k: self.mask_value(v, _key=str(k), _depth=_depth + 1)
                for k, v in obj.items()
            }
        if isinstance(obj, list):
            return [
                self.mask_value(item, _key=_key, _depth=_depth + 1)
                for item in obj
            ]
        if isinstance(obj, tuple):
            return [
                self.mask_value(item, _key=_key, _depth=_depth + 1)
                for item in obj
            ]
        return obj

    def mask_json(self, obj: Any, **dumps_kwargs: Any) -> str:
        masked = self.mask_value(obj)
        dumps_kwargs.setdefault("ensure_ascii", False)
        return self.mask_text(json.dumps(masked, **dumps_kwargs))


default_masker = SecretMasker()


def mask_text(text: str) -> str:
    return default_masker.mask_text(text)


def mask_value(obj: Any) -> Any:
    return default_masker.mask_value(obj)


def mask_json(obj: Any, **dumps_kwargs: Any) -> str:
    return default_masker.mask_json(obj, **dumps_kwargs)


__all__ = [
    "REDACTED",
    "REDACTED_PROXY_LINK",
    "REDACTED_SUB_URL",
    "REDACTED_UUID",
    "SecretMasker",
    "default_masker",
    "mask_ip_partial",
    "mask_json",
    "mask_text",
    "mask_value",
    "split_host_port",
]
