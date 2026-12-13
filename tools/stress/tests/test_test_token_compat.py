"""Regression tests for Ashgate 0.9.24–0.9.28 scoped test-token compatibility.

Uses a synthetic in-process fake Ashgate HTTP server that faithfully mirrors
ashgate-src/internal/gui/server.go:
- testTokenAllowed endpoint allow-list
- maskProxySecrets & bridge PubPass masking ("••••••••", empty subscription.sealed)
- keepSubs, restoreMaskedSecrets, ApplyDefaults
- testTokenWeakensProtection (including killSwitch, RU protection, DNS,
  DirectDomains, RUBypassExclude, AllowLocalTests, and byte-exact Proxies /
  vless.extra json.RawMessage comparison before Validate)
- config.save.end ERROR jsonl logging on 403 forbidden
"""

from __future__ import annotations

import copy
import json
import random
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

STRESS_ROOT = Path(__file__).resolve().parents[1]
if str(STRESS_ROOT) not in sys.path:
    sys.path.insert(0, str(STRESS_ROOT))

from stress.api_client import (  # noqa: E402
    APIError,
    MASKED_SECRET,
    AshgateAPIClient,
    _extract_json_member_raw,
)
from stress.config_backup import (  # noqa: E402
    ConfigForbiddenError,
    ConfigGuard,
    PublishedPortUnavailableError,
)
from stress.leak_detector import LeakDetector  # noqa: E402
from stress.logs_watcher import LogWatcher  # noqa: E402
from stress.models import Capabilities, Status, utc_now_iso  # noqa: E402
from stress.rubypass_local import RuBypassLocal  # noqa: E402
from stress.sanitizer import SecretMasker  # noqa: E402
from stress.scenarios.base import RunContext  # noqa: E402
from stress.scenarios.child_inherit import ChildInheritScenario  # noqa: E402
from stress.scenarios.preflight import PreflightScenario  # noqa: E402
from stress.scenarios.published_proxy import PublishedProxyScenario  # noqa: E402
from stress.scenarios.ru_classify import RuClassifyScenario  # noqa: E402
from stress.state_store import StateStore  # noqa: E402
from stress.target_discovery import TargetDiscovery  # noqa: E402


def _go_rule_key(proc: str) -> str:
    return str(proc or "").strip().strip('"').lower()


def _extract_proxies_extra_raw(raw_body: str) -> list[str | None]:
    """Extract raw JSON bytes for each proxy's vless.extra, matching Go's json.RawMessage."""
    proxies_raw = _extract_json_member_raw(raw_body, ("config", "proxies"))
    if proxies_raw is None:
        return []
    s = proxies_raw.strip()
    if not s.startswith("["):
        return []
    decoder = json.JSONDecoder()
    pos = 1
    n = len(s)
    out: list[str | None] = []
    while pos < n:
        while pos < n and s[pos] in " \t\r\n":
            pos += 1
        if pos >= n or s[pos] == "]":
            break
        val_start = pos
        _, val_end = decoder.raw_decode(s, val_start)
        elem_raw = s[val_start:val_end]
        out.append(_extract_json_member_raw(elem_raw, ("vless", "extra")))
        pos = val_end
        while pos < n and s[pos] in " \t\r\n":
            pos += 1
        if pos < n and s[pos] == ",":
            pos += 1
    return out


def _effective_rules(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    """Mirror config.Config.EffectiveRules()."""
    groups = {
        str(g.get("name") or ""): g
        for g in (cfg.get("groups") or [])
        if isinstance(g, dict)
    }
    global_ks = bool(cfg.get("killSwitch", False))
    out: list[dict[str, Any]] = []
    for raw_r in cfg.get("rules") or []:
        if not isinstance(raw_r, dict):
            continue
        r = copy.deepcopy(raw_r)
        grp_name = str(r.get("group") or "")
        if grp_name and grp_name in groups:
            g = groups[grp_name]
            r_en = True if r.get("enabled") is None else bool(r.get("enabled"))
            g_en = True if g.get("enabled") is None else bool(g.get("enabled"))
            r["enabled"] = r_en and g_en
            r["action"] = g.get("action") or ""
            r["proxy"] = g.get("proxy") or ""
        ks = global_ks if r.get("killSwitch") is None else bool(r.get("killSwitch"))
        r["killSwitch"] = ks
        out.append(r)
    return out


def _ru_protection_enabled(cfg: dict[str, Any]) -> bool:
    v = cfg.get("ruProtection")
    return True if v is None else bool(v)


def _ru_protect_published_enabled(cfg: dict[str, Any]) -> bool:
    if not _ru_protection_enabled(cfg):
        return False
    v = cfg.get("ruProtectPublished")
    return True if v is None else bool(v)


def _dns_system_tunnel(cfg: dict[str, Any]) -> bool:
    dns = cfg.get("dns") if isinstance(cfg.get("dns"), dict) else {}
    return str(dns.get("systemResolver") or "") != "direct"


def _apply_defaults(cfg: dict[str, Any]) -> dict[str, Any]:
    """Mirror config.Config.ApplyDefaults()."""
    cp = copy.deepcopy(cfg)
    if not cp.get("version"):
        cp["version"] = 1
    relay = cp.setdefault("relay", {})
    relay.setdefault("tcp4", "127.0.0.1:34010")
    relay.setdefault("tcp6", "[::1]:34010")
    dns = cp.setdefault("dns", {})
    if not dns.get("mode"):
        dns["mode"] = "proxy"
    if dns["mode"] == "proxy" and not dns.get("servers"):
        dns["servers"] = ["1.1.1.1:53", "8.8.8.8:53"]
    if not cp.get("udpUnsupported"):
        cp["udpUnsupported"] = "block"
    log_cfg = cp.setdefault("log", {})
    if not log_cfg.get("level"):
        log_cfg["level"] = "info"
    if cp.get("proxies") is None:
        cp["proxies"] = []
    if cp.get("rules") is None:
        cp["rules"] = []
    if cp.get("directDomains") is None:
        cp["directDomains"] = ["ru", "рф", "su"]
    if not cp.get("revision") or int(cp.get("revision") or 0) < 1:
        cp["revision"] = 1
    for r in cp["rules"]:
        if isinstance(r, dict) and r.get("enabled") is None:
            r["enabled"] = True
    return cp


def _normalize_proxy_for_deepequal(proxy: dict[str, Any], raw_extra: str | None) -> dict[str, Any]:
    """Build a canonical dict mirroring Go struct fields (including byte-exact vless.extra)."""
    out = {
        "name": str(proxy.get("name") or ""),
        "type": str(proxy.get("type") or ""),
        "address": str(proxy.get("address") or ""),
        "username": str(proxy.get("username") or ""),
        "password": str(proxy.get("password") or ""),
        "link": str(proxy.get("link") or ""),
        "socksPort": int(proxy.get("socksPort") or 0),
        "localUser": str(proxy.get("localUser") or ""),
        "localPass": str(proxy.get("localPass") or ""),
        "subscription": None,
        "vless": None,
    }
    sub = proxy.get("subscription")
    if isinstance(sub, dict):
        out["subscription"] = {
            "sealed": str(sub.get("sealed") or ""),
            "count": int(sub.get("count") or 0),
            "host": str(sub.get("host") or ""),
            "updatedAt": str(sub.get("updatedAt") or ""),
            "checkedAt": str(sub.get("checkedAt") or ""),
            "error": str(sub.get("error") or ""),
        }
    vless = proxy.get("vless")
    if isinstance(vless, dict):
        out["vless"] = {
            "uuid": str(vless.get("uuid") or ""),
            "encryption": str(vless.get("encryption") or ""),
            "flow": str(vless.get("flow") or ""),
            "network": str(vless.get("network") or ""),
            "security": str(vless.get("security") or ""),
            "sni": str(vless.get("sni") or ""),
            "fp": str(vless.get("fp") or ""),
            "pbk": str(vless.get("pbk") or ""),
            "sid": str(vless.get("sid") or ""),
            "spx": str(vless.get("spx") or ""),
            "path": str(vless.get("path") or ""),
            "host": str(vless.get("host") or ""),
            "serviceName": str(vless.get("serviceName") or ""),
            "mode": str(vless.get("mode") or ""),
            "authority": str(vless.get("authority") or ""),
            "alpn": str(vless.get("alpn") or ""),
            "headerType": str(vless.get("headerType") or ""),
            "allowInsecure": bool(vless.get("allowInsecure", False)),
            "pcs": str(vless.get("pcs") or ""),
            # Byte-exact json.RawMessage comparison (mirrors reflect.DeepEqual on []byte)
            "extra_bytes": raw_extra.encode("utf-8") if raw_extra is not None else b"",
        }
    return out


def _test_token_allowed(method: str, path: str) -> bool:
    """Mirror server.go testTokenAllowed."""
    if path in (
        "/api/state",
        "/api/ru/classify",
        "/api/diagnostics/compat",
        "/api/direct",
        "/api/events",
    ):
        return method == "GET"
    if path in ("/api/start", "/api/config", "/api/events/view"):
        return method == "POST"
    return False


def _make_synthetic_config(
    *,
    socks_port: int = 0,
    local_user: str = "",
    local_pass: str = "",
    kill_switch: bool = True,
) -> tuple[dict[str, Any], dict[str, str]]:
    """Build a purely synthetic Ashgate 0.9.28 config + Go-normalized raw vless.extra map."""
    # Go's json.Marshal(clean) in sanitizeExtra produces compact JSON with sorted keys
    # and HTML-escaped '&' -> '\u0026'.
    raw_extra = (
        r'{"headers":{"X-Synthetic":"alpha\u0026beta"},'
        r'"xPaddingBytes":"100-1000",'
        r'"xmux":{"cMaxReuseTimes":0,"hKeepAlivePeriod":0,'
        r'"hMaxRequestTimes":"600-900","hMaxReusableSecs":"1800-3000",'
        r'"maxConcurrency":"16-32","maxConnections":0}}'
    )
    cfg: dict[str, Any] = {
        "version": 1,
        "revision": 1,
        "relay": {"tcp4": "127.0.0.1:34010", "tcp6": "[::1]:34010"},
        "dns": {
            "mode": "proxy",
            "servers": ["1.1.1.1:53", "8.8.8.8:53"],
            "systemResolver": "tunnel",
            "systemResolverProxy": "vless-xhttp-synth",
        },
        "bypassPrivate": True,
        "udpUnsupported": "block",
        "killSwitch": kill_switch,
        "allowLocalTests": True,
        "log": {"level": "info"},
        "ui": {"theme": "dark"},
        "directDomains": ["ru", "рф", "su", "yandex.ru", "ya.ru"],
        "ruProtection": True,
        "ruProtectPublished": True,
        "ruBypassExclude": ["excluded.example.test"],
        "proxies": [
            {
                "name": "vless-xhttp-synth",
                "type": "vless",
                "address": "203.0.113.10:443",
                "link": "vless://00000000-0000-4000-8000-000000000001@203.0.113.10:443?type=xhttp&security=reality",
                "socksPort": socks_port,
                "localUser": local_user,
                "localPass": local_pass,
                "vless": {
                    "uuid": "00000000-0000-4000-8000-000000000001",
                    "encryption": "none",
                    "network": "xhttp",
                    "security": "reality",
                    "sni": "cdn.example.test",
                    "fp": "firefox",
                    "pbk": "SYNTHETIC_PUBLIC_KEY_00000000000000000000001",
                    "sid": "a1b2c3d4",
                    "spx": "/",
                    "path": "/xhttp-synth",
                    "mode": "auto",
                    "extra": json.loads(raw_extra),
                },
            },
            {
                "name": "sub-3xui-synth",
                "type": "vless",
                "address": "",
                "subscription": {
                    "sealed": "dpapi:SYNTHETIC_SEALED_SUB_PAYLOAD_1234567890",
                    "count": 2,
                    "host": "sub.example.test",
                    "updatedAt": "2026-12-01T10:00:00Z",
                    "checkedAt": "2026-12-01T12:00:00Z",
                },
            },
            {
                "name": "socks5-synth",
                "type": "socks5",
                "address": "198.51.100.20:1080",
                "username": "synth-user",
                "password": "synth-socks-password-9999",
            },
            {
                "name": "vless-reality-tcp-synth",
                "type": "vless",
                "address": "203.0.113.11:443",
                "link": (
                    "vless://00000000-0000-4000-8000-000000000002@203.0.113.11:443"
                    "?encryption=none&flow=xtls-rprx-vision&security=reality&type=tcp"
                    "&sni=edge.example.test&fp=chrome&pbk=SYNTHETIC_PUBLIC_KEY_TCP_000000000000002"
                    "&sid=cafe0002&spx=%2F#vless-reality-tcp-synth"
                ),
                "socksPort": socks_port,
                "localUser": local_user,
                "localPass": local_pass,
                "vless": {
                    "uuid": "00000000-0000-4000-8000-000000000002",
                    "encryption": "none",
                    "flow": "xtls-rprx-vision",
                    "network": "tcp",
                    "security": "reality",
                    "sni": "edge.example.test",
                    "fp": "chrome",
                    "pbk": "SYNTHETIC_PUBLIC_KEY_TCP_000000000000000002",
                    "sid": "cafe0002",
                    "spx": "/",
                },
            },
        ],
        "rules": [
            {
                "enabled": True,
                "process": "protected-browser.exe",
                "action": "proxy",
                "proxy": "vless-xhttp-synth",
                "children": True,
            }
        ],
    }
    return cfg, {"vless-xhttp-synth": raw_extra}


class _FakeAshgate0928Server:
    """In-process HTTP server mirroring Ashgate 0.9.28 test-token semantics."""

    def __init__(
        self,
        *,
        cfg: dict[str, Any],
        extra_raw_by_proxy: dict[str, str],
        bridges: dict[str, dict[str, Any]] | None = None,
        jsonl_path: Path | None = None,
        ui_token: str = "ui-token-synthetic-0001",
        test_token: str = "test-token-synthetic-0002",
        force_config_403: bool = False,
        reject_writes_after: int | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self.cfg = _apply_defaults(cfg)
        self.extra_raw_by_proxy = dict(extra_raw_by_proxy)
        self.bridges = copy.deepcopy(bridges or {})
        self.jsonl_path = jsonl_path
        self.ui_token = ui_token
        self.test_token = test_token
        self.force_config_403 = force_config_403
        self.reject_writes_after = reject_writes_after
        self.post_config_calls = 0
        self.forbidden_calls = 0
        self.rollback_probe_403_calls = 0
        self.rubypass = RuBypassLocal()
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.base_url = ""

    def _append_jsonl(self, rec: dict[str, Any]) -> None:
        if self.jsonl_path is None:
            return
        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        with self.jsonl_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n")

    def _mask_config(self, cfg: dict[str, Any]) -> dict[str, Any]:
        cp = copy.deepcopy(cfg)
        for p in cp.get("proxies") or []:
            if not isinstance(p, dict):
                continue
            for key in ("password", "localPass", "link"):
                if p.get(key):
                    p[key] = MASKED_SECRET
            vless = p.get("vless")
            if isinstance(vless, dict):
                for vk in ("uuid", "pbk", "sid"):
                    if vless.get(vk):
                        vless[vk] = MASKED_SECRET
            sub = p.get("subscription")
            if isinstance(sub, dict):
                sub["sealed"] = ""
        return cp

    def _mask_bridges(self) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for name, st in self.bridges.items():
            cp = copy.deepcopy(st)
            if cp.get("pass"):
                cp["pass"] = MASKED_SECRET
            out[name] = cp
        return out

    def _serialize_state_go_style(self) -> bytes:
        masked_cfg = self._mask_config(self.cfg)
        # Render proxies preserving raw vless.extra bytes (like Go's json.RawMessage)
        proxy_chunks: list[str] = []
        for p in masked_cfg.get("proxies") or []:
            pname = str(p.get("name") or "")
            raw_extra = self.extra_raw_by_proxy.get(pname)
            if isinstance(p.get("vless"), dict) and raw_extra is not None:
                p_copy = copy.deepcopy(p)
                vless_copy = p_copy["vless"]
                vless_items: list[str] = []
                for vk, vv in vless_copy.items():
                    if vk == "extra":
                        vless_items.append(f'"extra":{raw_extra}')
                    else:
                        vless_items.append(
                            f"{json.dumps(vk, ensure_ascii=False)}:"
                            f"{json.dumps(vv, ensure_ascii=False, separators=(',', ':'))}"
                        )
                vless_raw = "{" + ",".join(vless_items) + "}"
                p_items: list[str] = []
                for pk, pv in p_copy.items():
                    if pk == "vless":
                        p_items.append(f'"vless":{vless_raw}')
                    else:
                        p_items.append(
                            f"{json.dumps(pk, ensure_ascii=False)}:"
                            f"{json.dumps(pv, ensure_ascii=False, separators=(',', ':'))}"
                        )
                proxy_chunks.append("{" + ",".join(p_items) + "}")
            else:
                proxy_chunks.append(json.dumps(p, ensure_ascii=False, separators=(",", ":")))
        proxies_raw = "[" + ",".join(proxy_chunks) + "]"

        cfg_items: list[str] = []
        for ck, cv in masked_cfg.items():
            if ck == "proxies":
                cfg_items.append(f'"proxies":{proxies_raw}')
            else:
                cfg_items.append(
                    f"{json.dumps(ck, ensure_ascii=False)}:"
                    f"{json.dumps(cv, ensure_ascii=False, separators=(',', ':'))}"
                )
        cfg_raw = "{" + ",".join(cfg_items) + "}"

        state_prefix = {
            "version": "0.9.28",
            "build": {"commit": "synth0928"},
            "running": True,
            "admin": True,
            "driver": True,
            "ruStats": {"ruViaProxy": 0, "protectedCount": 0},
            "bridges": self._mask_bridges(),
            "killSwitch": {"on": bool(self.cfg.get("killSwitch")), "blocked": []},
            "logDir": str(self.jsonl_path.parent) if self.jsonl_path else "",
        }
        prefix_items = [
            f"{json.dumps(k, ensure_ascii=False)}:"
            f"{json.dumps(v, ensure_ascii=False, separators=(',', ':'))}"
            for k, v in state_prefix.items()
        ]
        prefix_items.append(f'"config":{cfg_raw}')
        return ("{" + ",".join(prefix_items) + "}").encode("utf-8")

    def _keep_subs(self, nxt: dict[str, Any], old: dict[str, Any]) -> None:
        old_by_name = {
            str(p.get("name") or ""): p
            for p in (old.get("proxies") or [])
            if isinstance(p, dict)
        }
        for p in nxt.get("proxies") or []:
            if not isinstance(p, dict) or p.get("subscription") is None:
                continue
            op = old_by_name.get(str(p.get("name") or ""))
            if op and isinstance(op.get("subscription"), dict):
                p["subscription"] = copy.deepcopy(op["subscription"])

    def _restore_masked_secrets(self, nxt: dict[str, Any], old: dict[str, Any]) -> None:
        old_by_name = {
            str(p.get("name") or ""): p
            for p in (old.get("proxies") or [])
            if isinstance(p, dict)
        }
        for p in nxt.get("proxies") or []:
            if not isinstance(p, dict):
                continue
            src = old_by_name.get(str(p.get("name") or ""))
            if not src:
                continue
            for key in ("password", "localPass", "link"):
                if p.get(key) == MASKED_SECRET and src.get(key):
                    p[key] = src[key]
            if isinstance(p.get("vless"), dict) and isinstance(src.get("vless"), dict):
                for vk in ("uuid", "pbk", "sid"):
                    if p["vless"].get(vk) == MASKED_SECRET and src["vless"].get(vk):
                        p["vless"][vk] = src["vless"][vk]

    def _test_token_weakens_kill_switch(self, old: dict[str, Any], nxt: dict[str, Any]) -> bool:
        if bool(old.get("killSwitch")) and not bool(nxt.get("killSwitch")):
            return True
        next_by_key = {
            _go_rule_key(str(r.get("process") or "")): r for r in _effective_rules(nxt)
        }
        for r in _effective_rules(old):
            r_en = True if r.get("enabled") is None else bool(r.get("enabled"))
            if not r_en or r.get("action") != "proxy" or not bool(r.get("killSwitch")):
                continue
            nr = next_by_key.get(_go_rule_key(str(r.get("process") or "")))
            if nr is None:
                return True
            nr_en = True if nr.get("enabled") is None else bool(nr.get("enabled"))
            if not nr_en or nr.get("action") != "proxy" or not bool(nr.get("killSwitch")):
                return True
        return False

    def _test_token_weakens_protection(
        self,
        old: dict[str, Any],
        nxt: dict[str, Any],
        next_extra_raws: list[str | None],
    ) -> bool:
        if self._test_token_weakens_kill_switch(old, nxt):
            return True
        old_norm = _apply_defaults(old)
        if _ru_protection_enabled(old_norm) and not _ru_protection_enabled(nxt):
            return True
        if _ru_protect_published_enabled(old_norm) and not _ru_protect_published_enabled(nxt):
            return True
        if _dns_system_tunnel(old_norm) and not _dns_system_tunnel(nxt):
            return True
        odns = old_norm.get("dns") or {}
        ndns = nxt.get("dns") or {}
        if (
            str(odns.get("mode") or "") != str(ndns.get("mode") or "")
            or str(odns.get("systemResolverProxy") or "")
            != str(ndns.get("systemResolverProxy") or "")
            or list(odns.get("servers") or []) != list(ndns.get("servers") or [])
        ):
            return True
        if list(old_norm.get("directDomains") or []) != list(nxt.get("directDomains") or []):
            return True
        if list(old_norm.get("ruBypassExclude") or []) != list(nxt.get("ruBypassExclude") or []):
            return True
        old_proxies = old_norm.get("proxies") or []
        nxt_proxies = nxt.get("proxies") or []
        if len(old_proxies) != len(nxt_proxies):
            return True
        for idx, (op, np) in enumerate(zip(old_proxies, nxt_proxies)):
            old_raw = self.extra_raw_by_proxy.get(str(op.get("name") or ""))
            nxt_raw = next_extra_raws[idx] if idx < len(next_extra_raws) else None
            if _normalize_proxy_for_deepequal(op, old_raw) != _normalize_proxy_for_deepequal(
                np, nxt_raw
            ):
                return True
        if bool(old_norm.get("allowLocalTests")) != bool(nxt.get("allowLocalTests")):
            return True
        return False

    def __enter__(self) -> _FakeAshgate0928Server:
        srv = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send(self, code: int, body: bytes, content_type: str = "application/json") -> None:
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _auth(self) -> str:
                tok = self.headers.get("X-Ashgate-Token") or ""
                if tok == srv.ui_token:
                    return "ui"
                if tok == srv.test_token and bool(srv.cfg.get("allowLocalTests")):
                    return "test"
                return "none"

            def do_GET(self) -> None:
                parsed = urllib.parse.urlparse(self.path)
                path = parsed.path
                auth = self._auth()
                if auth == "none" or (auth == "test" and not _test_token_allowed("GET", path)):
                    srv.forbidden_calls += 1
                    self._send(403, b"forbidden\n", "text/plain; charset=utf-8")
                    return
                if path == "/api/state":
                    with srv._lock:
                        payload = srv._serialize_state_go_style()
                    self._send(200, payload)
                    return
                if path == "/api/ru/classify":
                    qs = urllib.parse.parse_qs(parsed.query)
                    resp: dict[str, Any] = {}
                    if "process" in qs:
                        from stress.fixtures import PROCESS_CLASSIFY_CASES

                        proc = qs["process"][0].lower()
                        matched = next(
                            (c for c in PROCESS_CLASSIFY_CASES if str(c["process"]).lower() == proc),
                            None,
                        )
                        resp.update(
                            {
                                "russianApp": bool(matched["russian_app"]) if matched else False,
                                "webView2": bool(matched["webview2"]) if matched else False,
                                "browser": bool(matched["browser"]) if matched else False,
                            }
                        )
                    if "domain" in qs:
                        dom = qs["domain"][0]
                        resp["russianDomain"] = srv.rubypass.is_russian_domain(dom)
                    if "ip" in qs:
                        ip = qs["ip"][0]
                        resp["russianIP"] = srv.rubypass.is_russian_ip(ip)
                        resp["yandexDNS"] = srv.rubypass.is_yandex_dns_ip(ip)
                    self._send(200, json.dumps(resp).encode("utf-8"))
                    return
                self._send(404, b'{"error":"not found"}')

            def do_POST(self) -> None:
                parsed = urllib.parse.urlparse(self.path)
                path = parsed.path
                auth = self._auth()
                if auth == "none" or (auth == "test" and not _test_token_allowed("POST", path)):
                    if auth == "test" and path == "/api/test/rules/rollback":
                        srv.rollback_probe_403_calls += 1
                    else:
                        srv.forbidden_calls += 1
                    self._send(403, b"forbidden\n", "text/plain; charset=utf-8")
                    return
                length = int(self.headers.get("Content-Length") or "0")
                raw_bytes = self.rfile.read(length)
                raw_text = raw_bytes.decode("utf-8")
                op_id = self.headers.get("X-Ashgate-Op-ID") or "op-test"

                if path == "/api/config":
                    with srv._lock:
                        srv.post_config_calls += 1
                        body = json.loads(raw_text)
                        if auth == "test" and (
                            body.get("autostart") is not None
                            or bool(body.get("renamedProxies"))
                        ):
                            srv.forbidden_calls += 1
                            self._send(403, b'{"error":"forbidden"}')
                            return
                        if auth == "test" and (
                            srv.force_config_403
                            or (
                                srv.reject_writes_after is not None
                                and srv.post_config_calls > srv.reject_writes_after
                            )
                        ):
                            srv.forbidden_calls += 1
                            srv._append_jsonl(
                                {
                                    "ts": utc_now_iso(),
                                    "level": "ERROR",
                                    "component": "config",
                                    "event": "config.save.end",
                                    "msg": "saving config",
                                    "err": "forbidden",
                                    "op_id": op_id,
                                }
                            )
                            self._send(403, b'{"error":"forbidden"}')
                            return

                        old = copy.deepcopy(srv.cfg)
                        nxt = copy.deepcopy(body.get("config") or {})
                        next_extra_raws = _extract_proxies_extra_raw(raw_text)
                        srv._keep_subs(nxt, old)
                        srv._restore_masked_secrets(nxt, old)
                        nxt = _apply_defaults(nxt)
                        if auth == "test" and srv._test_token_weakens_protection(
                            old, nxt, next_extra_raws
                        ):
                            srv.forbidden_calls += 1
                            srv._append_jsonl(
                                {
                                    "ts": utc_now_iso(),
                                    "level": "ERROR",
                                    "component": "config",
                                    "event": "config.save.end",
                                    "msg": "saving config",
                                    "err": "forbidden",
                                    "op_id": op_id,
                                }
                            )
                            self._send(403, b'{"error":"forbidden"}')
                            return

                        # Validate: reject any un-restored MaskedSecret sentinel
                        for p in nxt.get("proxies") or []:
                            for key in ("password", "localPass", "link"):
                                if p.get(key) == MASKED_SECRET:
                                    self._send(400, b'{"error":"masked secret placeholder"}')
                                    return
                            vl = p.get("vless")
                            if isinstance(vl, dict):
                                for vk in ("uuid", "pbk", "sid"):
                                    if vl.get(vk) == MASKED_SECRET:
                                        self._send(400, b'{"error":"masked secret placeholder"}')
                                        return

                        srv.cfg = nxt
                        for idx, p in enumerate(nxt.get("proxies") or []):
                            pname = str(p.get("name") or "")
                            if idx < len(next_extra_raws) and next_extra_raws[idx] is not None:
                                srv.extra_raw_by_proxy[pname] = next_extra_raws[idx]  # type: ignore[assignment]
                        srv._append_jsonl(
                            {
                                "ts": utc_now_iso(),
                                "level": "INFO",
                                "component": "config",
                                "event": "config.save.end",
                                "msg": "saving config",
                                "op_id": op_id,
                            }
                        )
                        self._send(200, b'{"ok":true}')
                        return

                self._send(200, b'{"ok":true}')

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = self._httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=3.0)


def _make_test_token_client(srv: _FakeAshgate0928Server, masker: SecretMasker) -> AshgateAPIClient:
    client = AshgateAPIClient(
        api_url=srv.base_url,
        api_token=srv.test_token,
        masker=masker,
    )
    client.mechanism = "test-api-file"
    return client


def _make_run_ctx(
    tmp_path: Path,
    *,
    api_client: AshgateAPIClient,
    config_guard: ConfigGuard,
    jsonl_path: Path,
    masker: SecretMasker,
    worker: Any,
    caps: Capabilities | None = None,
) -> RunContext:
    watcher = LogWatcher(
        jsonl_path=jsonl_path,
        legacy_path=tmp_path / "ashgate.log",
        log_dir=str(jsonl_path.parent),
    )
    watcher.mark_start()
    rb = RuBypassLocal()
    detector = LeakDetector(
        api_client=api_client,
        log_watcher=watcher,
        rubypass_local=rb,
        masker=masker,
        bridge_ips=["203.0.113.10"],
    )
    state_store = StateStore(state_dir=tmp_path / "state", masker=masker)
    rng = random.Random(20261213)
    discovery = TargetDiscovery(
        rng=rng,
        rubypass=rb,
        state_store=state_store,
        state_dir=tmp_path / "state",
        api_client=api_client,
        masker=masker,
        allow_network=False,
    )
    return RunContext(
        seed=20261213,
        rng=rng,
        api_client=api_client,
        config_guard=config_guard,
        log_watcher=watcher,
        rubypass=rb,
        leak_detector=detector,
        state_store=state_store,
        discovery=discovery,
        worker=worker,
        masker=masker,
        capabilities=caps,
        options={"allow_network": False},
        bridge_ips=["203.0.113.10"],
        direct_external_ip="198.51.100.55",
    )


class _StubWorker:
    def __init__(self, tmp_path: Path, *, external_ip: str = "203.0.113.10") -> None:
        self._dir = tmp_path / "bin"
        self._dir.mkdir(parents=True, exist_ok=True)
        self._external_ip = external_ip

    def prepare_client_exe(self, name: str = "ashgate_stress_client.exe") -> Path:
        p = self._dir / name
        p.write_bytes(b"")
        return p

    def prepare_browser_sim_exe(self, name: str = "chromium.exe") -> Path:
        return self.prepare_client_exe(name)

    def prepare_download_child_exe(self, name: str = "dl_child.exe") -> Path:
        return self.prepare_client_exe(name)

    def run_job(self, exe_path: Path, job: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        mode = job.get("mode")
        if mode == "external_ip":
            return {"ip": self._external_ip, "latency_ms": 20.0}
        if mode == "batch_requests":
            return {
                "results": [
                    {
                        "host": req["host"],
                        "ip": req.get("ip") or "77.88.8.8",
                        "protocol": req.get("protocol", "h2"),
                        "status_code": 200,
                        "latency_ms": 18.0,
                        "observed_ip": None,
                        "bytes_read": 128,
                        "error": None,
                    }
                    for req in job.get("requests") or []
                ]
            }
        return {}


def test_legacy_json_dumps_reproduces_403_and_fixed_client_passes_with_minimal_backup(
    tmp_path: Path,
) -> None:
    """Reproduce exact 403 root cause on vless.extra and verify fixed add + rollback."""
    cfg, raw_extras = _make_synthetic_config(socks_port=0, kill_switch=True)
    jsonl_path = tmp_path / "logs" / "ashgate.jsonl"
    runtime_dir = tmp_path / ".runtime"

    with _FakeAshgate0928Server(
        cfg=cfg,
        extra_raw_by_proxy=raw_extras,
        jsonl_path=jsonl_path,
    ) as srv:
        masker = SecretMasker()
        client = _make_test_token_client(srv, masker)

        # --- Step A: Reproduce legacy bug (default json.dumps with spaces) ---
        state = client.get_state()
        legacy_cfg = copy.deepcopy(state["config"])
        legacy_cfg["rules"].append(
            {
                "enabled": True,
                "process": r"C:\synthetic\ashgate_stress_client.exe",
                "action": "proxy",
                "proxy": "vless-xhttp-synth",
                "children": False,
                "killSwitch": False,
            }
        )
        # Old api_client.py line 902 used default json.dumps(payload) -> spaces in vless.extra
        legacy_req = urllib.request.Request(
            f"{srv.base_url}/api/config",
            data=json.dumps({"config": legacy_cfg}).encode("utf-8"),
            headers={
                "X-Ashgate-Token": srv.test_token,
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(legacy_req, timeout=5.0)
        assert exc_info.value.code == 403
        assert "config.save.end" in jsonl_path.read_text(encoding="utf-8")
        assert '"err":"forbidden"' in jsonl_path.read_text(encoding="utf-8")

        # Reset counters & log for verifying the fixed path
        srv.forbidden_calls = 0
        jsonl_path.write_text("", encoding="utf-8")

        # --- Step B: Verify fixed AshgateAPIClient + ConfigGuard ---
        guard = ConfigGuard(
            client,
            backup_dir=runtime_dir,
            masker=masker,
            install_signal_hook=False,
        )
        guard.backup()
        # No full config copy on disk!
        assert not (runtime_dir / "config.backup.json").exists()
        assert not (runtime_dir / "temp_rules.json").exists()

        # Add temp rule (children=False) and child_inherit temp rule (children=True)
        guard.add_temp_proxy_rule(
            r"C:\synthetic\ashgate_stress_client.exe",
            "vless-xhttp-synth",
            children=False,
            kill_switch=False,
        )
        guard.add_temp_proxy_rule(
            r"C:\synthetic\chromium.exe",
            "vless-xhttp-synth",
            children=True,
            kill_switch=False,
        )
        assert srv.forbidden_calls == 0

        # Minimal temp_rules.json on disk: NO proxy addresses, NO secrets, NO full config
        temp_file = runtime_dir / "temp_rules.json"
        assert temp_file.is_file()
        assert not (runtime_dir / "config.backup.json").exists()
        disk_text = temp_file.read_text(encoding="utf-8")
        assert "203.0.113.10" not in disk_text
        assert "198.51.100.20" not in disk_text
        assert "vless-xhttp-synth" not in disk_text
        assert "proxies" not in disk_text
        assert "sub.example.test" not in disk_text
        assert "ashgate_stress_client.exe" in disk_text
        assert "chromium.exe" in disk_text

        # Secrets and raw vless.extra on server remained completely untouched
        assert srv.cfg["proxies"][0]["vless"]["uuid"] == "00000000-0000-4000-8000-000000000001"
        assert srv.cfg["proxies"][1]["subscription"]["sealed"] == (
            "dpapi:SYNTHETIC_SEALED_SUB_PAYLOAD_1234567890"
        )
        assert srv.cfg["proxies"][2]["password"] == "synth-socks-password-9999"
        assert srv.extra_raw_by_proxy["vless-xhttp-synth"] == raw_extras["vless-xhttp-synth"]

        # Simulate a user adding their own rule mid-run via UI token
        srv.cfg["rules"].append(
            {
                "enabled": True,
                "process": "user-added-midrun.exe",
                "action": "proxy",
                "proxy": "vless-xhttp-synth",
                "children": False,
            }
        )

        # Rollback removes ONLY harness temp rules and deletes temp_rules.json
        assert guard.restore() is True
        assert srv.forbidden_calls == 0
        assert not temp_file.exists()

        remaining_procs = [r["process"] for r in srv.cfg["rules"]]
        assert "protected-browser.exe" in remaining_procs
        assert "user-added-midrun.exe" in remaining_procs
        assert r"C:\synthetic\ashgate_stress_client.exe" not in remaining_procs
        assert r"C:\synthetic\chromium.exe" not in remaining_procs
        assert '"err":"forbidden"' not in jsonl_path.read_text(encoding="utf-8")


def test_restore_skips_post_when_no_temp_rules_and_does_not_retry_403(
    tmp_path: Path,
) -> None:
    """No temp rules -> 0 POSTs; 403 on restore -> immediate fail without 3 blind retries."""
    cfg, raw_extras = _make_synthetic_config(socks_port=0, kill_switch=True)
    runtime_dir = tmp_path / ".runtime"

    with _FakeAshgate0928Server(cfg=cfg, extra_raw_by_proxy=raw_extras) as srv:
        masker = SecretMasker()
        client = _make_test_token_client(srv, masker)
        guard = ConfigGuard(
            client,
            backup_dir=runtime_dir,
            masker=masker,
            install_signal_hook=False,
        )
        guard.backup()
        assert guard.restore(retries=3) is True
        assert srv.post_config_calls == 0

        # Adding a killSwitch=True rule succeeds, but removing it with testToken returns 403
        guard.add_temp_proxy_rule(
            r"C:\synthetic\ks_client.exe",
            "vless-xhttp-synth",
            children=False,
            kill_switch=True,
        )
        assert srv.post_config_calls == 1

        srv.post_config_calls = 0
        with pytest.raises(ConfigForbiddenError) as exc_info:
            guard.restore(retries=3)
        assert exc_info.value.is_forbidden is True
        # Must NOT retry 3 times blindly on HTTP 403
        assert srv.post_config_calls == 1


def test_published_proxy_skips_when_not_enabled_without_sending_config_post(
    tmp_path: Path,
) -> None:
    """When socksPort==0, published_proxy returns SKIP with manual hint and triggers 0 POSTs."""
    cfg, raw_extras = _make_synthetic_config(socks_port=0)
    jsonl_path = tmp_path / "logs" / "ashgate.jsonl"
    jsonl_path.parent.mkdir(parents=True, exist_ok=True)
    jsonl_path.write_text("", encoding="utf-8")

    with _FakeAshgate0928Server(
        cfg=cfg,
        extra_raw_by_proxy=raw_extras,
        jsonl_path=jsonl_path,
    ) as srv:
        masker = SecretMasker()
        client = _make_test_token_client(srv, masker)
        caps = client.probe_capabilities()
        guard = ConfigGuard(
            client,
            backup_dir=tmp_path / ".runtime",
            masker=masker,
            install_signal_hook=False,
        )
        ctx = _make_run_ctx(
            tmp_path,
            api_client=client,
            config_guard=guard,
            jsonl_path=jsonl_path,
            masker=masker,
            worker=_StubWorker(tmp_path),
            caps=caps,
        )

        res = PublishedProxyScenario().run(ctx)
        assert res.status == Status.SKIP
        assert "включите опубликованные порты в Ashgate вручную" in res.actual
        assert res.metrics.get("skip_reason") == "not_enabled"
        assert srv.post_config_calls == 0
        assert srv.forbidden_calls == 0
        assert jsonl_path.read_text(encoding="utf-8") == ""


def test_published_proxy_handles_masked_password_skip_and_unmasked_existing_port_pass(
    tmp_path: Path,
) -> None:
    """Pre-enabled port with masked password -> SKIP; pre-enabled port without password -> PASS."""
    # Case 1: socksPort=18080 with password masked by 0.9.24+ API
    cfg_masked, raw_extras = _make_synthetic_config(
        socks_port=18080,
        local_user="pubuser",
        local_pass="secret-pub-pass",
    )
    bridges_masked = {
        "vless-xhttp-synth": {
            "up": True,
            "published": "127.0.0.1:18080",
            "http": "127.0.0.1:18081",
            "user": "pubuser",
            "pass": "secret-pub-pass",
            "server": "203.0.113.10:443",
        }
    }
    jsonl_path = tmp_path / "logs1" / "ashgate.jsonl"
    jsonl_path.parent.mkdir(parents=True, exist_ok=True)
    jsonl_path.write_text("", encoding="utf-8")

    with _FakeAshgate0928Server(
        cfg=cfg_masked,
        extra_raw_by_proxy=raw_extras,
        bridges=bridges_masked,
        jsonl_path=jsonl_path,
    ) as srv:
        masker = SecretMasker()
        client = _make_test_token_client(srv, masker)
        caps = client.probe_capabilities()
        guard = ConfigGuard(
            client,
            backup_dir=tmp_path / ".runtime1",
            masker=masker,
            install_signal_hook=False,
        )
        with pytest.raises(PublishedPortUnavailableError) as p_err:
            guard.ensure_published_socks_port("vless-xhttp-synth")
        assert p_err.value.reason == "masked_credentials"

        ctx = _make_run_ctx(
            tmp_path / "run1",
            api_client=client,
            config_guard=guard,
            jsonl_path=jsonl_path,
            masker=masker,
            worker=_StubWorker(tmp_path / "run1"),
            caps=caps,
        )
        res_masked = PublishedProxyScenario().run(ctx)
        assert res_masked.status == Status.SKIP
        assert res_masked.metrics.get("skip_reason") == "masked_credentials"
        assert srv.post_config_calls == 0

    # Case 2: socksPort=18080 with localUser and empty localPass (not masked) -> PASS
    cfg_open, raw_extras2 = _make_synthetic_config(
        socks_port=18080,
        local_user="pubuser",
        local_pass="",
    )
    bridges_open = {
        "vless-xhttp-synth": {
            "up": True,
            "published": "127.0.0.1:18080",
            "http": "127.0.0.1:18081",
            "user": "pubuser",
            "pass": "",
            "server": "203.0.113.10:443",
        }
    }
    jsonl_path2 = tmp_path / "logs2" / "ashgate.jsonl"
    jsonl_path2.parent.mkdir(parents=True, exist_ok=True)
    jsonl_path2.write_text("", encoding="utf-8")

    with _FakeAshgate0928Server(
        cfg=cfg_open,
        extra_raw_by_proxy=raw_extras2,
        bridges=bridges_open,
        jsonl_path=jsonl_path2,
    ) as srv2:
        masker2 = SecretMasker()
        client2 = _make_test_token_client(srv2, masker2)
        caps2 = client2.probe_capabilities()
        guard2 = ConfigGuard(
            client2,
            backup_dir=tmp_path / ".runtime2",
            masker=masker2,
            install_signal_hook=False,
        )
        ctx2 = _make_run_ctx(
            tmp_path / "run2",
            api_client=client2,
            config_guard=guard2,
            jsonl_path=jsonl_path2,
            masker=masker2,
            worker=_StubWorker(tmp_path / "run2", external_ip="203.0.113.10"),
            caps=caps2,
        )
        res_open = PublishedProxyScenario().run(ctx2)
        assert res_open.status == Status.PASS
        assert res_open.metrics["socks_port"] == 18080
        assert res_open.metrics["http_port"] == 18081
        assert srv2.post_config_calls == 0


def test_preflight_and_child_inherit_handle_403_gracefully_without_crash(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Forced 403 from server produces clean Russian FAIL reports, no unhandled traceback."""
    monkeypatch.setattr("stress.scenarios.preflight.find_ashgate_pids", lambda: [4242])
    cfg, raw_extras = _make_synthetic_config(socks_port=0)
    jsonl_path = tmp_path / "logs" / "ashgate.jsonl"
    jsonl_path.parent.mkdir(parents=True, exist_ok=True)
    jsonl_path.write_text("", encoding="utf-8")

    with _FakeAshgate0928Server(
        cfg=cfg,
        extra_raw_by_proxy=raw_extras,
        jsonl_path=jsonl_path,
        force_config_403=True,
    ) as srv:
        masker = SecretMasker()
        client = _make_test_token_client(srv, masker)
        caps = client.probe_capabilities()
        guard = ConfigGuard(
            client,
            backup_dir=tmp_path / ".runtime",
            masker=masker,
            install_signal_hook=False,
        )
        ctx = _make_run_ctx(
            tmp_path,
            api_client=client,
            config_guard=guard,
            jsonl_path=jsonl_path,
            masker=masker,
            worker=_StubWorker(tmp_path),
            caps=caps,
        )

        pre_res = PreflightScenario().run(ctx)
        assert pre_res.status == Status.FAIL
        assert ctx.client_routed_via_proxy is False
        assert any(a.kind == "temp_rule_forbidden" for a in pre_res.anomalies)
        assert "403" in pre_res.actual

        # child_inherit must NOT raise an unhandled APIError
        ch_res = ChildInheritScenario().run(ctx)
        assert ch_res.status == Status.FAIL
        assert any(a.kind == "temp_rule_forbidden" for a in ch_res.anomalies)
        assert "403" in ch_res.actual

        # Because no temp rule ever succeeded, restore() sends 0 POSTs
        before_posts = srv.post_config_calls
        assert guard.restore(retries=3) is True
        assert srv.post_config_calls == before_posts


def test_ru_classify_passes_cleanly_and_still_reports_real_app_config_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """After fixing 403s, ru_classify gets PASS; real app config.save.end ERROR still triggers WARN."""
    monkeypatch.setattr("stress.scenarios.preflight.find_ashgate_pids", lambda: [4242])
    cfg, raw_extras = _make_synthetic_config(socks_port=0)
    jsonl_path = tmp_path / "logs" / "ashgate.jsonl"
    jsonl_path.parent.mkdir(parents=True, exist_ok=True)
    jsonl_path.write_text("", encoding="utf-8")

    with _FakeAshgate0928Server(
        cfg=cfg,
        extra_raw_by_proxy=raw_extras,
        jsonl_path=jsonl_path,
    ) as srv:
        masker = SecretMasker()
        client = _make_test_token_client(srv, masker)
        caps = client.probe_capabilities()
        guard = ConfigGuard(
            client,
            backup_dir=tmp_path / ".runtime",
            masker=masker,
            install_signal_hook=False,
        )
        ctx = _make_run_ctx(
            tmp_path,
            api_client=client,
            config_guard=guard,
            jsonl_path=jsonl_path,
            masker=masker,
            worker=_StubWorker(tmp_path),
            caps=caps,
        )

        # 1. Full clean flow: preflight + published_proxy (SKIP) + ru_classify + restore
        pre_res = PreflightScenario().run(ctx)
        assert pre_res.status == Status.PASS
        assert ctx.client_routed_via_proxy is True

        pub_res = PublishedProxyScenario().run(ctx)
        assert pub_res.status == Status.SKIP

        cls_res = RuClassifyScenario().run(ctx)
        assert cls_res.status == Status.PASS
        assert not cls_res.anomalies

        assert guard.restore() is True
        assert srv.forbidden_calls == 0

        # 2. Verify real app config.save.end ERROR is NOT masked by LeakDetector
        before = ctx.leak_detector.begin_window()
        srv._append_jsonl(
            {
                "ts": utc_now_iso(),
                "level": "ERROR",
                "component": "config",
                "event": "config.save.end",
                "msg": "saving config",
                "err": "disk write failed",
            }
        )
        verdict = ctx.leak_detector.inspect_window("ru_classify", before)
        assert any(
            a.kind == "log_error" and a.event == "config.save.end"
            for a in verdict.anomalies
        )


def test_orphaned_temp_rules_file_cleaned_up_on_next_restore(tmp_path: Path) -> None:
    """If a previous run crashed leaving .runtime/temp_rules.json, restore() removes that rule."""
    cfg, raw_extras = _make_synthetic_config(socks_port=0, kill_switch=True)
    cfg["rules"].append(
        {
            "enabled": True,
            "process": r"C:\synthetic\orphaned_client.exe",
            "action": "proxy",
            "proxy": "vless-xhttp-synth",
            "children": False,
            "killSwitch": False,
        }
    )
    runtime_dir = tmp_path / ".runtime"
    runtime_dir.mkdir(parents=True, exist_ok=True)
    temp_file = runtime_dir / "temp_rules.json"
    temp_file.write_text(
        json.dumps(
            {"version": 1, "temp_rules": [{"process": r"C:\synthetic\orphaned_client.exe"}]}
        ),
        encoding="utf-8",
    )

    with _FakeAshgate0928Server(cfg=cfg, extra_raw_by_proxy=raw_extras) as srv:
        masker = SecretMasker()
        client = _make_test_token_client(srv, masker)
        guard = ConfigGuard(
            client,
            backup_dir=runtime_dir,
            masker=masker,
            install_signal_hook=False,
        )
        guard.backup()
        # The leftover record is an orphan of a previous run, not a rule of this run.
        assert guard.has_temp_rules() is False
        assert guard.has_orphan_temp_rules() is False
        assert guard.orphan_cleanup_error == ""
        assert guard.restore() is True
        assert not temp_file.exists()
        assert srv.forbidden_calls == 0
        procs = [r["process"] for r in srv.cfg["rules"]]
        assert r"C:\synthetic\orphaned_client.exe" not in procs
        assert "protected-browser.exe" in procs


def test_current_run_temp_rule_is_tracked_only_after_add(tmp_path: Path) -> None:
    """has_temp_rules() reports rules added by this run, not persisted leftovers."""
    cfg, raw_extras = _make_synthetic_config(socks_port=0, kill_switch=True)
    runtime_dir = tmp_path / ".runtime"

    with _FakeAshgate0928Server(cfg=cfg, extra_raw_by_proxy=raw_extras) as srv:
        masker = SecretMasker()
        client = _make_test_token_client(srv, masker)
        guard = ConfigGuard(
            client,
            backup_dir=runtime_dir,
            masker=masker,
            install_signal_hook=False,
        )
        guard.backup()
        assert guard.has_temp_rules() is False
        assert guard.has_orphan_temp_rules() is False

        guard.add_temp_proxy_rule(
            r"C:\synthetic\current_run_client.exe",
            "vless-xhttp-synth",
        )
        assert guard.has_temp_rules() is True
        assert guard.has_orphan_temp_rules() is False
        assert (runtime_dir / "temp_rules.json").is_file()

        assert guard.restore() is True
        assert guard.has_temp_rules() is False
        assert guard.has_orphan_temp_rules() is False
        assert not (runtime_dir / "temp_rules.json").exists()


def test_orphan_record_absent_from_config_is_not_counted_as_current_run(tmp_path: Path) -> None:
    """A stale persisted record for an already-removed rule is dropped without a config write."""
    cfg, raw_extras = _make_synthetic_config(socks_port=0, kill_switch=True)
    runtime_dir = tmp_path / ".runtime"
    runtime_dir.mkdir(parents=True, exist_ok=True)
    temp_file = runtime_dir / "temp_rules.json"
    temp_file.write_text(
        json.dumps(
            {"version": 1, "temp_rules": [{"process": r"C:\synthetic\already_gone.exe"}]}
        ),
        encoding="utf-8",
    )

    with _FakeAshgate0928Server(cfg=cfg, extra_raw_by_proxy=raw_extras) as srv:
        masker = SecretMasker()
        client = _make_test_token_client(srv, masker)
        guard = ConfigGuard(
            client,
            backup_dir=runtime_dir,
            masker=masker,
            install_signal_hook=False,
        )
        guard.backup()
        assert srv.post_config_calls == 0
        assert guard.has_temp_rules() is False
        assert guard.has_orphan_temp_rules() is False
        assert guard.orphan_cleanup_error == ""
        assert not temp_file.exists()
        assert guard.restore() is True


def test_orphan_cleanup_403_keeps_manual_hint_and_does_not_set_temp_rule_added(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Preflight must not claim a temp rule was added when only an old orphan was rejected."""
    monkeypatch.setattr("stress.scenarios.preflight.find_ashgate_pids", lambda: [4242])
    monkeypatch.setattr(
        "stress.scenarios.preflight.probe_direct_external_ip",
        lambda timeout=5.0: "198.51.100.77",
    )

    cfg, raw_extras = _make_synthetic_config(socks_port=0, kill_switch=True)
    cfg["rules"].append(
        {
            "enabled": True,
            "process": r"C:\synthetic\orphaned_client.exe",
            "action": "proxy",
            "proxy": "vless-xhttp-synth",
            "children": False,
            "killSwitch": False,
        }
    )
    runtime_dir = tmp_path / ".runtime"
    runtime_dir.mkdir(parents=True, exist_ok=True)
    temp_file = runtime_dir / "temp_rules.json"
    temp_file.write_text(
        json.dumps(
            {"version": 1, "temp_rules": [{"process": r"C:\synthetic\orphaned_client.exe"}]}
        ),
        encoding="utf-8",
    )
    jsonl_path = tmp_path / "logs" / "ashgate.jsonl"
    jsonl_path.parent.mkdir(parents=True, exist_ok=True)
    jsonl_path.write_text("", encoding="utf-8")

    with _FakeAshgate0928Server(
        cfg=cfg,
        extra_raw_by_proxy=raw_extras,
        jsonl_path=jsonl_path,
        reject_writes_after=0,
    ) as srv:
        masker = SecretMasker()
        client = _make_test_token_client(srv, masker)
        caps = client.probe_capabilities(preferred_proxy="vless-xhttp-synth")
        guard = ConfigGuard(
            client,
            backup_dir=runtime_dir,
            masker=masker,
            install_signal_hook=False,
        )
        ctx = _make_run_ctx(
            tmp_path,
            api_client=client,
            config_guard=guard,
            jsonl_path=jsonl_path,
            masker=masker,
            worker=_StubWorker(tmp_path),
            caps=caps,
        )

        pre_res = PreflightScenario().run(ctx)

        # The orphan from the previous run is not a rule of this run.
        assert guard.has_temp_rules() is False
        assert guard.has_orphan_temp_rules() is True
        assert guard.orphan_cleanup_error
        hint = guard.format_manual_cleanup_hint()
        assert "orphaned_client.exe" in hint
        assert "Приложения / Правила" in hint
        assert temp_file.exists()

        assert pre_res.status == Status.FAIL
        assert any(
            a.kind == "orphaned_temp_rules" and a.severity == "WARN"
            for a in pre_res.anomalies
        )
        assert any(a.kind == "temp_rule_forbidden" for a in pre_res.anomalies)
        assert pre_res.metrics["temp_rule_added"] is False
        assert ctx.client_routed_via_proxy is False


class _StubChildWorker(_StubWorker):
    def __init__(self, tmp_path: Path, direct_ip: str = "198.51.100.55") -> None:
        super().__init__(tmp_path)
        self._base_dir = Path(tmp_path)
        self._direct_ip = direct_ip

    def prepare_browser_sim_exe(self, name: str = "chromium.exe") -> Path:
        p = self._base_dir / "browser_sim" / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("stub", encoding="utf-8")
        return p

    def prepare_download_child_exe(self) -> Path:
        p = self._base_dir / "temp_child" / "dl_child.exe"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("stub", encoding="utf-8")
        return p

    def run_job(self, exe_path: Path, job: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        if job.get("mode") == "spawn_download_child":
            return {
                "external_ip": self._direct_ip,
                "child_path": job.get("child_exe", ""),
                "child_pid": 4321,
            }
        return super().run_job(exe_path, job, **kwargs)


@pytest.mark.parametrize("proxy_name", ["vless-reality-tcp-synth", "sub-3xui-synth"])
def test_two_consecutive_writes_and_rollback_with_vless_reality_and_3xui(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, proxy_name: str
) -> None:
    """Two consecutive temp rule writes (preflight verify + child_inherit) + rollback succeed."""
    from stress.scenarios import base as sc_base

    monkeypatch.setattr(sc_base, "probe_direct_external_ip", lambda timeout=5.0: "198.51.100.77")

    cfg, raw_extras = _make_synthetic_config(socks_port=0, kill_switch=True)
    jsonl_path = tmp_path / "logs" / "ashgate.jsonl"
    jsonl_path.parent.mkdir(parents=True, exist_ok=True)
    jsonl_path.write_text("", encoding="utf-8")

    with _FakeAshgate0928Server(cfg=cfg, extra_raw_by_proxy=raw_extras, jsonl_path=jsonl_path) as srv:
        masker = SecretMasker()
        client = _make_test_token_client(srv, masker)
        caps = client.probe_capabilities(preferred_proxy=proxy_name)
        guard = ConfigGuard(
            client,
            backup_dir=tmp_path / ".runtime",
            masker=masker,
            install_signal_hook=False,
        )
        ctx = _make_run_ctx(
            tmp_path,
            api_client=client,
            config_guard=guard,
            jsonl_path=jsonl_path,
            masker=masker,
            worker=_StubChildWorker(tmp_path),
            caps=caps,
        )
        ctx.options["proxy"] = proxy_name

        # Write #1 (preflight with verify_removable=True: add -> get_state -> remove -> re-add)
        pre_res = PreflightScenario().run(ctx)
        assert pre_res.status == Status.PASS
        assert ctx.client_routed_via_proxy is True
        assert client._last_proxies_cache is None  # invalidated after POST /api/config
        assert guard.rollback_blocked is False

        # Emit child_download_skip event so ChildInheritScenario asserts skip behavior cleanly
        orig_begin_window = ctx.leak_detector.begin_window

        def _begin_with_skip() -> Any:
            snap = orig_begin_window()
            srv._append_jsonl(
                {
                    "ts": utc_now_iso(),
                    "level": "INFO",
                    "component": "routing",
                    "event": "routing.rule.child_download_skip",
                    "process": "dl_child.exe",
                }
            )
            return snap

        monkeypatch.setattr(ctx.leak_detector, "begin_window", _begin_with_skip)

        # Write #2 (child_inherit adds second temp rule chromium.exe); verify cache invalidated on POST
        cache_after_posts: list[bool] = []
        orig_post = client.post_config

        def _post_spy(cfg_arg: dict[str, Any], *, autostart: bool | None = None) -> dict[str, Any]:
            res = orig_post(cfg_arg, autostart=autostart)
            cache_after_posts.append(client._last_proxies_cache is None)
            return res

        monkeypatch.setattr(client, "post_config", _post_spy)
        ch_res = ChildInheritScenario().run(ctx)
        assert ch_res.status == Status.PASS
        assert cache_after_posts == [True]

        # Rollback at the end removes BOTH temp rules and deletes .runtime/temp_rules.json
        assert guard.restore() is True
        assert srv.forbidden_calls == 0
        assert not (tmp_path / ".runtime" / "temp_rules.json").exists()
        remaining_procs = [r["process"] for r in srv.cfg["rules"]]
        assert remaining_procs == ["protected-browser.exe"]


def test_rollback_probe_403_prevents_garbage_and_reports_manual_ui_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When 2nd write returns 403, preflight detects it, child_inherit skips, UI/report list leftover rule."""
    from io import StringIO
    from rich.console import Console
    from stress.console_ui import ConsoleUI
    from stress.models import RunMetadata
    from stress.report_builder import ReportBuilder
    from stress.scenarios import base as sc_base

    monkeypatch.setattr(sc_base, "probe_direct_external_ip", lambda timeout=5.0: "198.51.100.77")

    cfg, raw_extras = _make_synthetic_config(socks_port=0, kill_switch=True)
    jsonl_path = tmp_path / "logs" / "ashgate.jsonl"
    jsonl_path.parent.mkdir(parents=True, exist_ok=True)
    jsonl_path.write_text("", encoding="utf-8")

    # 1st POST /api/config succeeds (adds ashgate_stress_client.exe), every subsequent POST gets 403
    with _FakeAshgate0928Server(
        cfg=cfg,
        extra_raw_by_proxy=raw_extras,
        jsonl_path=jsonl_path,
        reject_writes_after=1,
    ) as srv:
        masker = SecretMasker()
        client = _make_test_token_client(srv, masker)
        caps = client.probe_capabilities(preferred_proxy="vless-reality-tcp-synth")
        guard = ConfigGuard(
            client,
            backup_dir=tmp_path / ".runtime",
            masker=masker,
            install_signal_hook=False,
        )
        ctx = _make_run_ctx(
            tmp_path,
            api_client=client,
            config_guard=guard,
            jsonl_path=jsonl_path,
            masker=masker,
            worker=_StubChildWorker(tmp_path),
            caps=caps,
        )

        pre_res = PreflightScenario().run(ctx)
        assert pre_res.status == Status.FAIL
        assert guard.rollback_blocked is True
        assert any(a.kind == "temp_rule_rollback_blocked" for a in pre_res.anomalies)

        # child_inherit must NOT attempt adding chromium.exe once rollback_blocked is True
        calls_before_child = srv.post_config_calls
        ch_res = ChildInheritScenario().run(ctx)
        assert ch_res.status == Status.SKIP
        assert srv.post_config_calls == calls_before_child

        with pytest.raises(ConfigForbiddenError) as exc_info:
            guard.restore(retries=3)
        assert "ashgate_stress_client.exe" in str(exc_info.value)
        assert "Приложения / Правила" in str(exc_info.value)

        leftover = guard.remaining_temp_rules()
        assert len(leftover) == 1
        assert "ashgate_stress_client.exe" in leftover[0]["process"]

        meta = RunMetadata(
            run_id="rollback-403-demo",
            started_at="2026-12-13T12:00:00Z",
            finished_at="2026-12-13T12:00:10Z",
            duration_sec=10.0,
            mode="run (preflight,child_inherit)",
            seed=42,
            replay_cmd="python -m stress run --seed 42",
            scenarios_requested=["preflight", "child_inherit"],
            ashgate_version="0.9.28",
            ashgate_build="synth",
            capabilities={},
            verdict="УТЕЧЕК НЕТ, НО ЕСТЬ ПРОВАЛЕННЫЕ СЦЕНАРИИ",
            total_leaks=0,
            exit_code=1,
            unremovable_temp_rules=leftover,
            config_rollback_error=guard.rollback_error,
        )

        buf = StringIO()
        ui = ConsoleUI(console=Console(file=buf, force_terminal=False, width=240), masker=masker)
        ui.print_summary([pre_res, ch_res], meta)
        console_out = buf.getvalue()
        assert "удалите вручную в UI" in console_out
        assert "ashgate_stress_client.exe" in console_out.replace("\n", "")

        paths = ReportBuilder(tmp_path / "reports", masker).build_report(
            meta=meta,
            results=[pre_res, ch_res],
            perf_samples=[],
            action_log=[],
            run_dir_name="rollback-403-html",
        )
        html_text = paths["html"].read_text(encoding="utf-8")
        assert "Требуется ручная очистка в Ashgate UI" in html_text
        assert "ashgate_stress_client.exe" in html_text


