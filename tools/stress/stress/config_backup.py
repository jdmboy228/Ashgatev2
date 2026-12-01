from __future__ import annotations

import atexit
import copy
import json
import os
import signal
import socket
import time
from pathlib import Path
from typing import Any

from .api_client import AshgateAPIClient
from .sanitizer import SecretMasker, default_masker, split_host_port


def _default_runtime_dir() -> Path:
    # tools/stress/stress/config_backup.py -> tools/stress/.runtime
    return Path(__file__).resolve().parents[1] / ".runtime"


def _is_port_pair_free(port: int) -> bool:
    if port < 1024 or port >= 65535:
        return False
    sockets: list[socket.socket] = []
    try:
        for p in (port, port + 1):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("127.0.0.1", p))
            sockets.append(s)
        return True
    except OSError:
        return False
    finally:
        for s in sockets:
            try:
                s.close()
            except OSError:
                pass


def _pick_free_port_pair(cfg: dict[str, Any], preferred: int = 18080) -> int:
    used: set[int] = set()
    relay = cfg.get("relay") or {}
    for key in ("tcp4", "tcp6"):
        addr = str(relay.get(key) or "")
        _, p_str = split_host_port(addr)
        if p_str.isdigit():
            used.add(int(p_str))

    for p in cfg.get("proxies") or []:
        if not isinstance(p, dict):
            continue
        sp = int(p.get("socksPort") or 0)
        if sp > 0:
            used.add(sp)
            if sp < 65535:
                used.add(sp + 1)

    for candidate in range(preferred, min(preferred + 500, 65534)):
        if candidate in used or (candidate + 1) in used:
            continue
        if _is_port_pair_free(candidate):
            return candidate
    raise RuntimeError(f"Could not find a free SOCKS+HTTP port pair near {preferred}")


class ConfigGuard:
    """Reversible config guard with disk backup and atexit/SIGINT safety net."""

    def __init__(
        self,
        api_client: AshgateAPIClient,
        *,
        backup_dir: Path | str | None = None,
        masker: SecretMasker | None = None,
        install_signal_hook: bool = True,
    ) -> None:
        self.api = api_client
        self.masker = masker or api_client.masker or default_masker
        self.runtime_dir = Path(backup_dir) if backup_dir else _default_runtime_dir()
        self.backup_path = self.runtime_dir / "config.backup.json"
        self._original_config: dict[str, Any] | None = None
        self._restored = False
        self._hooks_installed = False
        self._install_signal_hook = install_signal_hook
        self._prev_sigint: Any = None
        self._temp_rule_processes: set[str] = set()

    def __enter__(self) -> ConfigGuard:
        self.backup()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.restore()

    def _install_safety_nets(self) -> None:
        if self._hooks_installed:
            return
        self._hooks_installed = True
        atexit.register(self._atexit_restore)
        if self._install_signal_hook:
            try:
                prev = signal.getsignal(signal.SIGINT)
                self._prev_sigint = prev

                def _sigint_handler(signum: int, frame: Any) -> None:
                    try:
                        self.restore()
                    finally:
                        if callable(prev) and prev is not _sigint_handler:
                            prev(signum, frame)
                        else:
                            raise KeyboardInterrupt()

                signal.signal(signal.SIGINT, _sigint_handler)
            except (ValueError, OSError):
                # Not in main thread or unsupported
                pass

    def _atexit_restore(self) -> None:
        if self._original_config is not None and not self._restored:
            try:
                self.restore()
            except Exception:
                pass

    def backup(self) -> dict[str, Any]:
        """Snapshot current live config into memory and .runtime/config.backup.json."""
        if self._original_config is not None:
            return copy.deepcopy(self._original_config)
        if not self.api.available:
            raise RuntimeError("Cannot backup config: Ashgate API is unavailable")
        state = self.api.get_state()
        cfg = state.get("config")
        if not isinstance(cfg, dict):
            raise RuntimeError("Ashgate /api/state did not return a config object")
        self.masker.register_from_config(cfg)
        self._original_config = copy.deepcopy(cfg)
        self._restored = False

        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        self.backup_path.write_text(
            json.dumps(self._original_config, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        self._install_safety_nets()
        return copy.deepcopy(self._original_config)

    def original_config(self) -> dict[str, Any]:
        if self._original_config is None:
            return self.backup()
        return copy.deepcopy(self._original_config)

    def current_config(self) -> dict[str, Any]:
        state = self.api.get_state()
        cfg = state.get("config")
        if not isinstance(cfg, dict):
            raise RuntimeError("Ashgate /api/state did not return a config object")
        return copy.deepcopy(cfg)

    def apply_config(self, cfg: dict[str, Any]) -> dict[str, Any]:
        if self._original_config is None:
            self.backup()
        self._restored = False
        return self.api.post_config(cfg)

    def add_temp_proxy_rule(
        self,
        exe_path: str,
        proxy_name: str,
        *,
        children: bool = False,
        kill_switch: bool = False,
        label: str = "stress-temp",
        tcp_only: bool = False,
    ) -> dict[str, Any]:
        """Append a temporary enabled proxy rule for exe_path and apply via POST /api/config."""
        if self._original_config is None:
            self.backup()
        cfg = self.current_config()
        rules = list(cfg.get("rules") or [])
        norm_target = exe_path.strip().lower()
        rules = [
            r
            for r in rules
            if not (isinstance(r, dict) and str(r.get("process") or "").strip().lower() == norm_target)
        ]
        new_rule: dict[str, Any] = {
            "enabled": True,
            "process": exe_path,
            "action": "proxy",
            "proxy": proxy_name,
            "children": bool(children),
            "killSwitch": bool(kill_switch),
        }
        if tcp_only:
            new_rule["tcpOnly"] = True
        rules.append(new_rule)
        cfg["rules"] = rules
        self._temp_rule_processes.add(norm_target)
        return self.apply_config(cfg)

    def ensure_published_socks_port(
        self,
        proxy_name: str,
        preferred_port: int = 18080,
        *,
        timeout: float = 15.0,
    ) -> tuple[int, int, str, str]:
        """Ensure a VLESS proxy has a published SOCKS5/HTTP port and return (socks, http, user, pass)."""
        if self._original_config is None:
            self.backup()

        state = self.api.get_state()
        cfg = copy.deepcopy(state.get("config") or {})
        proxies = list(cfg.get("proxies") or [])
        target_proxy: dict[str, Any] | None = None
        for p in proxies:
            if isinstance(p, dict) and p.get("name") == proxy_name:
                target_proxy = p
                break
        if target_proxy is None:
            raise KeyError(f"Proxy {proxy_name!r} not found in Ashgate config")

        socks_port = int(target_proxy.get("socksPort") or 0)
        if socks_port <= 0:
            socks_port = _pick_free_port_pair(cfg, preferred=preferred_port)
            target_proxy["socksPort"] = socks_port
            cfg["proxies"] = proxies
            self.apply_config(cfg)

        deadline = time.monotonic() + timeout
        bridge_st: dict[str, Any] = {}
        while time.monotonic() < deadline:
            st = self.api.get_state()
            bridges = st.get("bridges") or {}
            cand = bridges.get(proxy_name)
            if isinstance(cand, dict) and cand.get("up") and cand.get("published"):
                bridge_st = cand
                break
            if isinstance(cand, dict) and cand.get("error"):
                raise RuntimeError(
                    f"Bridge {proxy_name!r} error: {self.masker.mask_text(str(cand['error']))}"
                )
            time.sleep(0.3)

        if not bridge_st:
            raise TimeoutError(
                f"Timed out waiting for published SOCKS5 bridge {proxy_name!r} on port {socks_port}"
            )

        _, pub_socks_str = split_host_port(str(bridge_st.get("published") or ""))
        _, pub_http_str = split_host_port(str(bridge_st.get("http") or ""))
        actual_socks = int(pub_socks_str) if pub_socks_str.isdigit() else socks_port
        actual_http = (
            int(pub_http_str)
            if pub_http_str.isdigit()
            else (actual_socks + 1 if actual_socks < 65535 else 0)
        )

        user = str(bridge_st.get("user") or target_proxy.get("localUser") or "")
        password = str(bridge_st.get("pass") or target_proxy.get("localPass") or "")
        self.masker.register_secret(user)
        self.masker.register_secret(password)
        return actual_socks, actual_http, user, password

    def restore(self, *, retries: int = 3) -> bool:
        """Restore the original config via POST /api/config (with retries) and clean up temp backup."""
        if self._original_config is None:
            return True
        if self._restored:
            return True

        last_err: Exception | None = None
        for attempt in range(max(1, retries)):
            if not self.api.available:
                break
            try:
                self.api.post_config(copy.deepcopy(self._original_config))
                self._restored = True
                if self.backup_path.exists():
                    try:
                        self.backup_path.unlink()
                    except OSError:
                        pass
                # Restore original SIGINT handler if we installed one
                if self._prev_sigint is not None:
                    try:
                        signal.signal(signal.SIGINT, self._prev_sigint)
                    except (ValueError, OSError):
                        pass
                    self._prev_sigint = None
                return True
            except Exception as exc:
                last_err = exc
                if attempt + 1 < retries:
                    time.sleep(1.0 * (attempt + 1))

        if last_err is not None:
            raise RuntimeError(
                f"Failed to restore original Ashgate config after {retries} attempts "
                f"(backup kept at {self.backup_path}): {self.masker.mask_text(str(last_err))}"
            ) from last_err
        return False


__all__ = ["ConfigGuard"]
