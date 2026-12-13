from __future__ import annotations

import atexit
import copy
import json
import signal
import time
from pathlib import Path
from typing import Any

from .api_client import APIError, MASKED_SECRET, AshgateAPIClient
from .sanitizer import SecretMasker, default_masker, split_host_port


def _default_runtime_dir() -> Path:
    # tools/stress/stress/config_backup.py -> tools/stress/.runtime
    return Path(__file__).resolve().parents[1] / ".runtime"


def _rule_key(process: str) -> str:
    """Normalize a rule process string identically to Ashgate's gui.ruleKey."""
    return str(process or "").strip().strip('"').lower()


class ConfigForbiddenError(APIError):
    """Raised when Ashgate rejects POST /api/config with HTTP 403 (test token policy)."""

    def __init__(self, message: str, *, path: str = "/api/config", method: str = "POST") -> None:
        super().__init__(403, message, path=path, method=method)


class PublishedPortUnavailableError(RuntimeError):
    """Raised when a proxy has no usable pre-enabled published SOCKS5/HTTP port."""

    def __init__(self, message: str, *, reason: str, hint: str) -> None:
        self.reason = reason
        self.hint = hint
        super().__init__(message)


class ConfigGuard:
    """Minimal reversible guard tracking only temporary stress-harness rules.

    Unlike older versions, ConfigGuard never stores a copy of Ashgate's config
    (which could contain proxy endpoints/metadata) on disk and never overwrites
    the entire live configuration during rollback. Instead it:
    - reads the latest config from /api/state before every rule change;
    - modifies only cfg["rules"] while leaving proxies, DNS, domain lists,
      killSwitch, and protection flags untouched;
    - persists only the minimal list of temporary rule process paths in
      .runtime/temp_rules.json while active and deletes it on rollback;
    - removes only its own temporary rules during restore() and never blindly
      retries HTTP 403 responses.
    """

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
        self.temp_rules_path = self.runtime_dir / "temp_rules.json"
        # Kept as an alias for compatibility; points to minimal temp_rules.json, never a full config copy.
        self.backup_path = self.temp_rules_path
        self._initialized = False
        self._restored = True
        self._hooks_installed = False
        self._install_signal_hook = install_signal_hook
        self._prev_sigint: Any = None
        self._temp_rule_processes: dict[str, str] = {}  # normalized rule key -> raw process path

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

    def _restore_sigint_handler(self) -> None:
        if self._prev_sigint is not None:
            try:
                signal.signal(signal.SIGINT, self._prev_sigint)
            except (ValueError, OSError):
                pass
            self._prev_sigint = None

    def _atexit_restore(self) -> None:
        if not self._restored and (self._temp_rule_processes or self.temp_rules_path.exists()):
            try:
                self.restore(retries=1)
            except Exception:
                pass

    def _load_persisted_temp_rules(self) -> dict[str, str]:
        """Load minimal temporary-rule process keys from .runtime/temp_rules.json if present."""
        if not self.temp_rules_path.is_file():
            return {}
        try:
            raw = json.loads(self.temp_rules_path.read_text(encoding="utf-8"))
        except Exception:
            return {}
        loaded: dict[str, str] = {}
        entries = raw.get("temp_rules") if isinstance(raw, dict) else None
        if isinstance(entries, list):
            for entry in entries:
                if isinstance(entry, dict):
                    proc = str(entry.get("process") or "").strip()
                elif isinstance(entry, str):
                    proc = entry.strip()
                else:
                    proc = ""
                key = _rule_key(proc)
                if key:
                    loaded[key] = proc
        return loaded

    def _save_persisted_temp_rules(self) -> None:
        if not self._temp_rule_processes:
            self._delete_persisted_temp_rules()
            return
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "temp_rules": [
                {"process": proc}
                for _, proc in sorted(self._temp_rule_processes.items())
            ],
        }
        self.temp_rules_path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def _delete_persisted_temp_rules(self) -> None:
        if self.temp_rules_path.exists():
            try:
                self.temp_rules_path.unlink()
            except OSError:
                pass

    def has_temp_rules(self) -> bool:
        return bool(self._temp_rule_processes or self._load_persisted_temp_rules())

    def backup(self) -> dict[str, Any]:
        """Verify live API access, register secrets in memory, and install rollback hooks.

        Does NOT write Ashgate's config (or any proxy information) to disk.
        """
        if not self.api.available:
            raise RuntimeError("Cannot initialize config guard: Ashgate API is unavailable")
        state = self.api.get_state()
        cfg = state.get("config")
        if not isinstance(cfg, dict):
            raise RuntimeError("Ashgate /api/state did not return a config object")
        self.masker.register_from_config(cfg)

        persisted = self._load_persisted_temp_rules()
        if persisted:
            for k, v in persisted.items():
                self._temp_rule_processes.setdefault(k, v)
            self._restored = False

        self._initialized = True
        self._install_safety_nets()
        return copy.deepcopy(cfg)

    def current_config(self) -> dict[str, Any]:
        state = self.api.get_state()
        cfg = state.get("config")
        if not isinstance(cfg, dict):
            raise RuntimeError("Ashgate /api/state did not return a config object")
        return copy.deepcopy(cfg)

    def apply_config(self, cfg: dict[str, Any]) -> dict[str, Any]:
        self._install_safety_nets()
        try:
            return self.api.post_config(cfg)
        except APIError as exc:
            if exc.is_forbidden:
                raise ConfigForbiddenError(
                    exc.message,
                    path=exc.path or "/api/config",
                    method=exc.method or "POST",
                ) from exc
            raise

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
        """Append a temporary enabled proxy rule for exe_path without touching non-rule sections."""
        del label  # kept for backwards-compatible signature
        self._install_safety_nets()
        cfg = self.current_config()
        rules = list(cfg.get("rules") or [])
        norm_target = _rule_key(exe_path)
        if not norm_target:
            raise ValueError("exe_path must not be empty")

        # Preserve all unrelated rules verbatim; replace only a prior rule for norm_target.
        filtered_rules: list[Any] = []
        for r in rules:
            if isinstance(r, dict) and _rule_key(str(r.get("process") or "")) == norm_target:
                continue
            filtered_rules.append(r)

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
        filtered_rules.append(new_rule)
        cfg["rules"] = filtered_rules

        result = self.apply_config(cfg)
        # Record temp rule ONLY after the server accepted POST /api/config.
        self._temp_rule_processes[norm_target] = exe_path
        self._restored = False
        self._save_persisted_temp_rules()
        return result

    def ensure_published_socks_port(
        self,
        proxy_name: str,
        preferred_port: int = 18080,
        *,
        timeout: float = 15.0,
    ) -> tuple[int, int, str, str]:
        """Return pre-enabled published (socks_port, http_port, user, pass) for proxy_name.

        Under Ashgate >=0.9.24's scoped test token, mutating cfg["proxies"] (including
        enabling socksPort) is forbidden by design. Therefore this method uses already
        published ports and raises PublishedPortUnavailableError instead of attempting
        a forbidden config write.
        """
        del preferred_port  # ports are never modified via API
        if not self.api.available:
            raise RuntimeError("Ashgate API is unavailable")

        state = self.api.get_state()
        cfg = state.get("config") if isinstance(state.get("config"), dict) else {}
        proxies = list(cfg.get("proxies") or [])
        target_proxy: dict[str, Any] | None = None
        for p in proxies:
            if isinstance(p, dict) and p.get("name") == proxy_name:
                target_proxy = p
                break
        if target_proxy is None:
            raise KeyError(f"Proxy {proxy_name!r} not found in Ashgate config")

        socks_port = int(target_proxy.get("socksPort") or 0)
        bridges = state.get("bridges") if isinstance(state.get("bridges"), dict) else {}
        existing_bridge = bridges.get(proxy_name) if isinstance(bridges, dict) else None
        has_published = isinstance(existing_bridge, dict) and bool(existing_bridge.get("published"))

        if socks_port <= 0 and not has_published:
            hint = (
                f"У прокси «{proxy_name}» не включены опубликованные порты SOCKS5/HTTP; "
                "включите опубликованные порты в Ashgate вручную "
                "(Прокси → Изменить → Локальный SOCKS5-порт) и повторите прогон."
            )
            raise PublishedPortUnavailableError(
                hint,
                reason="not_enabled",
                hint=hint,
            )

        deadline = time.monotonic() + timeout
        bridge_st: dict[str, Any] = {}
        while True:
            cand = bridges.get(proxy_name) if isinstance(bridges, dict) else None
            if isinstance(cand, dict) and cand.get("up") and cand.get("published"):
                bridge_st = cand
                break
            if isinstance(cand, dict) and cand.get("error"):
                raise RuntimeError(
                    f"Bridge {proxy_name!r} error: {self.masker.mask_text(str(cand['error']))}"
                )
            if time.monotonic() >= deadline:
                break
            time.sleep(0.3)
            st = self.api.get_state()
            bridges = st.get("bridges") if isinstance(st.get("bridges"), dict) else {}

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
        if password == MASKED_SECRET:
            hint = (
                f"Опубликованные порты SOCKS5/HTTP для прокси «{proxy_name}» включены "
                f"(127.0.0.1:{actual_socks}), но пароль скрыт тестовым токеном (маска «{MASKED_SECRET}»). "
                "Для проверки через тестовый токен укажите локальный логин без пароля в настройках прокси "
                "или проверьте опубликованный порт вручную."
            )
            raise PublishedPortUnavailableError(
                hint,
                reason="masked_credentials",
                hint=hint,
            )

        self.masker.register_secret(user)
        self.masker.register_secret(password)
        return actual_socks, actual_http, user, password

    def restore(self, *, retries: int = 3) -> bool:
        """Remove only stress-harness temporary rules from live config and clean up state file.

        Never overwrites the whole config with an old snapshot and never blindly retries
        HTTP 403 responses from Ashgate's test-token policy.
        """
        targets = dict(self._load_persisted_temp_rules())
        targets.update(self._temp_rule_processes)

        if not targets:
            self._restored = True
            self._delete_persisted_temp_rules()
            self._restore_sigint_handler()
            return True

        if not self.api.available:
            return False

        last_err: Exception | None = None
        attempts = max(1, int(retries))
        for attempt in range(attempts):
            try:
                cfg = self.current_config()
                rules = list(cfg.get("rules") or [])
                remaining = [
                    r
                    for r in rules
                    if not (
                        isinstance(r, dict)
                        and _rule_key(str(r.get("process") or "")) in targets
                    )
                ]
                if len(remaining) != len(rules):
                    cfg["rules"] = remaining
                    self.apply_config(cfg)

                self._temp_rule_processes.clear()
                self._restored = True
                self._delete_persisted_temp_rules()
                self._restore_sigint_handler()
                return True
            except APIError as exc:
                if exc.is_forbidden:
                    # Do NOT blindly retry HTTP 403 — it is a deterministic policy rejection.
                    self._restore_sigint_handler()
                    raise ConfigForbiddenError(
                        "Откат временных правил отклонён сервером Ashgate (HTTP 403 forbidden: "
                        "ограничение тестового токена, например попытка удалить правило с killSwitch=true). "
                        f"Детали: {self.masker.mask_text(exc.message)}",
                        path=exc.path or "/api/config",
                        method=exc.method or "POST",
                    ) from exc
                last_err = exc
                if attempt + 1 < attempts:
                    time.sleep(0.5 * (attempt + 1))
            except Exception as exc:
                last_err = exc
                if attempt + 1 < attempts:
                    time.sleep(0.5 * (attempt + 1))

        if last_err is not None:
            raise RuntimeError(
                f"Не удалось удалить временные правила стенда после {attempts} попыток: "
                f"{self.masker.mask_text(str(last_err))}"
            ) from last_err
        return False


__all__ = [
    "ConfigForbiddenError",
    "ConfigGuard",
    "PublishedPortUnavailableError",
]
