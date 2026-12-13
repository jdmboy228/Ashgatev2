from __future__ import annotations

import atexit
import copy
import json
import logging
import os
import signal
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .api_client import APIError, MASKED_SECRET, AshgateAPIClient
from .sanitizer import SecretMasker, default_masker, split_host_port

logger = logging.getLogger(__name__)


def _default_runtime_dir() -> Path:
    # tools/stress/stress/config_backup.py -> tools/stress/.runtime
    return Path(__file__).resolve().parents[1] / ".runtime"


def _rule_key(process: str) -> str:
    """Canonicalize a rule process string identically to Ashgate's canonicalRuleKey."""
    s = str(process or "").strip().strip('"').strip()
    if not s:
        return ""
    if "/" in s or "\\" in s:
        s = s.replace("/", "\\")
        is_unc = s.startswith("\\\\")
        if is_unc:
            rest = s[2:].lstrip("\\")
            while "\\\\" in rest:
                rest = rest.replace("\\\\", "\\")
            rest = rest.rstrip("\\")
            s = "\\\\" + rest
        else:
            while "\\\\" in s:
                s = s.replace("\\\\", "\\")
            s = s.rstrip("\\")
    return s.lower()


def _rules_equivalent(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """Compare two Ashgate rule dicts tolerating default field omissions."""
    if _rule_key(str(a.get("process") or "")) != _rule_key(str(b.get("process") or "")):
        return False
    if bool(True if a.get("enabled") is None else a.get("enabled")) != bool(
        True if b.get("enabled") is None else b.get("enabled")
    ):
        return False
    for bool_key in ("children", "killSwitch", "tcpOnly"):
        if bool(a.get(bool_key, False)) != bool(b.get(bool_key, False)):
            return False
    for str_key in ("action", "proxy", "group"):
        if str(a.get(str_key) or "") != str(b.get(str_key) or ""):
            return False
    known = {
        "process",
        "enabled",
        "children",
        "killSwitch",
        "tcpOnly",
        "action",
        "proxy",
        "group",
    }
    for extra_key in (set(a.keys()) | set(b.keys())) - known:
        va = a.get(extra_key)
        vb = b.get(extra_key)
        if (va or None) != (vb or None):
            return False
    return True


def _is_key_clean_in_rules(
    key: str,
    prior_entries: list[dict[str, Any]] | None,
    live_rules: list[Any],
) -> bool:
    """Verify via live rules that key is either absent or restored to prior_entries."""
    matching = [
        r
        for r in live_rules
        if isinstance(r, dict) and _rule_key(str(r.get("process") or "")) == key
    ]
    if prior_entries:
        expected = [
            e["rule"]
            for e in prior_entries
            if isinstance(e, dict) and isinstance(e.get("rule"), dict)
        ]
        if expected:
            return len(matching) == len(expected) and all(
                _rules_equivalent(m, exp) for m, exp in zip(matching, expected)
            )
    return len(matching) == 0


def _apply_rollback_to_rules(
    rules: list[Any],
    keys_to_revert: set[str],
    prior_map: dict[str, list[dict[str, Any]]],
) -> list[Any]:
    """Remove temporary rules for keys_to_revert and re-insert saved prior_rules."""
    base = [
        r
        for r in rules
        if not (
            isinstance(r, dict)
            and _rule_key(str(r.get("process") or "")) in keys_to_revert
        )
    ]
    to_insert: list[tuple[int, int, dict[str, Any]]] = []
    seq = 0
    for key in sorted(keys_to_revert):
        for entry in prior_map.get(key) or []:
            if not isinstance(entry, dict) or not isinstance(entry.get("rule"), dict):
                continue
            raw_idx = entry.get("index", len(base))
            try:
                idx = int(raw_idx)
            except (TypeError, ValueError):
                idx = len(base)
            to_insert.append((max(0, idx), seq, copy.deepcopy(entry["rule"])))
            seq += 1
    to_insert.sort(key=lambda item: (item[0], item[1]))
    for idx, _, rule in to_insert:
        if idx <= len(base):
            base.insert(idx, rule)
        else:
            base.append(rule)
    return base


@dataclass
class RestoreResult:
    """Detailed, post-verified outcome of rolling back temporary stress-harness rules."""

    ok: bool
    verified: bool
    had_rules: bool
    removed: list[dict[str, str]] = field(default_factory=list)
    restored_prior: list[dict[str, str]] = field(default_factory=list)
    remaining: list[dict[str, str]] = field(default_factory=list)
    error: str = ""


class ConfigForbiddenError(APIError):
    """Raised when Ashgate rejects config/rule mutation with HTTP 403 (test token policy)."""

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
    - persists only the minimal list of temporary rule process paths (and any
      displaced prior user rules) atomically in .runtime/temp_rules.json before
      writing to Ashgate, and deletes it only after GET /api/state confirms clean;
    - uses POST /api/test/rules/rollback when supported by Ashgate, falling back
      transparently to GET /api/state + POST /api/config on older servers.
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
        self._sigint_in_progress = False
        self._restore_lock = threading.RLock()
        self._temp_rule_processes: dict[str, str] = {}  # normalized rule key -> raw process path
        self._temp_rule_proxies: dict[str, str] = {}  # normalized rule key -> proxy name
        self._prior_rules: dict[str, list[dict[str, Any]]] = {}  # normalized rule key -> prior entries
        # Rules recorded by a previous, unclean run (persisted temp_rules.json).
        # They are tracked separately so they never look like rules added by this run.
        self._orphan_rule_processes: dict[str, str] = {}
        self._orphan_prior_rules: dict[str, list[dict[str, Any]]] = {}
        self._orphan_cleanup_error: str = ""
        self._rollback_blocked: bool = False
        self._rollback_error: str = ""
        self._unremovable_rules: list[dict[str, str]] = []
        self._ever_added_temp_rules: bool = False
        self._last_restore_result: RestoreResult | None = None
        self._last_forbidden_exc: ConfigForbiddenError | None = None
        self._rollback_endpoint_unsupported: bool = False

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
                    if self._sigint_in_progress:
                        return
                    self._sigint_in_progress = True
                    try:
                        try:
                            self.restore_detailed(retries=2)
                        except Exception:
                            pass
                    finally:
                        self._sigint_in_progress = False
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
        if not self._restored and (
            self._temp_rule_processes
            or self._orphan_rule_processes
            or self.temp_rules_path.exists()
        ):
            try:
                self.restore_detailed(retries=1)
            except Exception:
                pass

    def _load_persisted_temp_entries(
        self,
    ) -> tuple[dict[str, str], dict[str, list[dict[str, Any]]]]:
        """Load temporary-rule records (and any saved prior_rules) from .runtime/temp_rules.json."""
        if not self.temp_rules_path.is_file():
            return {}, {}
        try:
            raw = json.loads(self.temp_rules_path.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.warning(
                "Повреждён файл отслеживания временных правил %s: %s",
                self.temp_rules_path,
                self.masker.mask_text(str(exc)),
            )
            return {}, {}
        if not isinstance(raw, dict):
            logger.warning(
                "Некорректный формат файла отслеживания временных правил %s (ожидался JSON-объект)",
                self.temp_rules_path,
            )
            return {}, {}
        entries = raw.get("temp_rules")
        if entries is not None and not isinstance(entries, list):
            logger.warning(
                "Некорректный список temp_rules в файле %s",
                self.temp_rules_path,
            )
            return {}, {}
        loaded_procs: dict[str, str] = {}
        loaded_prior: dict[str, list[dict[str, Any]]] = {}
        for entry in entries or []:
            raw_prior: Any = None
            if isinstance(entry, dict):
                proc = str(entry.get("process") or "").strip()
                raw_prior = entry.get("prior_rules")
            elif isinstance(entry, str):
                proc = entry.strip()
            else:
                logger.warning(
                    "Пропущена некорректная запись в %s",
                    self.temp_rules_path,
                )
                continue
            key = _rule_key(proc)
            if not key:
                continue
            loaded_procs[key] = proc
            if isinstance(raw_prior, list) and raw_prior:
                valid_prior: list[dict[str, Any]] = []
                for p_item in raw_prior:
                    if isinstance(p_item, dict) and isinstance(p_item.get("rule"), dict):
                        try:
                            idx = int(p_item.get("index", 0))
                        except (TypeError, ValueError):
                            idx = 0
                        valid_prior.append(
                            {
                                "index": max(0, idx),
                                "rule": copy.deepcopy(p_item["rule"]),
                            }
                        )
                if valid_prior:
                    loaded_prior[key] = valid_prior
        return loaded_procs, loaded_prior

    def _load_persisted_temp_rules(self) -> dict[str, str]:
        """Load minimal temporary-rule process keys from .runtime/temp_rules.json if present."""
        procs, _ = self._load_persisted_temp_entries()
        return procs

    def _save_persisted_temp_rules(self) -> None:
        merged = dict(self._orphan_rule_processes)
        merged.update(self._temp_rule_processes)
        if not merged:
            self._delete_persisted_temp_rules()
            return
        merged_prior = {
            k: copy.deepcopy(v) for k, v in self._orphan_prior_rules.items() if v
        }
        for k, v in self._prior_rules.items():
            if v:
                merged_prior[k] = copy.deepcopy(v)

        items: list[dict[str, Any]] = []
        for key, proc in sorted(merged.items()):
            item: dict[str, Any] = {"process": proc}
            prior = merged_prior.get(key)
            if prior:
                item["prior_rules"] = copy.deepcopy(prior)
            items.append(item)

        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "temp_rules": items,
        }
        payload_text = json.dumps(payload, ensure_ascii=False, indent=2)
        tmp_path = (
            self.runtime_dir
            / f".{self.temp_rules_path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
        )
        try:
            tmp_path.write_text(payload_text, encoding="utf-8")
            os.replace(tmp_path, self.temp_rules_path)
        finally:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

    def _delete_persisted_temp_rules(self) -> None:
        if self.temp_rules_path.exists():
            try:
                self.temp_rules_path.unlink()
            except OSError:
                pass

    def has_temp_rules(self) -> bool:
        """True only for rules added by THIS run, never for leftover records from old runs."""
        return bool(self._temp_rule_processes)

    def has_orphan_temp_rules(self) -> bool:
        """True if temporary rules left by a previous run are still in Ashgate's config."""
        return bool(self._orphan_rule_processes)

    @property
    def ever_added_temp_rules(self) -> bool:
        return self._ever_added_temp_rules

    @property
    def last_restore_result(self) -> RestoreResult | None:
        return self._last_restore_result

    @property
    def orphan_cleanup_error(self) -> str:
        """Non-empty when orphaned rules from previous runs could not be removed at start."""
        return self._orphan_cleanup_error

    @property
    def rollback_blocked(self) -> bool:
        return self._rollback_blocked

    @property
    def rollback_error(self) -> str:
        return self._rollback_error

    def _build_rule_entries(
        self,
        procs_by_key: dict[str, str],
    ) -> list[dict[str, str]]:
        by_key = (
            {_rule_key(r.get("process", "")): dict(r) for r in self._unremovable_rules}
            if self._unremovable_rules
            else {}
        )
        out: list[dict[str, str]] = []
        for k, proc in sorted(procs_by_key.items()):
            entry = dict(by_key.get(k) or {"process": proc})
            entry.setdefault("process", proc)
            proxy_name = entry.get("proxy") or self._temp_rule_proxies.get(k, "")
            if proxy_name:
                entry["proxy"] = proxy_name
            out.append(entry)
        return out

    def remaining_temp_rules(self) -> list[dict[str, str]]:
        """Return temporary rules of this run and orphaned ones that are still present."""
        merged = dict(self._orphan_rule_processes)
        merged.update(self._temp_rule_processes)
        return self._build_rule_entries(merged)

    def format_manual_cleanup_hint(self) -> str:
        """Human-readable instructions for removing leftover temporary rules in Ashgate UI."""
        rules = self.remaining_temp_rules()
        if not rules:
            return ""
        items = ", ".join(
            f"{r['process']}" + (f" (прокси «{r['proxy']}»)" if r.get("proxy") else "")
            for r in rules
        )
        return (
            f"Удалите вручную в Ashgate UI (Приложения / Правила) оставшиеся временные правила: {items}. "
            f"Файл отслеживания сохранён: {self.temp_rules_path}"
        )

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

        persisted_procs, persisted_prior = self._load_persisted_temp_entries()
        for key, proc in persisted_procs.items():
            # Entries written by this same run must not be reclassified as orphans.
            if key not in self._temp_rule_processes:
                self._orphan_rule_processes.setdefault(key, proc)
                if key in persisted_prior:
                    self._orphan_prior_rules.setdefault(
                        key, copy.deepcopy(persisted_prior[key])
                    )

        self._initialized = True
        self._install_safety_nets()
        self._cleanup_orphan_rules(cfg)
        if self._orphan_rule_processes:
            self._restored = False
        return copy.deepcopy(cfg)

    def _clear_verified_keys(
        self,
        verified_keys: set[str],
        targets: dict[str, str],
        prior_map: dict[str, list[dict[str, Any]]],
        removed: list[dict[str, str]],
        restored_prior: list[dict[str, str]],
    ) -> None:
        for key in sorted(verified_keys):
            proc = targets.pop(key, "")
            proxy_name = self._temp_rule_proxies.pop(key, "")
            self._temp_rule_processes.pop(key, None)
            self._orphan_rule_processes.pop(key, None)
            had_prior = bool(prior_map.get(key))
            prior_map.pop(key, None)
            self._prior_rules.pop(key, None)
            self._orphan_prior_rules.pop(key, None)
            item: dict[str, str] = {"process": proc}
            if proxy_name:
                item["proxy"] = proxy_name
            if had_prior:
                restored_prior.append(item)
            else:
                removed.append(item)
        self._save_persisted_temp_rules()

    def _verify_and_commit_keys(
        self,
        targets: dict[str, str],
        prior_map: dict[str, list[dict[str, Any]]],
        live_rules: list[Any],
        removed: list[dict[str, str]],
        restored_prior: list[dict[str, str]],
    ) -> set[str]:
        verified_keys = {
            key
            for key in list(targets.keys())
            if _is_key_clean_in_rules(key, prior_map.get(key), live_rules)
        }
        if verified_keys:
            self._clear_verified_keys(
                verified_keys, targets, prior_map, removed, restored_prior
            )
        return verified_keys

    def _execute_rollback(
        self,
        *,
        targets: dict[str, str],
        prior_map: dict[str, list[dict[str, Any]]],
        retries: int,
        initial_cfg: dict[str, Any] | None = None,
        restore_sigint: bool = True,
    ) -> RestoreResult:
        with self._restore_lock:
            self._last_forbidden_exc = None
            if not targets:
                self._unremovable_rules.clear()
                self._rollback_error = ""
                if not self._temp_rule_processes and not self._orphan_rule_processes:
                    self._restored = True
                    self._delete_persisted_temp_rules()
                    if restore_sigint:
                        self._restore_sigint_handler()
                return RestoreResult(ok=True, verified=True, had_rules=False)

            if not self.api.available:
                remaining = self._build_rule_entries(targets)
                self._unremovable_rules = remaining
                self._restored = False
                self._save_persisted_temp_rules()
                hint = self.format_manual_cleanup_hint()
                msg = "API Ashgate недоступен при откате временных правил" + (
                    f". {hint}" if hint else ""
                )
                self._rollback_error = msg
                return RestoreResult(
                    ok=False,
                    verified=False,
                    had_rules=True,
                    remaining=remaining,
                    error=msg,
                )

            removed: list[dict[str, str]] = []
            restored_prior: list[dict[str, str]] = []
            attempts = max(1, int(retries))
            last_err: Exception | None = None
            use_config_fallback = self._rollback_endpoint_unsupported or not callable(
                getattr(self.api, "rollback_test_rules", None)
            )

            for attempt in range(attempts):
                try:
                    # Inspect current live rules first so targets already absent/restored
                    # (e.g. a write-ahead entry whose POST timed out before reaching server)
                    # are cleaned up without sending them to /api/test/rules/rollback.
                    pre_cfg = (
                        initial_cfg
                        if (initial_cfg is not None and attempt == 0)
                        else self.current_config()
                    )
                    pre_rules = list(pre_cfg.get("rules") or [])
                    self._verify_and_commit_keys(
                        targets, prior_map, pre_rules, removed, restored_prior
                    )
                    if not targets:
                        self._unremovable_rules.clear()
                        self._rollback_error = ""
                        if not self._temp_rule_processes and not self._orphan_rule_processes:
                            self._restored = True
                            self._delete_persisted_temp_rules()
                            if restore_sigint:
                                self._restore_sigint_handler()
                        return RestoreResult(
                            ok=True,
                            verified=True,
                            had_rules=True,
                            removed=removed,
                            restored_prior=restored_prior,
                        )

                    # 1. Preferred path: POST /api/test/rules/rollback (handles killSwitch=true & restarts)
                    if not use_config_fallback:
                        rollback_fn = getattr(self.api, "rollback_test_rules")
                        try:
                            rollback_fn(processes=list(targets.values()))
                            # Mandatory post-POST verification via fresh GET /api/state
                            live_cfg = self.current_config()
                            live_rules = list(live_cfg.get("rules") or [])
                            self._verify_and_commit_keys(
                                targets, prior_map, live_rules, removed, restored_prior
                            )
                            if not targets:
                                self._unremovable_rules.clear()
                                self._rollback_blocked = False
                                self._rollback_error = ""
                                if not self._temp_rule_processes and not self._orphan_rule_processes:
                                    self._restored = True
                                    self._delete_persisted_temp_rules()
                                    if restore_sigint:
                                        self._restore_sigint_handler()
                                return RestoreResult(
                                    ok=True,
                                    verified=True,
                                    had_rules=True,
                                    removed=removed,
                                    restored_prior=restored_prior,
                                )
                            # Check if server removed temp rule but did not restore saved prior_rules;
                            # fallback to POST /api/config can re-insert prior_rules cleanly.
                            missing_prior = any(
                                prior_map.get(k)
                                and not any(
                                    isinstance(r, dict)
                                    and _rule_key(str(r.get("process") or "")) == k
                                    for r in live_rules
                                )
                                for k in targets
                            )
                            if missing_prior:
                                use_config_fallback = True
                            else:
                                last_err = RuntimeError(
                                    "После POST /api/test/rules/rollback правила остались в GET /api/state"
                                )
                                if attempt + 1 < attempts:
                                    time.sleep(0.35 * (attempt + 1))
                                continue
                        except APIError as exc:
                            is_endpoint_missing = exc.status in (404, 405) or (
                                exc.status == 403
                                and not (
                                    isinstance(exc.data, dict) and "forbidden" in exc.data
                                )
                            )
                            if is_endpoint_missing:
                                self._rollback_endpoint_unsupported = True
                                use_config_fallback = True
                            elif exc.is_forbidden:
                                return self._handle_forbidden_rollback(
                                    exc,
                                    targets=targets,
                                    removed=removed,
                                    restored_prior=restored_prior,
                                    restore_sigint=restore_sigint,
                                    path=exc.path or "/api/test/rules/rollback",
                                )
                            else:
                                last_err = exc
                                if attempt + 1 < attempts:
                                    time.sleep(0.5 * (attempt + 1))
                                continue

                    # 2. Fallback path: edit rules from pre_cfg (or fresh state) -> POST /api/config
                    cfg = copy.deepcopy(pre_cfg)
                    rules = list(cfg.get("rules") or [])
                    pre_post_proxies = copy.deepcopy(cfg.get("proxies"))
                    cfg["rules"] = _apply_rollback_to_rules(
                        rules, set(targets.keys()), prior_map
                    )
                    try:
                        self.apply_config(cfg)
                    except APIError as exc:
                        if exc.is_forbidden:
                            # If proxies changed concurrently (e.g. subscription refresh between GET and POST),
                            # fetch fresh state and retry; otherwise it is a deterministic 403 rejection.
                            proxies_changed = False
                            try:
                                fresh_cfg = self.current_config()
                                proxies_changed = fresh_cfg.get("proxies") != pre_post_proxies
                            except Exception:
                                proxies_changed = False
                            if proxies_changed and attempt + 1 < attempts:
                                last_err = exc
                                time.sleep(0.2 * (attempt + 1))
                                continue
                            return self._handle_forbidden_rollback(
                                exc,
                                targets=targets,
                                removed=removed,
                                restored_prior=restored_prior,
                                restore_sigint=restore_sigint,
                                path=exc.path or "/api/config",
                            )
                        raise

                    # Mandatory post-POST verification via fresh GET /api/state
                    verify_cfg = self.current_config()
                    verify_rules = list(verify_cfg.get("rules") or [])
                    self._verify_and_commit_keys(
                        targets, prior_map, verify_rules, removed, restored_prior
                    )
                    if not targets:
                        self._unremovable_rules.clear()
                        self._rollback_blocked = False
                        self._rollback_error = ""
                        if not self._temp_rule_processes and not self._orphan_rule_processes:
                            self._restored = True
                            self._delete_persisted_temp_rules()
                            if restore_sigint:
                                self._restore_sigint_handler()
                        return RestoreResult(
                            ok=True,
                            verified=True,
                            had_rules=True,
                            removed=removed,
                            restored_prior=restored_prior,
                        )

                    last_err = RuntimeError(
                        "После POST /api/config правила остались в конфигурации Ashgate при проверке GET /api/state"
                    )
                    if attempt + 1 < attempts:
                        time.sleep(0.5 * (attempt + 1))

                except Exception as exc:
                    last_err = exc
                    if attempt + 1 < attempts:
                        time.sleep(0.5 * (attempt + 1))

            remaining = self._build_rule_entries(targets)
            self._unremovable_rules = remaining
            self._restored = False
            self._save_persisted_temp_rules()
            hint = self.format_manual_cleanup_hint()
            err_detail = (
                self.masker.mask_text(str(last_err))
                if last_err is not None
                else "временные правила остались в конфигурации Ashgate"
            )
            msg = (
                f"Не удалось удалить временные правила стенда после {attempts} попыток: "
                f"{err_detail}" + (f". {hint}" if hint else "")
            )
            self._rollback_error = msg
            return RestoreResult(
                ok=False,
                verified=False,
                had_rules=True,
                removed=removed,
                restored_prior=restored_prior,
                remaining=remaining,
                error=msg,
            )

    def _handle_forbidden_rollback(
        self,
        exc: APIError,
        *,
        targets: dict[str, str],
        removed: list[dict[str, str]],
        restored_prior: list[dict[str, str]],
        restore_sigint: bool,
        path: str,
    ) -> RestoreResult:
        self._rollback_blocked = True
        self._restored = False
        self._save_persisted_temp_rules()
        remaining = self._build_rule_entries(targets)
        self._unremovable_rules = remaining
        hint = self.format_manual_cleanup_hint()
        msg = (
            "Откат временных правил отклонён сервером Ashgate (HTTP 403 forbidden: "
            "ограничение тестового токена, например попытка удалить правило с killSwitch=true "
            "или отказ при повторной записи). "
            f"Детали: {self.masker.mask_text(exc.message)}"
            + (f". {hint}" if hint else "")
        )
        self._rollback_error = msg
        self._last_forbidden_exc = ConfigForbiddenError(
            msg,
            path=path,
            method=exc.method or "POST",
        )
        if restore_sigint:
            self._restore_sigint_handler()
        return RestoreResult(
            ok=False,
            verified=False,
            had_rules=True,
            removed=removed,
            restored_prior=restored_prior,
            remaining=remaining,
            error=msg,
        )

    def _cleanup_orphan_rules(self, cfg: dict[str, Any]) -> None:
        """Try to remove temporary rules left by previous, unclean runs.

        Orphans are never counted as rules of the current run. When removal is
        impossible (e.g. HTTP 403 from the test token) they stay tracked,
        ``_rollback_blocked`` is marked on 403, and ``orphan_cleanup_error``
        plus ``format_manual_cleanup_hint()`` tell the operator what to delete.
        """
        if not self._orphan_rule_processes:
            return
        targets = dict(self._orphan_rule_processes)
        prior_map = {
            k: copy.deepcopy(v) for k, v in self._orphan_prior_rules.items()
        }
        res = self._execute_rollback(
            targets=targets,
            prior_map=prior_map,
            retries=1,
            initial_cfg=cfg,
            restore_sigint=False,
        )
        if res.ok:
            self._orphan_rule_processes.clear()
            self._orphan_prior_rules.clear()
            self._orphan_cleanup_error = ""
            self._save_persisted_temp_rules()
            try:
                cfg["rules"] = self.current_config().get("rules", [])
            except Exception:
                pass
            return

        self._orphan_cleanup_error = (
            "Не удалось удалить осиротевшие временные правила прошлых запусков: "
            f"{self.masker.mask_text(res.error)}"
        )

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

    def _remove_or_restore_target_from_live_config(self, norm_target: str) -> dict[str, Any]:
        cfg = self.current_config()
        rules = list(cfg.get("rules") or [])
        prior_for_target = self._prior_rules.get(norm_target)
        has_target = any(
            isinstance(r, dict) and _rule_key(str(r.get("process") or "")) == norm_target
            for r in rules
        )
        if has_target or prior_for_target:
            cfg["rules"] = _apply_rollback_to_rules(
                rules,
                {norm_target},
                {norm_target: prior_for_target} if prior_for_target else {},
            )
            return self.apply_config(cfg)
        return {"ok": True}

    def add_temp_proxy_rule(
        self,
        exe_path: str,
        proxy_name: str,
        *,
        children: bool = False,
        kill_switch: bool = False,
        label: str = "stress-temp",
        tcp_only: bool = False,
        verify_removable: bool = False,
    ) -> dict[str, Any]:
        """Append a temporary enabled proxy rule for exe_path without touching non-rule sections.

        Persists the target (and any displaced prior user rule) atomically in
        .runtime/temp_rules.json BEFORE sending POST /api/config.
        When ``verify_removable=True``, performs a round-trip removability check immediately
        after the first write while keeping the write-ahead record on disk continuously.
        """
        del label  # kept for backwards-compatible signature
        if self._rollback_blocked:
            hint = self.format_manual_cleanup_hint()
            raise ConfigForbiddenError(
                "Откат предыдущего временного правила уже был отклонён сервером (HTTP 403); "
                "добавление новых временных правил заблокировано во избежание накопления мусора. "
                + hint,
                path="/api/config",
                method="POST",
            )
        self._install_safety_nets()
        cfg = self.current_config()
        rules = list(cfg.get("rules") or [])
        norm_target = _rule_key(exe_path)
        if not norm_target:
            raise ValueError("exe_path must not be empty")

        # Snapshot previous tracking state so a confirmed client-side 4xx rejection
        # can roll back the write-ahead disk record cleanly.
        had_prev_temp = norm_target in self._temp_rule_processes
        prev_proc = self._temp_rule_processes.get(norm_target)
        prev_proxy = self._temp_rule_proxies.get(norm_target)
        had_prev_prior = norm_target in self._prior_rules
        prev_prior = copy.deepcopy(self._prior_rules.get(norm_target))
        had_prev_orphan = norm_target in self._orphan_rule_processes
        prev_orphan_proc = self._orphan_rule_processes.get(norm_target)
        prev_orphan_prior = copy.deepcopy(self._orphan_prior_rules.get(norm_target))
        prev_restored = self._restored

        # Save user's prior rules ONLY on first replacement of norm_target;
        # never overwrite saved prior_rules with our own temporary rule on repeat calls.
        if not had_prev_temp and not had_prev_prior:
            if norm_target in self._orphan_prior_rules:
                self._prior_rules[norm_target] = copy.deepcopy(
                    self._orphan_prior_rules.pop(norm_target)
                )
                self._orphan_rule_processes.pop(norm_target, None)
            else:
                self._orphan_rule_processes.pop(norm_target, None)
                matched_prior: list[dict[str, Any]] = []
                for idx, r in enumerate(rules):
                    if (
                        isinstance(r, dict)
                        and _rule_key(str(r.get("process") or "")) == norm_target
                    ):
                        matched_prior.append(
                            {"index": idx, "rule": copy.deepcopy(r)}
                        )
                if matched_prior:
                    self._prior_rules[norm_target] = matched_prior

        def _revert_write_ahead() -> None:
            if had_prev_temp and prev_proc is not None:
                self._temp_rule_processes[norm_target] = prev_proc
                if prev_proxy is not None:
                    self._temp_rule_proxies[norm_target] = prev_proxy
            else:
                self._temp_rule_processes.pop(norm_target, None)
                self._temp_rule_proxies.pop(norm_target, None)
            if had_prev_prior and prev_prior is not None:
                self._prior_rules[norm_target] = prev_prior
            else:
                self._prior_rules.pop(norm_target, None)
            if had_prev_orphan and prev_orphan_proc is not None:
                self._orphan_rule_processes[norm_target] = prev_orphan_proc
                if prev_orphan_prior is not None:
                    self._orphan_prior_rules[norm_target] = prev_orphan_prior
            self._restored = prev_restored
            self._save_persisted_temp_rules()

        def _confirm_temp_rule_absent_on_server() -> bool:
            try:
                live_cfg = self.current_config()
            except Exception:
                return False
            live_rules = list(live_cfg.get("rules") or [])
            return _is_key_clean_in_rules(
                norm_target, self._prior_rules.get(norm_target), live_rules
            )

        def _build_rules_with_temp(base_rules: list[Any]) -> list[Any]:
            filtered: list[Any] = []
            for r in base_rules:
                if (
                    isinstance(r, dict)
                    and _rule_key(str(r.get("process") or "")) == norm_target
                ):
                    continue
                filtered.append(r)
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
            filtered.append(new_rule)
            return filtered

        # Write-ahead: record in memory and atomically on disk BEFORE POST /api/config.
        self._temp_rule_processes[norm_target] = exe_path
        self._temp_rule_proxies[norm_target] = proxy_name
        self._restored = False
        self._save_persisted_temp_rules()

        cfg["rules"] = _build_rules_with_temp(rules)
        try:
            result = self.apply_config(cfg)
        except APIError as exc:
            if 400 <= exc.status < 500 and _confirm_temp_rule_absent_on_server():
                _revert_write_ahead()
            raise

        self._ever_added_temp_rules = True
        had_prior_rule = bool(self._prior_rules.get(norm_target))

        if verify_removable and not had_prior_rule:
            # Verify immediately that we can read fresh state and remove this exact rule.
            # Keep the record in memory & temp_rules.json continuously across remove -> re-add!
            try:
                self._remove_or_restore_target_from_live_config(norm_target)
            except APIError as exc:
                if exc.is_forbidden:
                    self._rollback_blocked = True
                    self._unremovable_rules = self.remaining_temp_rules()
                    hint = self.format_manual_cleanup_hint()
                    msg = (
                        "Проверка обратимости не пройдена: сервер Ashgate отклонил удаление "
                        "только что добавленного временного правила (HTTP 403 forbidden). "
                        f"Детали: {self.masker.mask_text(exc.message)}. {hint}"
                    )
                    self._rollback_error = msg
                    raise ConfigForbiddenError(
                        msg,
                        path=exc.path or "/api/config",
                        method=exc.method or "POST",
                    ) from exc
                raise

            try:
                cfg2 = self.current_config()
                cfg2["rules"] = _build_rules_with_temp(list(cfg2.get("rules") or []))
                result = self.apply_config(cfg2)
            except APIError as exc:
                if 400 <= exc.status < 500 and _confirm_temp_rule_absent_on_server():
                    # Removal succeeded above and server rejected re-add before applying,
                    # so Ashgate config stays clean; clean up write-ahead tracking too.
                    self._temp_rule_processes.pop(norm_target, None)
                    self._temp_rule_proxies.pop(norm_target, None)
                    self._prior_rules.pop(norm_target, None)
                    if not self._temp_rule_processes and not self._orphan_rule_processes:
                        self._restored = True
                    self._save_persisted_temp_rules()
                if exc.is_forbidden:
                    raise ConfigForbiddenError(
                        "Проверка обратимости выявила отказ при повторной записи правила после отката "
                        "(HTTP 403 forbidden — правило не оставлено в конфиге Ashgate). "
                        f"Детали: {self.masker.mask_text(exc.message)}",
                        path=exc.path or "/api/config",
                        method=exc.method or "POST",
                    ) from exc
                raise

            self._temp_rule_processes[norm_target] = exe_path
            self._temp_rule_proxies[norm_target] = proxy_name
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

    def restore_detailed(self, retries: int = 3) -> RestoreResult:
        """Roll back temporary rules and return a verified RestoreResult without raising."""
        with self._restore_lock:
            persisted_procs, persisted_prior = self._load_persisted_temp_entries()
            targets = dict(persisted_procs)
            targets.update(self._orphan_rule_processes)
            targets.update(self._temp_rule_processes)

            prior_map: dict[str, list[dict[str, Any]]] = {
                k: copy.deepcopy(v) for k, v in persisted_prior.items() if v
            }
            for k, v in self._orphan_prior_rules.items():
                if v:
                    prior_map[k] = copy.deepcopy(v)
            for k, v in self._prior_rules.items():
                if v:
                    prior_map[k] = copy.deepcopy(v)

            res = self._execute_rollback(
                targets=targets,
                prior_map=prior_map,
                retries=retries,
                initial_cfg=None,
                restore_sigint=True,
            )
            if res.had_rules or self._last_restore_result is None:
                self._last_restore_result = res
            return res

    def restore(self, retries: int = 3) -> bool:
        """Remove only stress-harness temporary rules from live config and clean up state file.

        Returns True when rollback is verified clean (or nothing was pending), False when
        API is unavailable or post-POST verification did not confirm removal.
        Raises ConfigForbiddenError on deterministic HTTP 403 policy rejection.
        """
        res = self.restore_detailed(retries=retries)
        if res.ok:
            return True
        if self._last_forbidden_exc is not None:
            raise self._last_forbidden_exc
        return False


__all__ = [
    "ConfigForbiddenError",
    "ConfigGuard",
    "PublishedPortUnavailableError",
    "RestoreResult",
]
