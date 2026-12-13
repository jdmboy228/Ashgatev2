"""Comprehensive tests for Tasks 1-4: reliable rule rollback, honest failure reporting,
user rule preservation, and /api/test/rules/rollback + killSwitch recovery.
"""

from __future__ import annotations

import copy
import io
import json
import logging
import os
import random
import signal
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

STRESS_ROOT = Path(__file__).resolve().parents[1]
if str(STRESS_ROOT) not in sys.path:
    sys.path.insert(0, str(STRESS_ROOT))

from stress import cli  # noqa: E402
from stress.api_client import APIError, AshgateAPIClient  # noqa: E402
from stress.config_backup import (  # noqa: E402
    ConfigForbiddenError,
    ConfigGuard,
    RestoreResult,
    _rule_key,
)
from stress.console_ui import ConsoleUI  # noqa: E402
from stress.leak_detector import LeakDetector  # noqa: E402
from stress.logs_watcher import LogWatcher  # noqa: E402
from stress.models import Capabilities, RunMetadata, ScenarioResult, Status, utc_now_iso  # noqa: E402
from stress.report_builder import ReportBuilder  # noqa: E402
from stress.rubypass_local import RuBypassLocal  # noqa: E402
from stress.sanitizer import SecretMasker  # noqa: E402
from stress.scenarios.base import RunContext  # noqa: E402
from stress.scenarios.killswitch_test import KillSwitchScenario  # noqa: E402
from stress.state_store import StateStore  # noqa: E402
from stress.target_discovery import TargetDiscovery  # noqa: E402

from test_test_token_compat import (  # noqa: E402
    _FakeAshgate0928Server,
    _apply_defaults,
    _extract_proxies_extra_raw,
    _make_synthetic_config,
    _make_test_token_client,
)


class _FakeAshgateRollbackServer(_FakeAshgate0928Server):
    """Fake Ashgate server implementing /api/test/rules/rollback and test-token rule ownership."""

    def __init__(
        self,
        *,
        cfg: dict[str, Any],
        extra_raw_by_proxy: dict[str, str],
        ownership_registry: dict[str, dict[str, Any]] | None = None,
        bridges: dict[str, dict[str, Any]] | None = None,
        jsonl_path: Path | None = None,
        ui_token: str = "ui-token-synthetic-0001",
        test_token: str = "test-token-synthetic-0002",
        return_404_on_rollback: bool = False,
        drop_removals_count: int = 0,
        mutate_sub_on_config_post_once: bool = False,
    ) -> None:
        super().__init__(
            cfg=cfg,
            extra_raw_by_proxy=extra_raw_by_proxy,
            bridges=bridges,
            jsonl_path=jsonl_path,
            ui_token=ui_token,
            test_token=test_token,
        )
        self.ownership_registry: dict[str, dict[str, Any]] = copy.deepcopy(
            ownership_registry or {}
        )
        self.return_404_on_rollback = return_404_on_rollback
        self.drop_removals_count = drop_removals_count
        self.mutate_sub_on_config_post_once = mutate_sub_on_config_post_once
        self.rollback_endpoint_calls = 0

    def __enter__(self) -> _FakeAshgateRollbackServer:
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
                if auth == "none":
                    srv.forbidden_calls += 1
                    self._send(403, b"forbidden\n", "text/plain; charset=utf-8")
                    return
                if path == "/api/state":
                    with srv._lock:
                        payload = srv._serialize_state_go_style()
                    self._send(200, payload)
                    return
                self._send(404, b'{"error":"not found"}')

            def do_POST(self) -> None:
                parsed = urllib.parse.urlparse(self.path)
                path = parsed.path
                auth = self._auth()
                if auth == "none":
                    srv.forbidden_calls += 1
                    self._send(403, b"forbidden\n", "text/plain; charset=utf-8")
                    return
                length = int(self.headers.get("Content-Length") or "0")
                raw_text = self.rfile.read(length).decode("utf-8")
                op_id = self.headers.get("X-Ashgate-Op-ID") or "op-test"

                if path == "/api/test/rules/rollback":
                    with srv._lock:
                        srv.rollback_endpoint_calls += 1
                        if srv.return_404_on_rollback:
                            self._send(404, b'{"error":"not found"}')
                            return
                        body = json.loads(raw_text) if raw_text.strip() else {}
                        req_procs = body.get("processes")
                        if req_procs:
                            target_keys = [_rule_key(str(p)) for p in req_procs if _rule_key(str(p))]
                        else:
                            target_keys = list(srv.ownership_registry.keys())

                        forbidden = [
                            k for k in target_keys if k not in srv.ownership_registry
                        ]
                        if forbidden:
                            srv.forbidden_calls += 1
                            resp = {
                                "ok": False,
                                "error": f"forbidden: rules not owned by test token: {forbidden}",
                                "forbidden": forbidden,
                                "removed": [],
                                "restored": [],
                                "remaining": forbidden,
                            }
                            self._send(403, json.dumps(resp).encode("utf-8"))
                            return

                        if srv.drop_removals_count > 0:
                            srv.drop_removals_count -= 1
                            resp = {
                                "ok": True,
                                "removed": [],
                                "restored": [],
                                "remaining": target_keys,
                            }
                            self._send(200, json.dumps(resp).encode("utf-8"))
                            return

                        removed: list[str] = []
                        restored: list[str] = []
                        target_set = set(target_keys)
                        base_rules = [
                            r
                            for r in (srv.cfg.get("rules") or [])
                            if not (
                                isinstance(r, dict)
                                and _rule_key(str(r.get("process") or "")) in target_set
                            )
                        ]
                        to_insert: list[tuple[int, dict[str, Any]]] = []
                        for k in target_keys:
                            rec = srv.ownership_registry.pop(k, None)
                            if rec and rec.get("prior_rules"):
                                for pr in rec["prior_rules"]:
                                    to_insert.append((int(pr["index"]), copy.deepcopy(pr["rule"])))
                                restored.append(k)
                            else:
                                removed.append(k)
                        to_insert.sort(key=lambda item: item[0])
                        for idx, pr_rule in to_insert:
                            if idx <= len(base_rules):
                                base_rules.insert(max(0, idx), pr_rule)
                            else:
                                base_rules.append(pr_rule)
                        srv.cfg["rules"] = base_rules
                        resp = {
                            "ok": True,
                            "removed": removed,
                            "restored": restored,
                            "remaining": [],
                        }
                        self._send(200, json.dumps(resp).encode("utf-8"))
                        return

                if path == "/api/config":
                    with srv._lock:
                        srv.post_config_calls += 1
                        if srv.mutate_sub_on_config_post_once:
                            srv.mutate_sub_on_config_post_once = False
                            for p in srv.cfg.get("proxies") or []:
                                if isinstance(p.get("subscription"), dict):
                                    p["subscription"]["checkedAt"] = "2026-12-01T12:05:00Z"
                            srv.forbidden_calls += 1
                            self._send(403, b'{"error":"forbidden: proxies modified"}')
                            return

                        body = json.loads(raw_text)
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
                            self._send(403, b'{"error":"forbidden"}')
                            return

                        if srv.drop_removals_count > 0 and len(nxt.get("rules") or []) < len(
                            old.get("rules") or []
                        ):
                            srv.drop_removals_count -= 1
                            self._send(200, b'{"ok":true}')
                            return

                        # Track newly added or replaced rules under test token ownership
                        if auth == "test":
                            old_by_key: dict[str, list[dict[str, Any]]] = {}
                            for idx, r in enumerate(old.get("rules") or []):
                                if isinstance(r, dict):
                                    rk = _rule_key(str(r.get("process") or ""))
                                    old_by_key.setdefault(rk, []).append(
                                        {"index": idx, "rule": copy.deepcopy(r)}
                                    )
                            nxt_by_key: dict[str, list[dict[str, Any]]] = {}
                            for r in nxt.get("rules") or []:
                                if isinstance(r, dict):
                                    rk = _rule_key(str(r.get("process") or ""))
                                    nxt_by_key.setdefault(rk, []).append(r)
                            for rk, rlist in nxt_by_key.items():
                                if rk in srv.ownership_registry:
                                    continue
                                prev_list = old_by_key.get(rk) or []
                                prev_rules_only = [p["rule"] for p in prev_list]
                                if rlist != prev_rules_only:
                                    srv.ownership_registry[rk] = {
                                        "prior_rules": prev_list,
                                    }
                            for rk in list(srv.ownership_registry.keys()):
                                if rk not in nxt_by_key and not srv.ownership_registry[rk].get(
                                    "prior_rules"
                                ):
                                    srv.ownership_registry.pop(rk, None)

                        srv.cfg = nxt
                        self._send(200, b'{"ok":true}')
                        return

                self._send(200, b'{"ok":true}')

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = self._httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self


# ---------------------------------------------------------------------------
# Task 1 tests
# ---------------------------------------------------------------------------


def test_rule_key_canonicalization_windows_paths_and_rollback(tmp_path: Path) -> None:
    assert _rule_key('  "C:/Synthetic//App/Client.EXE/"  ') == r"c:\synthetic\app\client.exe"
    assert _rule_key(r"C:\Synthetic\App\client.exe") == r"c:\synthetic\app\client.exe"
    assert _rule_key(r"\\Server\Share\\SubDir\app.exe\\") == r"\\server\share\subdir\app.exe"
    assert _rule_key("//Server/Share/SubDir/app.exe") == r"\\server\share\subdir\app.exe"
    assert _rule_key('  "Chrome.EXE" ') == "chrome.exe"

    # End-to-end: server stores mixed slashes/case, ConfigGuard still finds and removes it
    cfg, raw_extras = _make_synthetic_config(socks_port=0, kill_switch=False)
    with _FakeAshgateRollbackServer(cfg=cfg, extra_raw_by_proxy=raw_extras) as srv:
        masker = SecretMasker()
        client = _make_test_token_client(srv, masker)
        guard = ConfigGuard(
            client, backup_dir=tmp_path / ".runtime", masker=masker, install_signal_hook=False
        )
        guard.backup()
        guard.add_temp_proxy_rule("C:/Synthetic//MixedCase/Client.EXE", "vless-xhttp-synth")
        # Mutate stored process string on server to backslash + different casing
        for r in srv.cfg["rules"]:
            if "client.exe" in r["process"].lower():
                r["process"] = r"c:\synthetic\mixedcase\client.exe"
        res = guard.restore_detailed(retries=2)
        assert res.ok is True
        assert res.verified is True
        assert all("client.exe" not in r["process"].lower() for r in srv.cfg["rules"])


def test_proxies_cache_thread_safety_with_concurrent_get_state(tmp_path: Path) -> None:
    cfg, raw_extras = _make_synthetic_config(socks_port=0, kill_switch=True)
    with _FakeAshgate0928Server(cfg=cfg, extra_raw_by_proxy=raw_extras) as srv:
        masker = SecretMasker()
        client = _make_test_token_client(srv, masker)
        guard = ConfigGuard(
            client, backup_dir=tmp_path / ".runtime", masker=masker, install_signal_hook=False
        )
        guard.backup()

        stop_ev = threading.Event()
        errors: list[Exception] = []

        def _sampler() -> None:
            while not stop_ev.is_set():
                try:
                    client.get_state()
                except Exception as exc:
                    errors.append(exc)

        t = threading.Thread(target=_sampler, daemon=True)
        t.start()
        try:
            for i in range(6):
                guard.add_temp_proxy_rule(
                    rf"C:\synthetic\concurrent_{i}.exe",
                    "vless-xhttp-synth",
                    verify_removable=(i == 0),
                )
            assert guard.restore(retries=3) is True
        finally:
            stop_ev.set()
            t.join(timeout=3.0)

        assert not errors
        assert srv.forbidden_calls == 0
        assert [r["process"] for r in srv.cfg["rules"]] == ["protected-browser.exe"]

        # Deterministic stale-GET-during-POST race check:
        # A get_state() that started BEFORE post_config() must not re-seed _last_proxies_cache
        # after post_config() completes.
        state = client.get_state()
        assert client._last_proxies_cache is not None
        orig_request_raw = client._request_raw
        get_entered = threading.Event()
        post_done = threading.Event()

        def _racy_request_raw(method: str, path: str, body: Any = None, **kwargs: Any) -> Any:
            if method == "GET" and path.startswith("/api/state"):
                res = orig_request_raw(method, path, body, **kwargs)
                get_entered.set()
                post_done.wait(timeout=3.0)
                return res
            return orig_request_raw(method, path, body, **kwargs)

        client._request_raw = _racy_request_raw  # type: ignore[method-assign]
        t2 = threading.Thread(target=client.get_state, daemon=True)
        t2.start()
        assert get_entered.wait(timeout=3.0)
        client._request_raw = orig_request_raw  # type: ignore[method-assign]
        client.post_config(copy.deepcopy(state["config"]))
        assert client._last_proxies_cache is None
        post_done.set()
        t2.join(timeout=3.0)
        assert client._last_proxies_cache is None


def test_restore_retries_403_when_proxies_updated_between_get_and_post(tmp_path: Path) -> None:
    cfg, raw_extras = _make_synthetic_config(socks_port=0, kill_switch=False)
    with _FakeAshgateRollbackServer(
        cfg=cfg,
        extra_raw_by_proxy=raw_extras,
        return_404_on_rollback=True,
    ) as srv:
        masker = SecretMasker()
        client = _make_test_token_client(srv, masker)
        guard = ConfigGuard(
            client, backup_dir=tmp_path / ".runtime", masker=masker, install_signal_hook=False
        )
        guard.backup()
        guard.add_temp_proxy_rule(r"C:\synthetic\sub_race.exe", "vless-xhttp-synth")

        # Simulate subscription updating between GET and POST during restore
        srv.mutate_sub_on_config_post_once = True
        srv.post_config_calls = 0

        res = guard.restore_detailed(retries=3)
        assert res.ok is True
        assert res.verified is True
        assert srv.post_config_calls == 2
        assert all("sub_race.exe" not in r["process"].lower() for r in srv.cfg["rules"])


def test_write_ahead_atomic_temp_rules_and_verify_removable_no_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    cfg, raw_extras = _make_synthetic_config(socks_port=0, kill_switch=False)
    runtime_dir = tmp_path / ".runtime"
    temp_file = runtime_dir / "temp_rules.json"

    with _FakeAshgateRollbackServer(cfg=cfg, extra_raw_by_proxy=raw_extras) as srv:
        masker = SecretMasker()
        client = _make_test_token_client(srv, masker)
        guard = ConfigGuard(
            client, backup_dir=runtime_dir, masker=masker, install_signal_hook=False
        )
        guard.backup()

        # 1. Verify write-ahead: temp_rules.json already exists BEFORE post_config finishes,
        # and is NEVER deleted during verify_removable=True between remove and re-add.
        saw_temp_file_on_each_post: list[bool] = []
        unlink_calls = 0
        orig_post = client.post_config
        orig_delete = guard._delete_persisted_temp_rules

        def _spy_delete() -> None:
            nonlocal unlink_calls
            unlink_calls += 1
            orig_delete()

        def _spy_post(cfg_arg: dict[str, Any], *, autostart: bool | None = None) -> dict[str, Any]:
            saw_temp_file_on_each_post.append(
                temp_file.is_file() and "wa_client.exe" in temp_file.read_text(encoding="utf-8")
            )
            return orig_post(cfg_arg, autostart=autostart)

        monkeypatch.setattr(guard, "_delete_persisted_temp_rules", _spy_delete)
        monkeypatch.setattr(client, "post_config", _spy_post)

        guard.add_temp_proxy_rule(
            r"C:\synthetic\wa_client.exe",
            "vless-xhttp-synth",
            verify_removable=True,
        )
        assert saw_temp_file_on_each_post == [True, True, True]
        assert unlink_calls == 0

        # 2. Network timeout during add leaves write-ahead record on disk for later recovery
        monkeypatch.setattr(client, "post_config", _spy_post)

        def _timeout_post(*args: Any, **kwargs: Any) -> dict[str, Any]:
            raise TimeoutError("simulated timeout")

        monkeypatch.setattr(client, "post_config", _timeout_post)
        with pytest.raises(TimeoutError):
            guard.add_temp_proxy_rule(r"C:\synthetic\timeout_client.exe", "vless-xhttp-synth")
        assert "timeout_client.exe" in temp_file.read_text(encoding="utf-8")

        # 3. 403 rejection when rule was NOT applied reverts write-ahead entry
        def _reject_403(*args: Any, **kwargs: Any) -> dict[str, Any]:
            raise APIError(403, "forbidden", path="/api/config", method="POST")

        monkeypatch.setattr(client, "post_config", _reject_403)
        with pytest.raises(ConfigForbiddenError):
            guard.add_temp_proxy_rule(r"C:\synthetic\rejected_client.exe", "vless-xhttp-synth")
        assert "rejected_client.exe" not in temp_file.read_text(encoding="utf-8")

        # Restore original post_config and clean up remaining rules
        monkeypatch.setattr(client, "post_config", orig_post)
        assert guard.restore(retries=2) is True
        assert not temp_file.exists()

        # 4. Corrupted temp_rules.json logs a warning instead of failing silently
        runtime_dir.mkdir(parents=True, exist_ok=True)
        temp_file.write_text("{corrupted json", encoding="utf-8")
        with caplog.at_level(logging.WARNING, logger="stress.config_backup"):
            loaded = guard._load_persisted_temp_rules()
        assert loaded == {}
        assert any("Повреждён" in rec.message for rec in caplog.records)


def test_post_post_verification_catches_remaining_rule_and_retries_or_fails(
    tmp_path: Path,
) -> None:
    cfg, raw_extras = _make_synthetic_config(socks_port=0, kill_switch=False)
    runtime_dir = tmp_path / ".runtime"

    # Case A: 1st removal silently ignored -> 2nd attempt succeeds and verifies
    with _FakeAshgateRollbackServer(
        cfg=cfg, extra_raw_by_proxy=raw_extras, drop_removals_count=1
    ) as srv:
        masker = SecretMasker()
        client = _make_test_token_client(srv, masker)
        guard = ConfigGuard(
            client, backup_dir=runtime_dir, masker=masker, install_signal_hook=False
        )
        guard.backup()
        guard.add_temp_proxy_rule(r"C:\synthetic\sticky_once.exe", "vless-xhttp-synth")
        res = guard.restore_detailed(retries=2)
        assert res.ok is True
        assert res.verified is True
        assert srv.rollback_endpoint_calls == 2
        assert not (runtime_dir / "temp_rules.json").exists()

    # Case B: all removals silently ignored -> restore_detailed returns ok=False and keeps temp_rules.json
    cfg2, raw_extras2 = _make_synthetic_config(socks_port=0, kill_switch=False)
    runtime_dir2 = tmp_path / ".runtime2"
    with _FakeAshgateRollbackServer(
        cfg=cfg2, extra_raw_by_proxy=raw_extras2, drop_removals_count=5
    ) as srv2:
        masker2 = SecretMasker()
        client2 = _make_test_token_client(srv2, masker2)
        guard2 = ConfigGuard(
            client2, backup_dir=runtime_dir2, masker=masker2, install_signal_hook=False
        )
        guard2.backup()
        guard2.add_temp_proxy_rule(r"C:\synthetic\stuck.exe", "vless-xhttp-synth")
        res2 = guard2.restore_detailed(retries=2)
        assert res2.ok is False
        assert res2.verified is False
        assert len(res2.remaining) == 1
        assert "stuck.exe" in res2.remaining[0]["process"]
        assert (runtime_dir2 / "temp_rules.json").is_file()
        assert guard2.restore(retries=1) is False


def test_sigint_reentrant_guard_and_orphan_403_sets_rollback_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. _cleanup_orphan_rules hitting 403 sets rollback_blocked = True
    cfg, raw_extras = _make_synthetic_config(socks_port=0, kill_switch=True)
    cfg["rules"].append(
        {
            "enabled": True,
            "process": r"C:\synthetic\orphan_ks.exe",
            "action": "proxy",
            "proxy": "vless-xhttp-synth",
            "killSwitch": True,
        }
    )
    runtime_dir = tmp_path / ".runtime_orphan"
    runtime_dir.mkdir(parents=True, exist_ok=True)
    (runtime_dir / "temp_rules.json").write_text(
        json.dumps({"version": 1, "temp_rules": [{"process": r"C:\synthetic\orphan_ks.exe"}]}),
        encoding="utf-8",
    )
    with _FakeAshgate0928Server(cfg=cfg, extra_raw_by_proxy=raw_extras) as srv:
        masker = SecretMasker()
        client = _make_test_token_client(srv, masker)
        guard = ConfigGuard(
            client, backup_dir=runtime_dir, masker=masker, install_signal_hook=False
        )
        guard.backup()
        assert guard.rollback_blocked is True
        assert guard.has_orphan_temp_rules() is True

    # 2. Re-entrant SIGINT handler does not recurse or overwrite rollback error
    cfg2, raw_extras2 = _make_synthetic_config(socks_port=0, kill_switch=False)
    with _FakeAshgateRollbackServer(cfg=cfg2, extra_raw_by_proxy=raw_extras2) as srv2:
        masker2 = SecretMasker()
        client2 = _make_test_token_client(srv2, masker2)
        installed_handlers: list[Any] = []
        orig_signal = signal.signal

        def _fake_signal(sig: int, handler: Any) -> Any:
            if sig == signal.SIGINT:
                installed_handlers.append(handler)
            return signal.SIG_DFL

        monkeypatch.setattr(signal, "signal", _fake_signal)
        monkeypatch.setattr(signal, "getsignal", lambda sig: signal.SIG_DFL)
        guard2 = ConfigGuard(
            client2, backup_dir=tmp_path / ".runtime_sig", masker=masker2, install_signal_hook=True
        )
        guard2.backup()
        guard2.add_temp_proxy_rule(r"C:\synthetic\sig_client.exe", "vless-xhttp-synth")
        handler = installed_handlers[0]

        restore_calls = 0
        orig_restore_det = guard2.restore_detailed

        def _reentrant_restore(*args: Any, **kwargs: Any) -> RestoreResult:
            nonlocal restore_calls
            restore_calls += 1
            # Simulate second SIGINT arriving mid-restore
            handler(signal.SIGINT, None)
            return orig_restore_det(*args, **kwargs)

        monkeypatch.setattr(guard2, "restore_detailed", _reentrant_restore)
        with pytest.raises(KeyboardInterrupt):
            handler(signal.SIGINT, None)
        assert restore_calls == 1
        assert guard2.ever_added_temp_rules is True
        assert guard2.last_restore_result is not None
        assert guard2.last_restore_result.ok is True
        assert orig_signal is not None


# ---------------------------------------------------------------------------
# Task 2 tests
# ---------------------------------------------------------------------------


def test_restore_when_api_unavailable_reports_failure_and_keeps_temp_rules(
    tmp_path: Path,
) -> None:
    cfg, raw_extras = _make_synthetic_config(socks_port=0, kill_switch=False)
    runtime_dir = tmp_path / ".runtime"
    with _FakeAshgateRollbackServer(cfg=cfg, extra_raw_by_proxy=raw_extras) as srv:
        masker = SecretMasker()
        client = _make_test_token_client(srv, masker)
        guard = ConfigGuard(
            client, backup_dir=runtime_dir, masker=masker, install_signal_hook=False
        )
        guard.backup()
        guard.add_temp_proxy_rule(r"C:\synthetic\offline_client.exe", "vless-xhttp-synth")

        # API goes away before restore
        client.available = False
        res = guard.restore_detailed(retries=3)
        assert res.ok is False
        assert res.verified is False
        assert res.had_rules is True
        assert len(res.remaining) == 1
        assert "offline_client.exe" in res.remaining[0]["process"]
        assert "недоступен" in res.error.lower()
        assert guard.rollback_error
        assert (runtime_dir / "temp_rules.json").is_file()
        assert guard.restore(retries=1) is False


def test_cli_honest_reporting_and_non_zero_exit_when_rollback_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg, raw_extras = _make_synthetic_config(socks_port=0, kill_switch=False)
    jsonl_path = tmp_path / "logs" / "ashgate.jsonl"
    jsonl_path.parent.mkdir(parents=True, exist_ok=True)
    jsonl_path.write_text("", encoding="utf-8")

    reports_dir = tmp_path / "reports"
    state_dir = tmp_path / "state"
    runtime_dir = tmp_path / ".runtime"

    with _FakeAshgateRollbackServer(
        cfg=cfg, extra_raw_by_proxy=raw_extras, jsonl_path=jsonl_path
    ) as srv:
        monkeypatch.setattr(cli, "DEFAULT_RUNTIME_DIR", runtime_dir)
        monkeypatch.setattr("stress.scenarios.preflight.find_ashgate_pids", lambda: [4242])
        monkeypatch.setattr(
            "stress.scenarios.base.probe_direct_external_ip", lambda timeout=5.0: "198.51.100.77"
        )

        class _StubCliWorker:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                self._exe = tmp_path / "bin" / "ashgate_stress_client.exe"
                self._exe.parent.mkdir(parents=True, exist_ok=True)
                self._exe.write_bytes(b"")

            def prepare_client_exe(self, name: str = "ashgate_stress_client.exe") -> Path:
                return self._exe

            def run_job(self, exe_path: Path, job: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
                if job.get("mode") == "external_ip":
                    return {"ip": "203.0.113.10", "latency_ms": 15.0}
                return {}

            def cleanup(self) -> None:
                return

        monkeypatch.setattr(cli, "WorkerClient", _StubCliWorker)

        # Make API unavailable right after preflight adds the temp rule
        from stress.scenarios.preflight import PreflightScenario

        orig_pre_run = PreflightScenario.run

        def _pre_and_drop_api(self_sc: Any, ctx: RunContext) -> ScenarioResult:
            res = orig_pre_run(self_sc, ctx)
            ctx.api_client.available = False
            return res

        monkeypatch.setattr(PreflightScenario, "run", _pre_and_drop_api)

        parser = cli.build_parser()
        args = parser.parse_args(
            [
                "run",
                "--scenarios",
                "preflight",
                "--api-url",
                srv.base_url,
                "--api-token",
                srv.test_token,
                "--reports-dir",
                str(reports_dir),
                "--state-dir",
                str(state_dir),
                "--no-network",
            ]
        )
        exit_code = cli._execute_run_or_fuzz(args)
        assert exit_code != 0

        report_dirs = [p for p in reports_dir.iterdir() if p.is_dir()]
        assert len(report_dirs) == 1
        rdir = report_dirs[0]

        actions_text = (rdir / "actions.log").read_text(encoding="utf-8")
        assert "Временные правила стенда удалены из конфигурации Ashgate" not in actions_text
        assert "ОШИБКА отката временных правил" in actions_text
        assert "ashgate_stress_client.exe" in actions_text

        results_obj = json.loads((rdir / "results.json").read_text(encoding="utf-8"))
        assert results_obj["meta"]["exit_code"] != 0
        assert "ОТКАТ" in results_obj["meta"]["verdict"]
        assert len(results_obj["meta"]["unremovable_temp_rules"]) == 1
        assert results_obj["meta"]["config_rollback_error"]

        html_text = (rdir / "report.html").read_text(encoding="utf-8")
        assert "ОШИБКА ОТКАТА ВРЕМЕННЫХ ПРАВИЛ" in html_text
        assert "Требуется ручная очистка в Ashgate UI" in html_text

        # ConsoleUI must not print green clean verdict when rollback failed
        buf = io.StringIO()
        masker = SecretMasker()
        ui = ConsoleUI(masker=masker, console=Console(file=buf, width=220, no_color=True))
        meta_obj = RunMetadata(
            run_id="r1",
            started_at="2026-12-13T00:00:00Z",
            finished_at="2026-12-13T00:00:05Z",
            duration_sec=5.0,
            mode="run (preflight)",
            seed=1,
            replay_cmd="python -m stress run",
            scenarios_requested=["preflight"],
            ashgate_version="0.9.29",
            ashgate_build="synth",
            capabilities={},
            verdict=results_obj["meta"]["verdict"],
            total_leaks=0,
            exit_code=1,
            unremovable_temp_rules=results_obj["meta"]["unremovable_temp_rules"],
            config_rollback_error=results_obj["meta"]["config_rollback_error"],
        )
        pass_sc = ScenarioResult(
            name="preflight",
            title_ru="Предпроверка",
            status=Status.PASS,
            duration_sec=0.5,
            what_done="ok",
            expected="ok",
            actual="ok",
        )
        ui.print_summary([pass_sc], meta_obj)
        console_out = buf.getvalue()
        assert "ОШИБКА ОТКАТА ВРЕМЕННЫХ ПРАВИЛ" in console_out
        assert "Код выхода: 1" in console_out


def test_cli_reports_earlier_rollback_instead_of_not_added(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg, raw_extras = _make_synthetic_config(socks_port=0, kill_switch=False)
    jsonl_path = tmp_path / "logs" / "ashgate.jsonl"
    jsonl_path.parent.mkdir(parents=True, exist_ok=True)
    jsonl_path.write_text("", encoding="utf-8")

    reports_dir = tmp_path / "reports"
    state_dir = tmp_path / "state"
    runtime_dir = tmp_path / ".runtime"

    with _FakeAshgateRollbackServer(
        cfg=cfg, extra_raw_by_proxy=raw_extras, jsonl_path=jsonl_path
    ) as srv:
        monkeypatch.setattr(cli, "DEFAULT_RUNTIME_DIR", runtime_dir)
        monkeypatch.setattr("stress.scenarios.preflight.find_ashgate_pids", lambda: [4242])
        monkeypatch.setattr(
            "stress.scenarios.base.probe_direct_external_ip", lambda timeout=5.0: "198.51.100.77"
        )

        class _StubCliWorker:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                self._exe = tmp_path / "bin" / "ashgate_stress_client.exe"
                self._exe.parent.mkdir(parents=True, exist_ok=True)
                self._exe.write_bytes(b"")

            def prepare_client_exe(self, name: str = "ashgate_stress_client.exe") -> Path:
                return self._exe

            def run_job(self, exe_path: Path, job: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
                if job.get("mode") == "external_ip":
                    return {"ip": "203.0.113.10", "latency_ms": 15.0}
                return {}

            def cleanup(self) -> None:
                return

        monkeypatch.setattr(cli, "WorkerClient", _StubCliWorker)
        from stress.scenarios.preflight import PreflightScenario

        orig_pre_run = PreflightScenario.run

        def _pre_and_early_restore(self_sc: Any, ctx: RunContext) -> ScenarioResult:
            res = orig_pre_run(self_sc, ctx)
            assert ctx.config_guard.restore_detailed(retries=2).ok is True
            return res

        monkeypatch.setattr(PreflightScenario, "run", _pre_and_early_restore)

        parser = cli.build_parser()
        args = parser.parse_args(
            [
                "run",
                "--scenarios",
                "preflight",
                "--api-url",
                srv.base_url,
                "--api-token",
                srv.test_token,
                "--reports-dir",
                str(reports_dir),
                "--state-dir",
                str(state_dir),
                "--no-network",
            ]
        )
        exit_code = cli._execute_run_or_fuzz(args)
        assert exit_code == 0
        rdir = next(p for p in reports_dir.iterdir() if p.is_dir())
        actions_text = (rdir / "actions.log").read_text(encoding="utf-8")
        assert "Временные правила не добавлялись" not in actions_text
        assert "уже были откачены ранее" in actions_text


# ---------------------------------------------------------------------------
# Task 3 tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("use_fallback", [False, True])
def test_prior_user_rule_preserved_and_restored_across_repeat_and_crash(
    tmp_path: Path, use_fallback: bool
) -> None:
    cfg, raw_extras = _make_synthetic_config(socks_port=0, kill_switch=False)
    user_rule_0 = {
        "enabled": True,
        "process": "other-app.exe",
        "action": "proxy",
        "proxy": "vless-xhttp-synth",
        "children": False,
    }
    user_rule_1 = {
        "enabled": True,
        "process": r"C:\Users\Synth\App\my_browser.exe",
        "action": "direct",
        "children": True,
        "killSwitch": False,
    }
    user_rule_2 = {
        "enabled": True,
        "process": "another-app.exe",
        "action": "proxy",
        "proxy": "vless-xhttp-synth",
        "children": False,
    }
    cfg["rules"] = [user_rule_0, user_rule_1, user_rule_2]

    runtime_dir = tmp_path / ".runtime"
    temp_file = runtime_dir / "temp_rules.json"

    with _FakeAshgateRollbackServer(
        cfg=cfg,
        extra_raw_by_proxy=raw_extras,
        return_404_on_rollback=use_fallback,
    ) as srv:
        masker = SecretMasker()
        client = _make_test_token_client(srv, masker)
        guard = ConfigGuard(
            client, backup_dir=runtime_dir, masker=masker, install_signal_hook=False
        )
        guard.backup()

        # Replace user's direct rule using different slash/case
        guard.add_temp_proxy_rule(
            "c:/users/synth/app/my_browser.exe",
            "vless-xhttp-synth",
            children=False,
        )
        # Repeat add must NOT overwrite prior_rules with our temporary proxy rule
        guard.add_temp_proxy_rule(
            r"C:\Users\Synth\App\my_browser.exe",
            "vless-xhttp-synth",
            children=True,
        )

        # Verify temp_rules.json saved prior_rules with original index=1 and action="direct"
        disk_data = json.loads(temp_file.read_text(encoding="utf-8"))
        entries = disk_data["temp_rules"]
        assert len(entries) == 1
        assert entries[0]["prior_rules"][0]["index"] == 1
        assert entries[0]["prior_rules"][0]["rule"]["action"] == "direct"
        assert entries[0]["prior_rules"][0]["rule"]["children"] is True

        # Also add a rule with NO prior user rule: must NOT store prior_rules field
        guard.add_temp_proxy_rule(r"C:\synthetic\no_prior.exe", "vless-xhttp-synth")
        disk_data2 = json.loads(temp_file.read_text(encoding="utf-8"))
        by_proc = {e["process"].lower(): e for e in disk_data2["temp_rules"]}
        assert "prior_rules" not in by_proc[r"c:\synthetic\no_prior.exe"]

        res = guard.restore_detailed(retries=2)
        assert res.ok is True
        assert res.verified is True
        assert not temp_file.exists()

        # Original user rule must be restored at index 1 with action="direct", children=True
        restored_rules = srv.cfg["rules"]
        assert [r["process"] for r in restored_rules] == [
            "other-app.exe",
            r"C:\Users\Synth\App\my_browser.exe",
            "another-app.exe",
        ]
        assert restored_rules[1]["action"] == "direct"
        assert restored_rules[1]["children"] is True

        # Crash simulation: add temp rule replacing my_browser.exe, discard guard1, recover via guard2.backup()
        guard.add_temp_proxy_rule(
            r"C:\Users\Synth\App\my_browser.exe",
            "vless-xhttp-synth",
            children=False,
        )
        assert temp_file.is_file()

        guard2 = ConfigGuard(
            client, backup_dir=runtime_dir, masker=masker, install_signal_hook=False
        )
        guard2.backup()
        assert guard2.has_orphan_temp_rules() is False
        assert guard2.orphan_cleanup_error == ""
        assert not temp_file.exists()
        assert srv.cfg["rules"][1]["action"] == "direct"
        assert srv.cfg["rules"][1]["children"] is True


# ---------------------------------------------------------------------------
# Task 4 tests
# ---------------------------------------------------------------------------


def test_killswitch_rule_rollback_across_server_restart_and_foreign_403(
    tmp_path: Path,
) -> None:
    cfg, raw_extras = _make_synthetic_config(socks_port=0, kill_switch=True)
    cfg["rules"] = [
        {
            "enabled": True,
            "process": "foreign-user.exe",
            "action": "proxy",
            "proxy": "vless-xhttp-synth",
            "children": False,
            "killSwitch": True,
        },
        {
            "enabled": True,
            "process": r"C:\synthetic\user_replaced.exe",
            "action": "direct",
            "children": False,
            "killSwitch": False,
        },
    ]
    runtime_dir = tmp_path / ".runtime"

    # Server instance #1 before restart
    with _FakeAshgateRollbackServer(
        cfg=cfg,
        extra_raw_by_proxy=raw_extras,
        test_token="tok-before-restart-1",
    ) as srv1:
        masker = SecretMasker()
        client = _make_test_token_client(srv1, masker)
        guard = ConfigGuard(
            client, backup_dir=runtime_dir, masker=masker, install_signal_hook=False
        )
        guard.backup()
        guard.add_temp_proxy_rule(
            r"C:\synthetic\ks_temp.exe",
            "vless-xhttp-synth",
            kill_switch=True,
        )
        guard.add_temp_proxy_rule(
            r"C:\synthetic\user_replaced.exe",
            "vless-xhttp-synth",
            kill_switch=True,
        )
        saved_cfg = copy.deepcopy(srv1.cfg)
        saved_ownership = copy.deepcopy(srv1.ownership_registry)

    # Server instance #2 simulating Ashgate restart with persisted config + ownership registry
    with _FakeAshgateRollbackServer(
        cfg=saved_cfg,
        extra_raw_by_proxy=raw_extras,
        ownership_registry=saved_ownership,
        test_token="tok-after-restart-2",
    ) as srv2:
        client.base_url = srv2.base_url
        client._token = srv2.test_token
        masker.register_secret(srv2.test_token)

        res = guard.restore_detailed(retries=3)
        assert res.ok is True
        assert res.verified is True
        assert not (runtime_dir / "temp_rules.json").exists()

        final_rules = srv2.cfg["rules"]
        assert [r["process"] for r in final_rules] == [
            "foreign-user.exe",
            r"C:\synthetic\user_replaced.exe",
        ]
        assert final_rules[0]["killSwitch"] is True
        assert final_rules[1]["action"] == "direct"

        # Foreign user rule with killSwitch=True must still be protected (403 with forbidden=[...])
        with pytest.raises(APIError) as exc_info:
            client.rollback_test_rules(processes=["foreign-user.exe"])
        assert exc_info.value.status == 403
        assert isinstance(exc_info.value.data, dict)
        assert "foreign-user.exe" in exc_info.value.data["forbidden"]


def test_killswitch_scenario_reconnects_via_test_api_file_and_restores_detailed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from stress.scenarios import killswitch_test as ks_mod

    cfg, raw_extras = _make_synthetic_config(socks_port=0, kill_switch=True)
    jsonl_path = tmp_path / "logs" / "ashgate.jsonl"
    jsonl_path.parent.mkdir(parents=True, exist_ok=True)
    jsonl_path.write_text("", encoding="utf-8")

    test_api_path = tmp_path / "test-api.json"
    fake_ashgate_exe = tmp_path / "ashgate.exe"
    fake_ashgate_exe.write_bytes(b"")

    with _FakeAshgateRollbackServer(
        cfg=cfg,
        extra_raw_by_proxy=raw_extras,
        jsonl_path=jsonl_path,
        test_token="tok-ks-initial-1111",
    ) as srv1:
        test_api_path.write_text(
            json.dumps(
                {
                    "url": srv1.base_url,
                    "token": srv1.test_token,
                    "pid": os.getpid(),
                    "version": "0.9.28",
                }
            ),
            encoding="utf-8",
        )

        class _FakeProcObj:
            def __init__(self, pid: int) -> None:
                self._pid = pid

            def is_running(self) -> bool:
                return True

            def name(self) -> str:
                return "ashgate.exe"

        import psutil

        monkeypatch.setattr(psutil, "Process", lambda pid: _FakeProcObj(pid))

        masker = SecretMasker()
        client = AshgateAPIClient(
            test_api_file=test_api_path,
            masker=masker,
        )
        guard = ConfigGuard(
            client,
            backup_dir=tmp_path / ".runtime",
            masker=masker,
            install_signal_hook=False,
        )
        guard.backup()
        caps = client.probe_capabilities(preferred_proxy="vless-xhttp-synth")

        class _KSWorker:
            def prepare_client_exe(self, name: str = "ashgate_stress_client.exe") -> Path:
                p = tmp_path / "bin" / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"")
                return p

            def run_job(self, exe_path: Path, job: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
                # Simulate WFP blocking traffic after kill
                return {"ip": None, "error": "blocked"}

        watcher = LogWatcher(
            jsonl_path=jsonl_path,
            legacy_path=tmp_path / "logs" / "ashgate.log",
            log_dir=str(jsonl_path.parent),
        )
        watcher.mark_start()
        rb = RuBypassLocal()
        detector = LeakDetector(
            api_client=client, log_watcher=watcher, rubypass_local=rb, masker=masker
        )
        state_store = StateStore(state_dir=tmp_path / "state", masker=masker)
        rng = random.Random(1)
        ctx = RunContext(
            seed=1,
            rng=rng,
            api_client=client,
            config_guard=guard,
            log_watcher=watcher,
            rubypass=rb,
            leak_detector=detector,
            state_store=state_store,
            discovery=TargetDiscovery(
                rng=rng,
                rubypass=rb,
                state_store=state_store,
                state_dir=tmp_path / "state",
                api_client=client,
                masker=masker,
                allow_network=False,
            ),
            worker=_KSWorker(),  # type: ignore[arg-type]
            masker=masker,
            capabilities=caps,
            options={"killswitch": True},
            bridge_ips=["203.0.113.10"],
        )

        # Start second server representing restarted Ashgate with NEW port & NEW token
        srv2_holder: list[_FakeAshgateRollbackServer] = []
        role_calls = 0

        def _fake_roles() -> tuple[list[int], list[int]]:
            nonlocal role_calls
            role_calls += 1
            return [1111], [2222]

        def _fake_kill(pid: int) -> None:
            if pid == 2222:
                srv1._append_jsonl({"ts": utc_now_iso(), "event": "killswitch.guard.died"})
                srv1._append_jsonl({"ts": utc_now_iso(), "event": "killswitch.guard.start"})
            elif pid == 1111:
                srv1._append_jsonl(
                    {
                        "ts": utc_now_iso(),
                        "event": "killswitch.guard.triggered",
                        "apply_ms": 22,
                    }
                )

        class _FakeProc:
            pid = os.getpid()

            def poll(self) -> None:
                return None

        def _fake_popen(*args: Any, **kwargs: Any) -> _FakeProc:
            srv2 = _FakeAshgateRollbackServer(
                cfg=copy.deepcopy(srv1.cfg),
                extra_raw_by_proxy=raw_extras,
                ownership_registry=copy.deepcopy(srv1.ownership_registry),
                jsonl_path=jsonl_path,
                test_token="tok-ks-restarted-2222",
            )
            srv2.__enter__()
            srv2_holder.append(srv2)
            # Write fresh test-api.json with new URL & new token
            test_api_path.write_text(
                json.dumps(
                    {
                        "url": srv2.base_url,
                        "token": srv2.test_token,
                        "pid": os.getpid(),
                        "version": "0.9.28",
                    }
                ),
                encoding="utf-8",
            )
            return _FakeProc()

        monkeypatch.setattr(ks_mod, "is_admin", lambda: True)
        monkeypatch.setattr(ks_mod, "find_ashgate_exe", lambda explicit=None: fake_ashgate_exe)
        monkeypatch.setattr(ks_mod, "_find_ashgate_roles", _fake_roles)
        monkeypatch.setattr(ks_mod, "_kill_pid", _fake_kill)
        monkeypatch.setattr(ks_mod.subprocess, "Popen", _fake_popen)

        try:
            res = KillSwitchScenario().run(ctx)
        finally:
            for s2 in srv2_holder:
                s2.__exit__(None, None, None)

        assert res.status == Status.PASS
        assert res.metrics["recovery_ok"] is True
        assert client.base_url == srv2_holder[0].base_url
        assert client._token == "tok-ks-restarted-2222"
        assert all(
            "ashgate_stress_client.exe" not in r["process"].lower()
            for r in srv2_holder[0].cfg["rules"]
        )
        assert not (tmp_path / ".runtime" / "temp_rules.json").exists()
