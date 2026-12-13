from __future__ import annotations

import atexit
import base64
import ctypes
import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from .models import Capabilities
from .sanitizer import SecretMasker, default_masker, mask_ip_partial, split_host_port

if sys.platform == "win32":
    import winreg
else:  # pragma: no cover - non-Windows typing fallback
    winreg = None  # type: ignore[assignment]

POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Edge\WebView2\AdditionalBrowserArguments"
POLICY_VALUE_NAME = "ashgate.exe"
DEBUG_ENV_VAR = "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"
DEFAULT_CDP_PORT = 9222

_policy_lock = threading.Lock()
_policy_prior_state: dict[str, Any] = {
    "saved": False,
    "existed": False,
    "value": None,
    "reg_type": None,
    "applied_value": None,
}


MASKED_SECRET = "••••••••"


class APIError(RuntimeError):
    """Error returned by Ashgate's local HTTP API."""

    def __init__(
        self,
        status: int,
        message: str,
        *,
        path: str = "",
        method: str = "",
        data: dict[str, Any] | None = None,
    ) -> None:
        self.status = status
        self.message = message
        self.path = path
        self.method = method
        self.data = data
        super().__init__(f"api {status}: {message}")

    @property
    def is_forbidden(self) -> bool:
        return self.status == 403


def _extract_json_member_raw(raw_json: str, keys: tuple[str, ...]) -> str | None:
    """Return the exact raw JSON substring for a nested object key path, or None."""
    decoder = json.JSONDecoder()
    s = raw_json
    for key_target in keys:
        n = len(s)
        pos = 0
        while pos < n and s[pos] in " \t\r\n":
            pos += 1
        if pos >= n or s[pos] != "{":
            return None
        pos += 1
        found_span: tuple[int, int] | None = None
        while pos < n:
            while pos < n and s[pos] in " \t\r\n":
                pos += 1
            if pos >= n or s[pos] == "}":
                break
            if s[pos] != '"':
                return None
            try:
                key, key_end = decoder.raw_decode(s, pos)
            except json.JSONDecodeError:
                return None
            pos = key_end
            while pos < n and s[pos] in " \t\r\n":
                pos += 1
            if pos >= n or s[pos] != ":":
                return None
            pos += 1
            while pos < n and s[pos] in " \t\r\n":
                pos += 1
            val_start = pos
            try:
                _, val_end = decoder.raw_decode(s, val_start)
            except json.JSONDecodeError:
                return None
            if key == key_target:
                found_span = (val_start, val_end)
                break
            pos = val_end
            while pos < n and s[pos] in " \t\r\n":
                pos += 1
            if pos < n and s[pos] == ",":
                pos += 1
        if found_span is None:
            return None
        s = s[found_span[0] : found_span[1]]
    return s


def _serialize_config_payload(
    cfg: dict[str, Any],
    *,
    autostart: bool | None = None,
    raw_proxies_json: str | None = None,
) -> bytes:
    """Serialize POST /api/config body using Go-compatible compact UTF-8 JSON.

    When raw_proxies_json is provided, 'proxies' is embedded verbatim from the
    latest /api/state response so json.RawMessage fields (e.g. vless.extra) match
    Go's reflect.DeepEqual byte-for-byte under the scoped test token.
    """
    cfg_items: list[str] = []
    for k, v in cfg.items():
        key_enc = json.dumps(k, ensure_ascii=False)
        if k == "proxies" and raw_proxies_json is not None:
            val_enc = raw_proxies_json
        else:
            val_enc = json.dumps(v, ensure_ascii=False, separators=(",", ":"))
        cfg_items.append(f"{key_enc}:{val_enc}")
    cfg_json = "{" + ",".join(cfg_items) + "}"
    if autostart is not None:
        auto_enc = json.dumps(autostart, ensure_ascii=False)
        body_json = f'{{"config":{cfg_json},"autostart":{auto_enc}}}'
    else:
        body_json = f'{{"config":{cfg_json}}}'
    return body_json.encode("utf-8")


def is_admin() -> bool:
    """Return True if the current Windows process has Administrator privileges."""
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _wow64_flag() -> int:
    if winreg is None:
        return 0
    return getattr(winreg, "KEY_WOW64_64KEY", 0)


def set_debug_policy(enable: bool, port: int = DEFAULT_CDP_PORT) -> None:
    """Add, restore, or remove HKLM WebView2 AdditionalBrowserArguments for ashgate.exe."""
    if sys.platform != "win32" or winreg is None:
        raise RuntimeError("WebView2 HKLM policy is only supported on Windows")

    wow64 = _wow64_flag()
    with _policy_lock:
        if enable:
            if not _policy_prior_state["saved"]:
                existed = False
                prior_val = None
                prior_type = None
                try:
                    with winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE,
                        POLICY_KEY,
                        0,
                        winreg.KEY_QUERY_VALUE | wow64,
                    ) as k:
                        prior_val, prior_type = winreg.QueryValueEx(k, POLICY_VALUE_NAME)
                        existed = True
                except FileNotFoundError:
                    existed = False
                except OSError:
                    existed = False
                _policy_prior_state.update(
                    {
                        "saved": True,
                        "existed": existed,
                        "value": prior_val,
                        "reg_type": prior_type,
                    }
                )

            arg_val = f"--remote-debugging-port={port}"
            with winreg.CreateKeyEx(
                winreg.HKEY_LOCAL_MACHINE,
                POLICY_KEY,
                0,
                winreg.KEY_SET_VALUE | wow64,
            ) as k:
                winreg.SetValueEx(k, POLICY_VALUE_NAME, 0, winreg.REG_SZ, arg_val)
            _policy_prior_state["applied_value"] = arg_val
            return

        # Disable / rollback
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                POLICY_KEY,
                0,
                winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE | wow64,
            ) as k:
                if _policy_prior_state["saved"] and _policy_prior_state["existed"]:
                    reg_type = _policy_prior_state["reg_type"] or winreg.REG_SZ
                    winreg.SetValueEx(
                        k,
                        POLICY_VALUE_NAME,
                        0,
                        reg_type,
                        _policy_prior_state["value"],
                    )
                else:
                    try:
                        winreg.DeleteValue(k, POLICY_VALUE_NAME)
                    except FileNotFoundError:
                        pass
        except FileNotFoundError:
            pass
        finally:
            _policy_prior_state["applied_value"] = None


def verify_debug_policy_cleaned() -> tuple[bool, str]:
    """Verify HKLM WebView2 AdditionalBrowserArguments[ashgate.exe] has no lingering debug arg."""
    if sys.platform != "win32" or winreg is None:
        return True, "non-Windows platform"

    views: list[tuple[str, int]] = [("64-bit", getattr(winreg, "KEY_WOW64_64KEY", 0))]
    wow32 = getattr(winreg, "KEY_WOW64_32KEY", 0)
    if wow32:
        views.append(("32-bit", wow32))

    with _policy_lock:
        saved = bool(_policy_prior_state["saved"])
        existed = bool(_policy_prior_state["existed"])
        prior_val = _policy_prior_state["value"]

    for view_name, flag in views:
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                POLICY_KEY,
                0,
                winreg.KEY_QUERY_VALUE | flag,
            ) as k:
                val, _ = winreg.QueryValueEx(k, POLICY_VALUE_NAME)
        except FileNotFoundError:
            continue
        except OSError as exc:
            return False, f"Cannot query HKLM {view_name} view: {exc}"

        if saved and existed and val == prior_val:
            continue
        if isinstance(val, str) and "--remote-debugging-port" in val:
            return (
                False,
                f"HKLM ({view_name}) {POLICY_KEY}\\{POLICY_VALUE_NAME} still contains {val!r}",
            )
        if not (saved and existed):
            return (
                False,
                f"HKLM ({view_name}) {POLICY_KEY}\\{POLICY_VALUE_NAME} still exists: {val!r}",
            )

    return True, "HKLM WebView2 AdditionalBrowserArguments[ashgate.exe] clean"


def _ws_send_and_recv_stdlib(ws_url: str, payload: str, timeout: float = 5.0) -> str:
    """Minimal pure-stdlib RFC6455 WebSocket client for loopback CDP."""
    parsed = urllib.parse.urlparse(ws_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "wss" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        handshake = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"\r\n"
        )
        sock.sendall(handshake.encode("ascii"))

        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectionError("WebSocket handshake closed prematurely")
            buf += chunk
        header_bytes, leftover = buf.split(b"\r\n\r\n", 1)
        header_text = header_bytes.decode("latin1")
        status_line = header_text.splitlines()[0] if header_text else ""
        if " 101 " not in status_line:
            raise ConnectionError(f"WebSocket upgrade failed: {status_line}")

        expected_accept = base64.b64encode(
            hashlib.sha1(
                (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")
            ).digest()
        ).decode("ascii")
        if expected_accept.lower() not in header_text.lower():
            raise ConnectionError("Invalid Sec-WebSocket-Accept from CDP endpoint")

        def send_frame(opcode: int, data: bytes) -> None:
            mask_key = os.urandom(4)
            length = len(data)
            header = bytearray([0x80 | opcode])
            if length < 126:
                header.append(0x80 | length)
            elif length < 65536:
                header.append(0x80 | 126)
                header.extend(struct.pack("!H", length))
            else:
                header.append(0x80 | 127)
                header.extend(struct.pack("!Q", length))
            header.extend(mask_key)
            masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(data))
            sock.sendall(bytes(header) + masked)

        send_frame(0x1, payload.encode("utf-8"))

        rx = bytearray(leftover)

        def read_exact(n: int) -> bytes:
            while len(rx) < n:
                more = sock.recv(4096)
                if not more:
                    raise EOFError("WebSocket closed while reading frame")
                rx.extend(more)
            out = bytes(rx[:n])
            del rx[:n]
            return out

        fragments: list[bytes] = []
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            b1, b2 = read_exact(2)
            fin = (b1 & 0x80) != 0
            opcode = b1 & 0x0F
            masked = (b2 & 0x80) != 0
            length = b2 & 0x7F
            if length == 126:
                (length,) = struct.unpack("!H", read_exact(2))
            elif length == 127:
                (length,) = struct.unpack("!Q", read_exact(8))
            mask_key = read_exact(4) if masked else b""
            body = read_exact(length)
            if masked:
                body = bytes(b ^ mask_key[i % 4] for i, b in enumerate(body))

            if opcode == 0x8:  # close
                raise ConnectionError("CDP WebSocket closed by target")
            if opcode == 0x9:  # ping -> pong
                send_frame(0xA, body)
                continue
            if opcode == 0xA:  # pong
                continue
            if opcode in (0x1, 0x0):
                fragments.append(body)
                if fin:
                    msg_text = b"".join(fragments).decode("utf-8", errors="replace")
                    fragments.clear()
                    # Ignore async CDP events without matching id
                    try:
                        parsed_msg = json.loads(msg_text)
                        if parsed_msg.get("id") == 1:
                            return msg_text
                    except json.JSONDecodeError:
                        return msg_text
        raise TimeoutError("Timed out waiting for CDP Runtime.evaluate response")
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _cdp_eval(ws_url: str, expression: str, timeout: float = 5.0) -> Any:
    req_payload = json.dumps(
        {
            "id": 1,
            "method": "Runtime.evaluate",
            "params": {
                "expression": expression,
                "returnByValue": True,
                "awaitPromise": True,
            },
        }
    )

    raw_resp: str | None = None
    try:
        import websocket  # type: ignore[import-not-found]

        ws = websocket.create_connection(ws_url, timeout=timeout)
        try:
            ws.send(req_payload)
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                msg = ws.recv()
                try:
                    obj = json.loads(msg)
                    if obj.get("id") == 1:
                        raw_resp = msg
                        break
                except Exception:
                    continue
        finally:
            ws.close()
    except ImportError:
        raw_resp = _ws_send_and_recv_stdlib(ws_url, req_payload, timeout=timeout)

    if not raw_resp:
        raise TimeoutError("No CDP Runtime.evaluate reply")
    data = json.loads(raw_resp)
    if "error" in data and data["error"]:
        raise RuntimeError(f"CDP error: {data['error'].get('message', data['error'])}")
    result = data.get("result", {})
    if result.get("exceptionDetails"):
        raise RuntimeError(
            f"CDP JS exception: {result['exceptionDetails'].get('text', 'unknown')}"
        )
    return result.get("result", {}).get("value")


def default_test_api_path() -> Path:
    """Return the default path to Ashgate's local test API discovery file.

    Checks %ProgramData%\\Ashgate\\test-api.json first (Ashgate >=0.9.20,
    Administrator/SYSTEM ACL only), with fallback to %LOCALAPPDATA%\\Ashgate\\test-api.json.
    """
    prog_data = os.environ.get("ProgramData") or os.environ.get("PROGRAMDATA") or r"C:\ProgramData"
    prog_path = Path(prog_data) / "Ashgate" / "test-api.json"
    try:
        if prog_path.is_file():
            return prog_path
    except OSError:
        pass
    local_app = os.environ.get("LOCALAPPDATA")
    if not local_app:
        local_app = str(Path.home() / "AppData" / "Local")
    local_path = Path(local_app) / "Ashgate" / "test-api.json"
    try:
        if local_path.is_file():
            return local_path
    except OSError:
        pass
    return prog_path


def discover_via_test_api_file(
    path: Path | str | None = None,
    *,
    timeout: float = 5.0,
    masker: SecretMasker | None = None,
    verify_pid: bool = True,
    verify_http: bool = True,
) -> tuple[str, str, dict[str, Any]]:
    """Discover Ashgate's local API URL and token from test-api.json."""
    m = masker or default_masker
    target_path = Path(path) if path is not None else default_test_api_path()
    if not target_path.is_file():
        raise FileNotFoundError(f"test-api.json not found: {target_path}")

    try:
        raw_text = target_path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except Exception as exc:
        raise ValueError(
            m.mask_text(f"Failed to read/parse {target_path}: {exc}")
        ) from exc

    if not isinstance(data, dict):
        raise ValueError(f"Invalid test-api.json format in {target_path}: expected JSON object")

    # Immediately register token BEFORE any validation, logging, or exceptions.
    raw_token = data.get("token")
    if isinstance(raw_token, str):
        m.register_secret(raw_token)

    if not isinstance(raw_token, str) or not raw_token.strip():
        raise ValueError(f"Invalid or empty token in {target_path}")
    token = raw_token.strip()

    raw_url = data.get("url")
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError(f"Invalid or missing url in {target_path}")
    clean_url = raw_url.strip().rstrip("/")
    parsed_url = urllib.parse.urlparse(clean_url)
    host = (parsed_url.hostname or "").lower()
    if (
        parsed_url.scheme not in ("http", "https")
        or not parsed_url.netloc
        or host not in ("127.0.0.1", "localhost", "::1")
        or parsed_url.username is not None
        or parsed_url.password is not None
    ):
        raise ValueError(
            m.mask_text(f"Non-loopback or invalid URL in {target_path}: {clean_url}")
        )

    pid = data.get("pid")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        raise ValueError(f"Invalid pid in {target_path}: {pid!r}")

    access_denied_on_name = False
    if verify_pid:
        import psutil  # type: ignore[import-not-found]

        try:
            proc = psutil.Process(pid)
            if not proc.is_running():
                raise ConnectionError(
                    f"Stale test-api.json ({target_path}): PID {pid} is not running"
                )
        except psutil.NoSuchProcess as exc:
            raise ConnectionError(
                f"Stale test-api.json ({target_path}): PID {pid} does not exist"
            ) from exc
        except psutil.AccessDenied:
            access_denied_on_name = True
        else:
            try:
                proc_name = (proc.name() or "").strip().lower()
            except psutil.NoSuchProcess as exc:
                raise ConnectionError(
                    f"Stale test-api.json ({target_path}): PID {pid} exited"
                ) from exc
            except psutil.AccessDenied:
                access_denied_on_name = True
            else:
                if proc_name != "ashgate.exe":
                    raise ConnectionError(
                        f"Stale test-api.json ({target_path}): PID {pid} belongs to "
                        f"{proc_name or 'unknown'}, expected ashgate.exe"
                    )
        if access_denied_on_name and not verify_http:
            raise PermissionError(
                f"Cannot verify PID {pid} process name (AccessDenied) without HTTP check"
            )

    file_version = str(data.get("version") or "").strip()
    api_version = ""
    if verify_http:
        state_url = f"{clean_url}/api/state"
        req = urllib.request.Request(
            state_url,
            headers={"X-Ashgate-Token": token},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw_body = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            raw_err = exc.read().decode("utf-8", errors="replace")
            raise ConnectionError(
                m.mask_text(
                    f"Ashgate test-api HTTP {exc.code} at {state_url}: {raw_err.strip()}"
                )
            ) from exc
        except Exception as exc:
            raise ConnectionError(
                m.mask_text(f"Ashgate test-api HTTP check failed at {state_url}: {exc}")
            ) from exc

        try:
            state_data = json.loads(raw_body)
        except Exception as exc:
            raise ConnectionError(
                m.mask_text(f"Invalid JSON from {state_url}: {exc}")
            ) from exc
        if not isinstance(state_data, dict):
            raise ConnectionError(f"Unexpected non-object response from {state_url}")
        m.register_from_state(state_data)
        api_version = str(state_data.get("version") or "").strip()
        if file_version and api_version and file_version != api_version:
            raise ConnectionError(
                f"Stale test-api.json ({target_path}): version mismatch "
                f"(file={file_version!r}, api={api_version!r})"
            )

    info_dict: dict[str, Any] = {
        "path": str(target_path),
        "url": clean_url,
        "pid": pid,
        "version": file_version or api_version,
        "createdAt": str(data.get("createdAt") or ""),
        "pid_verified": verify_pid,
        "pid_name_access_denied": access_denied_on_name,
        "http_verified": verify_http,
    }
    return clean_url, token, info_dict


def discover_via_cdp(
    cdp_port: int = DEFAULT_CDP_PORT,
    timeout: float = 5.0,
    masker: SecretMasker | None = None,
) -> tuple[str, str]:
    """Discover Ashgate's local API URL and window.__ashgateToken via WebView2 CDP."""
    m = masker or default_masker
    targets: list[dict[str, Any]] | None = None
    last_err: Exception | None = None
    for endpoint in ("/json", "/json/list"):
        url = f"http://127.0.0.1:{cdp_port}{endpoint}"
        try:
            with urllib.request.urlopen(url, timeout=timeout) as resp:
                targets = json.loads(resp.read().decode("utf-8"))
                break
        except Exception as exc:
            last_err = exc
    if targets is None:
        raise ConnectionError(f"CDP endpoint not reachable on port {cdp_port}: {last_err}")

    ashgate_target: dict[str, Any] | None = None
    for t in targets:
        if t.get("type") != "page":
            continue
        t_url = str(t.get("url", ""))
        if (
            t_url.startswith("http://127.0.0.1:")
            or t_url.startswith("http://localhost:")
            or t_url.startswith("http://[::1]:")
        ):
            ashgate_target = t
            break

    if not ashgate_target:
        raise LookupError(f"No Ashgate page found among CDP targets on port {cdp_port}")

    page_url = str(ashgate_target["url"])
    ws_url = str(ashgate_target.get("webSocketDebuggerUrl", ""))
    if not ws_url:
        raise RuntimeError("Ashgate CDP target has no webSocketDebuggerUrl")

    parsed = urllib.parse.urlparse(page_url)
    base_url = f"{parsed.scheme}://{parsed.netloc}"

    token = _cdp_eval(ws_url, "window.__ashgateToken || ''", timeout=timeout)
    if not isinstance(token, str) or not token:
        raise RuntimeError("window.__ashgateToken is empty or unavailable")

    m.register_secret(token)
    return base_url, token


def _find_running_ashgate_exe() -> str | None:
    if sys.platform != "win32":
        return None
    try:
        import psutil  # type: ignore[import-not-found]

        for proc in psutil.process_iter(["name", "exe"]):
            try:
                if (proc.info.get("name") or "").lower() == "ashgate.exe":
                    exe = proc.info.get("exe")
                    if exe and Path(exe).is_file():
                        return exe
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
    except ImportError:
        pass
    return None


def _is_ashgate_running() -> bool:
    if _find_running_ashgate_exe():
        return True
    if sys.platform == "win32":
        try:
            out = subprocess.check_output(
                ["tasklist", "/FI", "IMAGENAME eq ashgate.exe", "/NH"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            return "ashgate.exe" in out.lower()
        except Exception:
            pass
    return False


def find_ashgate_exe(explicit_path: str | Path | None = None) -> Path:
    """Locate ashgate.exe from explicit path, running process, or standard locations."""
    if explicit_path:
        p = Path(explicit_path)
        if p.is_file():
            return p
        raise FileNotFoundError(f"Specified ashgate.exe not found: {p}")

    running = _find_running_ashgate_exe()
    if running:
        return Path(running)

    here = Path(__file__).resolve()
    repo_root = here.parents[3] if len(here.parents) > 3 else here.parent
    candidates = [
        Path(r"C:\Program Files\Ashgate\ashgate.exe"),
        Path(r"C:\Program Files (x86)\Ashgate\ashgate.exe"),
        repo_root / "ashgate-src" / "ashgate.exe",
        repo_root / "ashgate.exe",
        repo_root / "dist" / "ashgate.exe",
    ]
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        candidates.append(Path(local_app) / "Programs" / "Ashgate" / "ashgate.exe")
        candidates.append(Path(local_app) / "Ashgate" / "ashgate.exe")

    for cand in candidates:
        if cand.is_file():
            return cand
    raise FileNotFoundError(
        "Could not locate ashgate.exe; pass --ashgate-exe explicitly"
    )


class AshgateAPIClient:
    """Client for Ashgate's local loopback HTTP API with test-api.json, CDP discovery, and safe launch/cleanup."""

    def __init__(
        self,
        *,
        api_url: str | None = None,
        api_token: str | None = None,
        test_api_file: str | Path | None = None,
        cdp_port: int = DEFAULT_CDP_PORT,
        launch: bool = False,
        ashgate_exe: str | Path | None = None,
        log_only: bool = False,
        timeout: float = 30.0,
        ready_timeout: float = 45.0,
        quit_on_close: bool = True,
        masker: SecretMasker | None = None,
    ) -> None:
        self.masker = masker or default_masker
        self.cdp_port = cdp_port
        self.timeout = timeout
        self.ready_timeout = ready_timeout
        self.quit_on_close = quit_on_close
        self.available = False
        self.base_url: str = ""
        self._token: str = ""
        self.mechanism: str = "none"
        self.test_api_info: dict[str, Any] | None = None
        self.test_api_file_path: Path | None = (
            Path(test_api_file) if test_api_file is not None else None
        )
        self.bridge_ips: list[str] = []
        self._preferred_proxy: str | None = None
        self.launched_exe: Path | None = None
        self._launched_proc: subprocess.Popen[bytes] | None = None
        self._policy_applied = False
        self._closed = False
        self.policy_rollback_ok: bool | None = None
        self.policy_rollback_detail: str = ""
        self._proxies_cache_lock = threading.RLock()
        self._proxies_cache_seq: int = 0
        self._last_proxies_cache: tuple[Any, str] | None = None

        if log_only:
            self.mechanism = "log-only"
            return

        env_url = (api_url or os.environ.get("ASHGATE_API_URL") or "").strip().rstrip("/")
        env_tok = (api_token or os.environ.get("ASHGATE_API_TOKEN") or "").strip()

        if env_url and env_tok:
            self.base_url = env_url
            self._token = env_tok
            self.masker.register_secret(env_tok)
            self.available = True
            self.mechanism = "explicit"
            return

        if launch:
            atexit.register(self._atexit_cleanup)
            self._launch_and_connect(ashgate_exe)
            return

        # Auto-discovery: test-api.json first, then CDP fallback.
        discover_timeout = min(timeout, 5.0)
        file_err: Exception | None = None
        try:
            base_url, tok, info = discover_via_test_api_file(
                path=test_api_file,
                timeout=discover_timeout,
                masker=self.masker,
            )
            self.base_url = base_url.rstrip("/")
            self._token = tok
            self.test_api_info = info
            self.available = True
            self.mechanism = "test-api-file"
            return
        except Exception as exc:
            file_err = exc

        try:
            base_url, tok = discover_via_cdp(
                cdp_port=cdp_port, timeout=discover_timeout, masker=self.masker
            )
            self.base_url = base_url.rstrip("/")
            self._token = tok
            self.available = True
            self.mechanism = "cdp"
            return
        except Exception as cdp_err:
            detail_file = self.masker.mask_text(str(file_err))
            detail_cdp = self.masker.mask_text(str(cdp_err))
            raise ConnectionError(
                "Не удалось подключиться к локальному API Ashgate.\n"
                "Включи в Ashgate: Настройки → Разрешить локальные тесты\n"
                "(Либо запустите стенд с --launch, --cdp-port, --api-url/--api-token или --log-only.)\n"
                f"Детали: test-api.json: {detail_file}; CDP ({cdp_port}): {detail_cdp}"
            ) from cdp_err

    def __enter__(self) -> AshgateAPIClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _atexit_cleanup(self) -> None:
        if not self._closed:
            try:
                self.close()
            except Exception:
                pass

    def _quit_exe(self, exe: Path) -> None:
        try:
            subprocess.run(
                [str(exe), "quit"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
            )
        except Exception:
            pass
        if self._launched_proc is not None and self._launched_proc.poll() is None:
            try:
                self._launched_proc.wait(timeout=10)
            except Exception:
                try:
                    self._launched_proc.kill()
                except Exception:
                    pass

    def _wait_cdp_token(
        self, deadline: float, proc: subprocess.Popen[bytes] | None
    ) -> tuple[str, str]:
        last_err: Exception | None = None
        while time.monotonic() < deadline:
            if proc is not None and proc.poll() is not None:
                raise RuntimeError(
                    f"ashgate.exe exited prematurely with code {proc.returncode}"
                )
            try:
                return discover_via_cdp(
                    cdp_port=self.cdp_port, timeout=2.0, masker=self.masker
                )
            except Exception as exc:
                last_err = exc
                time.sleep(0.35)
        raise TimeoutError(
            f"Ashgate CDP API not reachable on port {self.cdp_port}: {last_err}"
        )

    def _launch_and_connect(self, ashgate_exe: str | Path | None) -> None:
        if not is_admin():
            raise PermissionError(
                "--launch requires Administrator privileges on Windows"
            )
        exe = find_ashgate_exe(ashgate_exe)
        self.launched_exe = exe

        # If already running and CDP is alive, attach cleanly
        if _is_ashgate_running():
            try:
                base_url, tok = discover_via_cdp(
                    cdp_port=self.cdp_port, timeout=2.5, masker=self.masker
                )
                self.base_url = base_url.rstrip("/")
                self._token = tok
                self.available = True
                self.mechanism = "cdp-existing"
                return
            except Exception:
                raise RuntimeError(
                    "ashgate.exe is already running without reachable CDP; "
                    "close it or pass --api-url/--api-token or omit --launch"
                )

        # Attempt 1: WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS env var
        env = os.environ.copy()
        env[DEBUG_ENV_VAR] = f"--remote-debugging-port={self.cdp_port}"
        self._launched_proc = subprocess.Popen(
            [str(exe)],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        env_deadline = time.monotonic() + min(15.0, self.ready_timeout)
        try:
            base_url, tok = self._wait_cdp_token(env_deadline, self._launched_proc)
            self.base_url = base_url.rstrip("/")
            self._token = tok
            self.available = True
            self.mechanism = "launch-env"
            return
        except Exception:
            self._quit_exe(exe)
            self._launched_proc = None

        # Attempt 2: Temporary HKLM WebView2 policy (matching e2e/harness/app.go)
        set_debug_policy(True, port=self.cdp_port)
        self._policy_applied = True
        try:
            self._launched_proc = subprocess.Popen(
                [str(exe)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            policy_deadline = time.monotonic() + self.ready_timeout
            base_url, tok = self._wait_cdp_token(policy_deadline, self._launched_proc)
            self.base_url = base_url.rstrip("/")
            self._token = tok
            self.available = True
            self.mechanism = "launch-policy"
        except Exception:
            # Roll back HKLM policy immediately on launch failure
            self._rollback_policy()
            raise

    def _rollback_policy(self) -> None:
        if self._policy_applied:
            try:
                set_debug_policy(False, port=self.cdp_port)
            finally:
                self._policy_applied = False
        ok, detail = verify_debug_policy_cleaned()
        self.policy_rollback_ok = ok
        self.policy_rollback_detail = detail

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            if (
                self.quit_on_close
                and self._launched_proc is not None
                and self.launched_exe is not None
            ):
                self._quit_exe(self.launched_exe)
                self._launched_proc = None
        finally:
            self._rollback_policy()

    @property
    def is_test_token(self) -> bool:
        return self.mechanism == "test-api-file"

    def _request_raw(
        self,
        method: str,
        path: str,
        body: Any = None,
        *,
        raw_body: bytes | None = None,
        allow_404: bool = False,
        timeout: float | None = None,
    ) -> tuple[int, Any, str]:
        if not self.available:
            raise RuntimeError("Ashgate API client is not available (--log-only mode)")
        url = f"{self.base_url}{path}"
        headers = {
            "X-Ashgate-Token": self._token,
            "X-Ashgate-Op-ID": f"stress-{uuid.uuid4().hex[:12]}",
        }
        data: bytes | None = None
        if method == "POST":
            headers["Content-Type"] = "application/json"
            if raw_body is not None:
                data = raw_body
            else:
                payload = {} if body is None else body
                data = json.dumps(
                    payload, ensure_ascii=False, separators=(",", ":")
                ).encode("utf-8")

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        req_timeout = self.timeout if timeout is None else timeout
        try:
            with urllib.request.urlopen(req, timeout=req_timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                parsed = json.loads(raw) if raw.strip() else None
                return resp.status, parsed, raw
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            if allow_404 and exc.code == 404:
                return 404, None, raw
            err_msg = raw.strip()
            err_data: dict[str, Any] | None = None
            try:
                err_obj = json.loads(raw)
                if isinstance(err_obj, dict):
                    err_data = err_obj
                    if err_obj.get("error"):
                        err_msg = str(err_obj["error"])
            except Exception:
                pass
            raise APIError(
                exc.code,
                self.masker.mask_text(err_msg),
                path=path,
                method=method,
                data=err_data,
            ) from exc

    def _request(
        self,
        method: str,
        path: str,
        body: Any = None,
        *,
        raw_body: bytes | None = None,
        allow_404: bool = False,
        timeout: float | None = None,
    ) -> tuple[int, Any]:
        status, parsed, _ = self._request_raw(
            method,
            path,
            body,
            raw_body=raw_body,
            allow_404=allow_404,
            timeout=timeout,
        )
        return status, parsed

    def get_state(self, gen: int = 0) -> dict[str, Any]:
        with self._proxies_cache_lock:
            start_seq = self._proxies_cache_seq
        _, data, raw = self._request_raw("GET", f"/api/state?gen={int(gen)}")
        if not isinstance(data, dict):
            raise RuntimeError("Unexpected non-object /api/state response")
        raw_proxies = _extract_json_member_raw(raw, ("config", "proxies"))
        cfg = data.get("config")
        if raw_proxies is not None and isinstance(cfg, dict) and "proxies" in cfg:
            parsed_proxies = json.loads(raw_proxies)
            with self._proxies_cache_lock:
                # Avoid overwriting/re-seeding cache with a stale pre-POST snapshot
                # if post_config ran concurrently while this GET was in flight.
                if self._proxies_cache_seq == start_seq:
                    self._last_proxies_cache = (parsed_proxies, raw_proxies)
        self.masker.register_from_state(data)
        self.extract_bridge_ips(data)
        return data

    def post_config(
        self, cfg: dict[str, Any], *, autostart: bool | None = None
    ) -> dict[str, Any]:
        self.masker.register_from_config(cfg)
        with self._proxies_cache_lock:
            self._proxies_cache_seq += 1
            raw_proxies: str | None = None
            cache = self._last_proxies_cache
            if (
                cache is not None
                and "proxies" in cfg
                and cfg.get("proxies") == cache[0]
            ):
                raw_proxies = cache[1]
            raw_body = _serialize_config_payload(
                cfg,
                autostart=autostart,
                raw_proxies_json=raw_proxies,
            )
        try:
            _, data = self._request("POST", "/api/config", raw_body=raw_body)
        finally:
            # Server now holds a newly saved/validated config; drop pre-POST proxy bytes cache
            # so subsequent writes always anchor against a fresh GET /api/state snapshot.
            with self._proxies_cache_lock:
                self._last_proxies_cache = None
                self._proxies_cache_seq += 1
        return data if isinstance(data, dict) else {"ok": True}

    def rollback_test_rules(self, processes: list[str] | None = None) -> dict[str, Any]:
        """Rollback test-token-owned temporary rules via POST /api/test/rules/rollback."""
        payload: dict[str, Any] = {}
        if processes is not None:
            payload["processes"] = [str(p) for p in processes]
        _, data = self._request("POST", "/api/test/rules/rollback", payload)
        return data if isinstance(data, dict) else {"ok": True}

    def start_capture(
        self, *, wait_ready: bool = True, timeout: float = 30.0
    ) -> dict[str, Any]:
        _, data = self._request("POST", "/api/start", {})
        if wait_ready:
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                st = self.get_state()
                ks = st.get("killSwitch") or {}
                blocked = ks.get("blocked") or []
                if st.get("running") and not blocked:
                    return st
                if not st.get("running") and st.get("error"):
                    raise RuntimeError(
                        f"Capture failed to start: {self.masker.mask_text(str(st['error']))}"
                    )
                time.sleep(0.3)
            raise TimeoutError("Timed out waiting for capture to start")
        return data if isinstance(data, dict) else {"ok": True}

    def stop_capture(
        self, *, wait_stopped: bool = True, timeout: float = 20.0
    ) -> dict[str, Any]:
        _, data = self._request("POST", "/api/stop", {})
        if wait_stopped:
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                st = self.get_state()
                if not st.get("running"):
                    return st
                time.sleep(0.3)
            raise TimeoutError("Timed out waiting for capture to stop")
        return data if isinstance(data, dict) else {"ok": True}

    def classify_ru(
        self, *, process: str = "", domain: str = "", ip: str = ""
    ) -> tuple[int, dict[str, Any] | None]:
        params: dict[str, str] = {}
        if process:
            params["process"] = process
        if domain:
            params["domain"] = domain
        if ip:
            params["ip"] = ip
        qs = urllib.parse.urlencode(params)
        path = f"/api/ru/classify?{qs}" if qs else "/api/ru/classify"
        status, data = self._request("GET", path, allow_404=True)
        return status, data if isinstance(data, dict) else None

    def extract_bridge_ips(
        self, state: dict[str, Any], preferred_proxy: str | None = None
    ) -> list[str]:
        """Extract bridge server IP/host strings in memory ONLY and register them for masking."""
        preferred_found: list[str] = []
        preferred_seen: set[str] = set()
        other_found: list[str] = []
        other_seen: set[str] = set()

        pref_target = (
            preferred_proxy if preferred_proxy is not None else self._preferred_proxy
        )
        pref_clean = (pref_target or "").strip()

        def add_addr(addr: Any, *, is_preferred: bool = False) -> None:
            if not isinstance(addr, str) or not addr.strip():
                return
            self.masker.register_bridge_ip(addr)
            host, _ = split_host_port(addr.strip())
            clean = host.strip("[]").strip()
            if not clean:
                return
            if is_preferred:
                if clean not in preferred_seen:
                    preferred_seen.add(clean)
                    preferred_found.append(clean)
            else:
                if clean not in other_seen:
                    other_seen.add(clean)
                    other_found.append(clean)

        cfg = state.get("config")
        matched_proxy_name = ""
        if isinstance(cfg, dict):
            proxies = [p for p in (cfg.get("proxies") or []) if isinstance(p, dict)]
            if pref_clean:
                for p in proxies:
                    if str(p.get("name") or "") == pref_clean:
                        matched_proxy_name = str(p.get("name") or "")
                        break
                if not matched_proxy_name:
                    for p in proxies:
                        pname = str(p.get("name") or "")
                        if pname.lower() == pref_clean.lower():
                            matched_proxy_name = pname
                            break
            for p in proxies:
                pname = str(p.get("name") or "")
                is_pref = bool(matched_proxy_name and pname == matched_proxy_name)
                add_addr(p.get("address"), is_preferred=is_pref)
                sub = p.get("subscription")
                if isinstance(sub, dict):
                    add_addr(sub.get("host"), is_preferred=is_pref)

        bridges = state.get("bridges")
        if isinstance(bridges, dict):
            bridge_pref_key = matched_proxy_name or pref_clean
            for bname, b in bridges.items():
                if isinstance(b, dict):
                    bname_str = str(bname or "")
                    is_pref = bool(
                        bridge_pref_key
                        and (
                            bname_str == bridge_pref_key
                            or bname_str.lower() == bridge_pref_key.lower()
                        )
                    )
                    add_addr(b.get("server"), is_preferred=is_pref)

        found = preferred_found + [ip for ip in other_found if ip not in preferred_seen]
        self.bridge_ips = found
        return list(found)

    def probe_capabilities(self, preferred_proxy: str | None = None) -> Capabilities:
        """Probe Ashgate API capabilities, version, RU protection status, and active proxy."""
        if not self.available:
            clean, _ = verify_debug_policy_cleaned()
            return Capabilities(
                api_available=False,
                hklm_policy_verified_clean=clean,
            )

        state = self.get_state()
        cfg = state.get("config") if isinstance(state.get("config"), dict) else {}

        build_info = state.get("build")
        if isinstance(build_info, dict):
            build_parts = [
                str(build_info.get(k))
                for k in ("commit", "date", "os", "arch")
                if build_info.get(k)
            ]
            build_str = " ".join(build_parts)
        else:
            build_str = str(build_info or "")

        has_ru_stats = ("ruStats" in state) or ("ruPreset" in state)

        st_proc, proc_data = self.classify_ru(process="chrome.exe")
        has_ru_classify_process = (
            st_proc == 200
            and isinstance(proc_data, dict)
            and ("russianApp" in proc_data)
        )

        st_dom, dom_data = self.classify_ru(domain="yandex.ru", ip="77.88.8.8")
        has_ru_classify_domain_ip = (
            st_dom == 200
            and isinstance(dom_data, dict)
            and ("russianDomain" in dom_data or "russianIP" in dom_data)
        )

        ru_prot_raw = cfg.get("ruProtection")
        ru_protection = True if ru_prot_raw is None else bool(ru_prot_raw)

        ru_pub_raw = cfg.get("ruProtectPublished")
        ru_protect_published = (
            False if not ru_protection else (True if ru_pub_raw is None else bool(ru_pub_raw))
        )

        ks_view = state.get("killSwitch") if isinstance(state.get("killSwitch"), dict) else {}
        kill_switch_on = bool(ks_view.get("on", cfg.get("killSwitch", False)))

        active_proxy_name = ""
        active_proxy_type = ""
        active_proxy_reason = ""
        proxies = cfg.get("proxies") or []
        rules = cfg.get("rules") or []
        available_proxies = [
            str(p.get("name"))
            for p in proxies
            if isinstance(p, dict) and p.get("name")
        ]
        proxy_by_name = {
            str(p.get("name")): p
            for p in proxies
            if isinstance(p, dict) and p.get("name")
        }

        pref_raw = (preferred_proxy or "").strip()
        if pref_raw:
            matched_name = ""
            if pref_raw in proxy_by_name:
                matched_name = pref_raw
            else:
                for pname in proxy_by_name:
                    if pname.lower() == pref_raw.lower():
                        matched_name = pname
                        break
            if not matched_name:
                raise ValueError(
                    f"Прокси «{preferred_proxy}» не найден в конфигурации Ashgate. "
                    f"Доступные прокси: {', '.join(available_proxies) or 'нет'}"
                )
            active_proxy_name = matched_name
            active_proxy_type = str(proxy_by_name[matched_name].get("type") or "")
            active_proxy_reason = "задан флагом --proxy"
        else:
            for r in rules:
                if not isinstance(r, dict):
                    continue
                enabled = r.get("enabled")
                if (enabled is None or enabled is True) and r.get("action") == "proxy":
                    pname = str(r.get("proxy") or "")
                    if pname in proxy_by_name:
                        active_proxy_name = pname
                        active_proxy_type = str(proxy_by_name[pname].get("type") or "")
                        raw_proc = str(r.get("process") or r.get("group") or "").strip()
                        proc_label = (
                            Path(raw_proc.replace("\\", "/")).name if raw_proc else "rule"
                        )
                        rule_proc = self.masker.mask_text(proc_label) or "rule"
                        active_proxy_reason = f"из первого включённого правила ({rule_proc})"
                        break
            if not active_proxy_name and proxies and isinstance(proxies[0], dict):
                active_proxy_name = str(proxies[0].get("name") or "")
                active_proxy_type = str(proxies[0].get("type") or "")
                active_proxy_reason = (
                    "первый прокси в конфигурации (нет включённых прокси-правил)"
                )

        self._preferred_proxy = active_proxy_name or None
        self.extract_bridge_ips(state, preferred_proxy=self._preferred_proxy)

        bridges = state.get("bridges") if isinstance(state.get("bridges"), dict) else {}
        bridge_st = bridges.get(active_proxy_name) if active_proxy_name else None
        published_socks = ""
        published_http = ""
        if isinstance(bridge_st, dict):
            published_socks = str(bridge_st.get("published") or "")
            published_http = str(bridge_st.get("http") or "")

        bridge_ip_masked = ""
        if active_proxy_name in proxy_by_name:
            raw_addr = str(proxy_by_name[active_proxy_name].get("address") or "")
            if not raw_addr and isinstance(bridge_st, dict):
                raw_addr = str(bridge_st.get("server") or "")
            if not raw_addr:
                sub = proxy_by_name[active_proxy_name].get("subscription")
                if isinstance(sub, dict):
                    raw_addr = str(sub.get("host") or "")
            if raw_addr:
                bridge_ip_masked = mask_ip_partial(raw_addr, force_mask_private=True)
        if not bridge_ip_masked and self.bridge_ips:
            bridge_ip_masked = mask_ip_partial(self.bridge_ips[0], force_mask_private=True)

        return Capabilities(
            api_available=True,
            version=str(state.get("version") or ""),
            build=build_str,
            running=bool(state.get("running", False)),
            admin=bool(state.get("admin", False)),
            driver=bool(state.get("driver", False)),
            has_ru_stats=has_ru_stats,
            has_ru_classify_process=has_ru_classify_process,
            has_ru_classify_domain_ip=has_ru_classify_domain_ip,
            ru_protection=ru_protection,
            ru_protect_published=ru_protect_published,
            kill_switch_on=kill_switch_on,
            log_dir=str(state.get("logDir") or ""),
            config_path=str(state.get("path") or ""),
            active_proxy_name=active_proxy_name,
            active_proxy_type=active_proxy_type,
            published_socks=published_socks,
            published_http=published_http,
            bridge_ip_masked=bridge_ip_masked,
            hklm_policy_verified_clean=self.policy_rollback_ok,
            active_proxy_reason=active_proxy_reason,
            available_proxies=available_proxies,
        )


__all__ = [
    "APIError",
    "AshgateAPIClient",
    "DEBUG_ENV_VAR",
    "DEFAULT_CDP_PORT",
    "MASKED_SECRET",
    "POLICY_KEY",
    "POLICY_VALUE_NAME",
    "default_test_api_path",
    "discover_via_cdp",
    "discover_via_test_api_file",
    "find_ashgate_exe",
    "is_admin",
    "set_debug_policy",
    "verify_debug_policy_cleaned",
]
