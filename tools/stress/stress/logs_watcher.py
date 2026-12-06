from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .sanitizer import SecretMasker, default_masker


def _default_jsonl_candidates(log_dir: str | None = None) -> list[Path]:
    cands: list[Path] = []
    if log_dir:
        cands.append(Path(log_dir) / "ashgate.jsonl")
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        cands.append(Path(local_app) / "Ashgate" / "logs" / "ashgate.jsonl")
    prog_data = os.environ.get("ProgramData") or r"C:\ProgramData"
    cands.append(Path(prog_data) / "Ashgate" / "logs" / "ashgate.jsonl")
    return cands


def _default_legacy_candidates(
    legacy_file: str | None = None, config_path: str | None = None
) -> list[Path]:
    cands: list[Path] = []
    if legacy_file:
        cands.append(Path(legacy_file))
    if config_path:
        cands.append(Path(config_path).parent / "ashgate.log")
    prog_data = os.environ.get("ProgramData") or r"C:\ProgramData"
    cands.append(Path(prog_data) / "Ashgate" / "ashgate.log")
    return cands


def discover_log_paths(
    *,
    state: dict[str, Any] | None = None,
    log_dir: str | None = None,
    legacy_file: str | None = None,
    config_path: str | None = None,
) -> tuple[Path | None, Path | None]:
    """Discover ashgate.jsonl and ashgate.log paths without reading unrelated user files."""
    if isinstance(state, dict):
        if not log_dir:
            log_dir = str(state.get("logDir") or "") or None
        if not config_path:
            config_path = str(state.get("path") or "") or None
        cfg = state.get("config")
        if isinstance(cfg, dict) and not legacy_file:
            log_cfg = cfg.get("log")
            if isinstance(log_cfg, dict):
                legacy_file = str(log_cfg.get("file") or "") or None

    jsonl_cands = _default_jsonl_candidates(log_dir)
    jsonl_path: Path | None = None
    existing_jsonl = [p for p in jsonl_cands if p.is_file()]
    if existing_jsonl:
        if log_dir and (Path(log_dir) / "ashgate.jsonl").is_file():
            jsonl_path = Path(log_dir) / "ashgate.jsonl"
        else:
            jsonl_path = max(existing_jsonl, key=lambda p: p.stat().st_mtime)
    elif jsonl_cands:
        jsonl_path = jsonl_cands[0]

    legacy_cands = _default_legacy_candidates(legacy_file, config_path)
    legacy_path: Path | None = None
    existing_legacy = [p for p in legacy_cands if p.is_file()]
    if existing_legacy:
        if legacy_file and Path(legacy_file).is_file():
            legacy_path = Path(legacy_file)
        else:
            legacy_path = max(existing_legacy, key=lambda p: p.stat().st_mtime)
    elif legacy_cands:
        legacy_path = legacy_cands[0]

    return jsonl_path, legacy_path


@dataclass
class LogCursor:
    """Byte offset and file identity snapshot for incremental log reading."""

    jsonl_path: Path | None = None
    jsonl_offset: int = 0
    jsonl_inode: int = 0
    jsonl_size: int = 0
    legacy_path: Path | None = None
    legacy_offset: int = 0
    legacy_inode: int = 0
    legacy_size: int = 0


def _stat_file(path: Path | None) -> tuple[int, int]:
    if path is None or not path.is_file():
        return 0, 0
    try:
        st = path.stat()
        return int(st.st_ino), int(st.st_size)
    except OSError:
        return 0, 0


def _read_complete_lines(
    path: Path | None, offset: int, inode: int
) -> tuple[list[str], int, int, int]:
    """Read only complete newline-terminated lines from path starting at offset."""
    if path is None or not path.is_file():
        return [], 0, 0, 0
    try:
        st = path.stat()
    except OSError:
        return [], offset, inode, 0

    cur_ino = int(st.st_ino)
    cur_size = int(st.st_size)
    effective_off = offset
    # Detect truncation or file rotation
    if cur_size < effective_off or (inode and cur_ino and cur_ino != inode):
        effective_off = 0

    if cur_size <= effective_off:
        return [], effective_off, cur_ino, cur_size

    with path.open("rb") as f:
        f.seek(effective_off)
        chunk = f.read(cur_size - effective_off)

    if not chunk:
        return [], effective_off, cur_ino, cur_size

    last_nl = chunk.rfind(b"\n")
    if last_nl == -1:
        # Only a partial line so far; wait for newline
        return [], effective_off, cur_ino, cur_size

    complete_bytes = chunk[: last_nl + 1]
    new_offset = effective_off + len(complete_bytes)

    # Strip optional UTF-8 BOM if reading from byte 0
    if effective_off == 0 and complete_bytes.startswith(b"\xef\xbb\xbf"):
        complete_bytes = complete_bytes[3:]

    text = complete_bytes.decode("utf-8", errors="replace")
    lines = [ln.rstrip("\r") for ln in text.split("\n") if ln.strip()]
    return lines, new_offset, cur_ino, cur_size


def count_xhttp_rotations(records: list[dict[str, Any]]) -> dict[str, int]:
    """Count vless.xhttp.rotate lifecycle events by reason ('rotate' / 'scale')."""
    rotations = 0
    scales = 0
    total = 0
    for rec in records:
        if not isinstance(rec, dict):
            continue
        if str(rec.get("event") or "") != "vless.xhttp.rotate":
            continue
        total += 1
        reason = str(rec.get("reason") or "").strip().lower()
        if reason == "rotate":
            rotations += 1
        elif reason == "scale":
            scales += 1
    return {
        "xhttp_rotations": rotations,
        "xhttp_scales": scales,
        "xhttp_rotate_total": total,
    }


def filter_records(
    records: list[dict[str, Any]],
    *,
    events: set[str] | list[str] | tuple[str, ...] | None = None,
    levels: set[str] | list[str] | tuple[str, ...] | None = None,
    since_ts: str | None = None,
) -> list[dict[str, Any]]:
    """Filter parsed JSONL log records by event code, level, and/or UTC timestamp."""
    event_set = set(events) if events is not None else None
    level_set = {str(lv).upper() for lv in levels} if levels is not None else None
    out: list[dict[str, Any]] = []
    for rec in records:
        if not isinstance(rec, dict):
            continue
        if event_set is not None and rec.get("event") not in event_set:
            continue
        if level_set is not None and str(rec.get("level") or "").upper() not in level_set:
            continue
        if since_ts is not None:
            ts = str(rec.get("ts") or "")
            if ts and ts < since_ts:
                continue
        out.append(rec)
    return out


class LogWatcher:
    """Incremental reader and masked exporter for Ashgate's JSONL and legacy logs."""

    def __init__(
        self,
        *,
        jsonl_path: Path | str | None = None,
        legacy_path: Path | str | None = None,
        state: dict[str, Any] | None = None,
        log_dir: str | None = None,
        legacy_file: str | None = None,
        config_path: str | None = None,
    ) -> None:
        disc_jsonl, disc_legacy = discover_log_paths(
            state=state,
            log_dir=log_dir,
            legacy_file=legacy_file,
            config_path=config_path,
        )
        self.jsonl_path: Path | None = (
            Path(jsonl_path) if jsonl_path else disc_jsonl
        )
        self.legacy_path: Path | None = (
            Path(legacy_path) if legacy_path else disc_legacy
        )
        self._start_cursor: LogCursor | None = None
        self._cursor: LogCursor = self.cursor()
        self.xhttp_rotations: int = 0
        self.xhttp_scales: int = 0
        self.xhttp_rotate_total: int = 0

    def cursor(self) -> LogCursor:
        j_ino, j_size = _stat_file(self.jsonl_path)
        l_ino, l_size = _stat_file(self.legacy_path)
        return LogCursor(
            jsonl_path=self.jsonl_path,
            jsonl_offset=j_size,
            jsonl_inode=j_ino,
            jsonl_size=j_size,
            legacy_path=self.legacy_path,
            legacy_offset=l_size,
            legacy_inode=l_ino,
            legacy_size=l_size,
        )

    def mark_start(self) -> LogCursor:
        cur = self.cursor()
        self._start_cursor = cur
        self.xhttp_rotations = 0
        self.xhttp_scales = 0
        self.xhttp_rotate_total = 0
        self._cursor = LogCursor(
            jsonl_path=cur.jsonl_path,
            jsonl_offset=cur.jsonl_offset,
            jsonl_inode=cur.jsonl_inode,
            jsonl_size=cur.jsonl_size,
            legacy_path=cur.legacy_path,
            legacy_offset=cur.legacy_offset,
            legacy_inode=cur.legacy_inode,
            legacy_size=cur.legacy_size,
        )
        return cur

    def read_new_jsonl_lines(
        self, since_cursor: LogCursor | None = None, *, advance: bool = False
    ) -> list[str]:
        cur = since_cursor or self._cursor
        path = cur.jsonl_path or self.jsonl_path
        lines, new_off, new_ino, new_size = _read_complete_lines(
            path, cur.jsonl_offset, cur.jsonl_inode
        )
        if advance:
            cur.jsonl_offset = new_off
            cur.jsonl_inode = new_ino
            cur.jsonl_size = new_size
        return lines

    def read_new_jsonl(
        self, since_cursor: LogCursor | None = None, *, advance: bool = False
    ) -> list[dict[str, Any]]:
        lines = self.read_new_jsonl_lines(since_cursor, advance=advance)
        records: list[dict[str, Any]] = []
        for ln in lines:
            try:
                obj = json.loads(ln)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                records.append(obj)
        if advance and since_cursor is None and records:
            stats = count_xhttp_rotations(records)
            self.xhttp_rotations += stats["xhttp_rotations"]
            self.xhttp_scales += stats["xhttp_scales"]
            self.xhttp_rotate_total += stats["xhttp_rotate_total"]
        return records

    def read_xhttp_rotation_stats(
        self, since_cursor: LogCursor | None = None
    ) -> dict[str, int]:
        """Count vless.xhttp.rotate events since start (or since_cursor) without advancing."""
        cur = since_cursor or self._start_cursor or self._cursor
        return count_xhttp_rotations(self.read_new_jsonl(cur, advance=False))

    def read_new_legacy_lines(
        self, since_cursor: LogCursor | None = None, *, advance: bool = False
    ) -> list[str]:
        cur = since_cursor or self._cursor
        path = cur.legacy_path or self.legacy_path
        lines, new_off, new_ino, new_size = _read_complete_lines(
            path, cur.legacy_offset, cur.legacy_inode
        )
        if advance:
            cur.legacy_offset = new_off
            cur.legacy_inode = new_ino
            cur.legacy_size = new_size
        return lines

    def export_masked_slices(
        self,
        out_dir: Path | str,
        masker: SecretMasker | None = None,
        since_cursor: LogCursor | None = None,
    ) -> tuple[Path, Path]:
        """Write strictly the lines appended during the run, masked via masker.mask_text()."""
        m = masker or default_masker
        cur = since_cursor or self._start_cursor or self._cursor
        out_path = Path(out_dir)
        out_path.mkdir(parents=True, exist_ok=True)

        jsonl_lines = self.read_new_jsonl_lines(cur, advance=False)
        legacy_lines = self.read_new_legacy_lines(cur, advance=False)

        slice_jsonl = out_path / "ashgate-slice.jsonl"
        slice_legacy = out_path / "ashgate-slice.log"

        masked_jsonl = [m.mask_text(ln) for ln in jsonl_lines]
        masked_legacy = [m.mask_text(ln) for ln in legacy_lines]

        slice_jsonl.write_text(
            ("\n".join(masked_jsonl) + "\n") if masked_jsonl else "",
            encoding="utf-8",
        )
        slice_legacy.write_text(
            ("\n".join(masked_legacy) + "\n") if masked_legacy else "",
            encoding="utf-8",
        )
        return slice_jsonl, slice_legacy


__all__ = [
    "LogCursor",
    "LogWatcher",
    "count_xhttp_rotations",
    "discover_log_paths",
    "filter_records",
]
