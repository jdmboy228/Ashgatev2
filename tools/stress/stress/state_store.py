"""Cross-run target visit history and regression memory for the Ashgate stress harness."""

from __future__ import annotations

import json
import logging
import random
import threading
from pathlib import Path
from typing import Any

from .models import utc_now_iso
from .sanitizer import SecretMasker, default_masker

__all__ = ["StateStore"]

log = logging.getLogger(__name__)


def _normalize_key(key: str) -> str:
    return (key or "").strip().lower().rstrip(".")


class StateStore:
    """Thread-safe persistent store tracking seen targets and regressions in ``history.json``."""

    def __init__(self, state_dir: Path, masker: SecretMasker | None = None) -> None:
        self.state_dir = Path(state_dir)
        self.history_path = self.state_dir / "history.json"
        self.masker = masker or default_masker
        self._lock = threading.RLock()
        self._entries: dict[str, dict[str, Any]] = {}
        self._seq = 0

    def load(self) -> None:
        """Load visit history from ``state_dir / 'history.json'`` if present."""
        with self._lock:
            self._entries.clear()
            self._seq = 0
            if not self.history_path.is_file():
                return
            try:
                raw_text = self.history_path.read_text(encoding="utf-8", errors="replace")
                data = json.loads(raw_text)
            except (OSError, json.JSONDecodeError) as exc:
                log.warning("Failed to load state history %s: %s", self.history_path, exc)
                return

            entries_raw: Any = data.get("entries") if isinstance(data, dict) else None
            if not isinstance(entries_raw, dict):
                if isinstance(data, dict):
                    entries_raw = data
                else:
                    return

            max_seq = 0
            for raw_k, raw_entry in entries_raw.items():
                if not isinstance(raw_entry, dict):
                    continue
                norm = _normalize_key(str(raw_entry.get("key") or raw_k))
                if not norm:
                    continue
                seq = int(raw_entry.get("last_seen_seq") or 0)
                if seq > max_seq:
                    max_seq = seq
                self._entries[norm] = {
                    "key": norm,
                    "first_seen": str(raw_entry.get("first_seen") or ""),
                    "last_seen": str(raw_entry.get("last_seen") or ""),
                    "last_seen_seq": seq,
                    "visit_count": int(raw_entry.get("visit_count") or 1),
                    "source": str(raw_entry.get("source") or ""),
                    "protocol": str(raw_entry.get("protocol") or ""),
                    "regression": bool(raw_entry.get("regression", False)),
                    "reason": str(raw_entry.get("reason") or ""),
                }
            self._seq = max_seq

    def save(self) -> None:
        """Atomically persist visit history to ``history.json`` with all text masked."""
        with self._lock:
            payload = {
                "version": 1,
                "saved_at": utc_now_iso(),
                "entries": {k: dict(v) for k, v in sorted(self._entries.items())},
            }
            raw_json = json.dumps(payload, ensure_ascii=False, indent=2)
            masked_json = self.masker.mask_text(raw_json)
            self.state_dir.mkdir(parents=True, exist_ok=True)
            tmp_path = self.history_path.with_name(self.history_path.name + ".tmp")
            tmp_path.write_text(masked_json, encoding="utf-8")
            tmp_path.replace(self.history_path)

    def is_seen(self, key: str) -> bool:
        """Return True if ``key`` has been recorded in history."""
        norm = _normalize_key(key)
        if not norm:
            return False
        with self._lock:
            return norm in self._entries

    def prioritize_unseen(self, items: list[str], rng: random.Random) -> list[str]:
        """Order ``items`` with unseen targets first (shuffled), then least-recently-seen."""
        with self._lock:
            unseen: list[str] = []
            seen: list[tuple[tuple[str, int], str]] = []
            deduped: set[str] = set()

            for item in items:
                norm = _normalize_key(item)
                if not norm or norm in deduped:
                    continue
                deduped.add(norm)
                entry = self._entries.get(norm)
                if entry is None:
                    unseen.append(item)
                else:
                    sort_key = (
                        str(entry.get("last_seen") or ""),
                        int(entry.get("last_seen_seq") or 0),
                    )
                    seen.append((sort_key, item))

            rng.shuffle(unseen)
            # Shuffle seen first so identical timestamps get a seed-dependent tie-break
            rng.shuffle(seen)
            seen.sort(key=lambda pair: pair[0])
            return unseen + [item for _, item in seen]

    def record_visit(
        self,
        key: str,
        *,
        leaked: bool = False,
        discrepancy: bool = False,
        source: str = "",
        protocol: str = "",
    ) -> None:
        """Record a visit to ``key`` and mark ``regression=True`` on leaks or discrepancies."""
        norm = _normalize_key(key)
        if not norm:
            return

        now = utc_now_iso()
        with self._lock:
            self._seq += 1
            existing = self._entries.get(norm)
            if existing is None:
                entry: dict[str, Any] = {
                    "key": norm,
                    "first_seen": now,
                    "last_seen": now,
                    "last_seen_seq": self._seq,
                    "visit_count": 1,
                    "source": source,
                    "protocol": protocol,
                    "regression": False,
                    "reason": "",
                }
                self._entries[norm] = entry
            else:
                entry = existing
                entry["last_seen"] = now
                entry["last_seen_seq"] = self._seq
                entry["visit_count"] = int(entry.get("visit_count") or 0) + 1
                if source:
                    entry["source"] = source
                if protocol:
                    entry["protocol"] = protocol

            if leaked or discrepancy:
                entry["regression"] = True
                reasons: list[str] = []
                prev_reason = str(entry.get("reason") or "")
                for part in prev_reason.split("+"):
                    if part and part not in reasons:
                        reasons.append(part)
                if leaked and "leak" not in reasons:
                    reasons.append("leak")
                if discrepancy and "discrepancy" not in reasons:
                    reasons.append("discrepancy")
                entry["reason"] = "+".join(reasons)

    def get_regression_targets(self) -> list[dict[str, Any]]:
        """Return all entries marked ``regression=True`` with key, reason, last_seen, source."""
        with self._lock:
            out: list[dict[str, Any]] = []
            for entry in self._entries.values():
                if not entry.get("regression"):
                    continue
                out.append(
                    {
                        "key": str(entry.get("key") or ""),
                        "reason": str(entry.get("reason") or ""),
                        "last_seen": str(entry.get("last_seen") or ""),
                        "source": str(entry.get("source") or ""),
                    }
                )
            out.sort(key=lambda item: item["last_seen"], reverse=True)
            return out

    def stats(self) -> dict[str, int]:
        """Return summary counts ``total_seen`` and ``regression_count``."""
        with self._lock:
            total = len(self._entries)
            reg_count = sum(1 for e in self._entries.values() if e.get("regression"))
            return {
                "total_seen": total,
                "regression_count": reg_count,
            }
