from __future__ import annotations

import ipaddress
import random
import re
import struct
from bisect import bisect_right
from pathlib import Path

_RE_DOMAIN_BLOCK = re.compile(r"var\s+builtinDomains\s*=\s*\[\]string\s*\{(.*?)\}", re.DOTALL)
_RE_QUOTED_STR = re.compile(r'"([^"]+)"')


def _find_rubypass_dir(explicit: Path | str | None = None) -> Path:
    if explicit is not None:
        p = Path(explicit)
        if not (p / "ru_v4.bin").is_file():
            raise FileNotFoundError(f"ru_v4.bin not found in {p}")
        return p

    here = Path(__file__).resolve()
    for parent in here.parents:
        cand = parent / "ashgate-src" / "internal" / "rubypass"
        if (cand / "ru_v4.bin").is_file() and (cand / "ru_v6.bin").is_file():
            return cand
    raise FileNotFoundError(
        "Could not locate ashgate-src/internal/rubypass from rubypass_local.py"
    )


def _to_ascii_lower(domain: str) -> str:
    s = domain.strip().rstrip(".")
    if not s or s.startswith("."):
        return ""
    if s.isascii():
        return s.lower()
    try:
        return s.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return s.lower()


def _normalize_pattern(pat: str) -> str:
    s = pat.strip()
    if s.startswith("*."):
        s = s[2:]
    s = s.lstrip(".").rstrip(".")
    if not s or s.startswith("."):
        return ""
    return _to_ascii_lower(s)


def _parse_builtin_domains(domains_go: Path) -> list[str]:
    text = domains_go.read_text(encoding="utf-8")
    m = _RE_DOMAIN_BLOCK.search(text)
    if not m:
        raise ValueError(f"Could not find builtinDomains block in {domains_go}")
    body = m.group(1)
    # Strip // line comments before extracting quoted strings
    cleaned_lines = []
    for line in body.splitlines():
        idx = line.find("//")
        cleaned_lines.append(line[:idx] if idx >= 0 else line)
    raw_domains = _RE_QUOTED_STR.findall("\n".join(cleaned_lines))
    out: list[str] = []
    seen: set[str] = set()
    for raw in raw_domains:
        norm = _normalize_pattern(raw)
        if norm and norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


def _is_non_routable_v4(u: int) -> bool:
    if (u >> 24) == 127:  # 127.0.0.0/8 loopback
        return True
    if (u >> 24) == 10:  # 10.0.0.0/8 private
        return True
    if (u >> 20) == 0xAC1:  # 172.16.0.0/12 private
        return True
    if (u >> 16) == 0xC0A8:  # 192.168.0.0/16 private
        return True
    if (u >> 16) == 0xA9FE:  # 169.254.0.0/16 link-local
        return True
    if (u >> 8) == 0xE00000:  # 224.0.0.0/24 link-local multicast
        return True
    return False


def _is_non_routable_v6(u: int) -> bool:
    hi = u >> 64
    lo = u & 0xFFFFFFFFFFFFFFFF
    if hi == 0 and lo == 1:  # ::1 loopback
        return True
    if (hi >> 57) == 0x7E:  # fc00::/7 private ULA
        return True
    if (hi >> 54) == 0x3FA:  # fe80::/10 link-local unicast
        return True
    if (hi >> 56) == 0xFF and ((hi >> 48) & 0x0F) == 0x02:  # ffx2::/16 link-local multicast
        return True
    return False


_YANDEX_DNS_IPS = frozenset(
    {
        ipaddress.ip_address("77.88.8.8"),
        ipaddress.ip_address("77.88.8.1"),
        ipaddress.ip_address("2a02:6b8::feed:0ff"),
        ipaddress.ip_address("2a02:6b8:0:1::feed:0ff"),
    }
)


class RuBypassLocal:
    """Offline Python mirror of Ashgate's internal/rubypass tables (ru_v4.bin, ru_v6.bin, domains.go)."""

    def __init__(self, rubypass_dir: Path | str | None = None) -> None:
        self.rubypass_dir = _find_rubypass_dir(rubypass_dir)

        v4_raw = (self.rubypass_dir / "ru_v4.bin").read_bytes()
        if len(v4_raw) % 8 != 0:
            raise ValueError(f"ru_v4.bin length {len(v4_raw)} is not a multiple of 8")
        self._v4_starts: list[int] = []
        self._v4_ends: list[int] = []
        for off in range(0, len(v4_raw), 8):
            start, end = struct.unpack_from(">II", v4_raw, off)
            self._v4_starts.append(start)
            self._v4_ends.append(end)

        v6_raw = (self.rubypass_dir / "ru_v6.bin").read_bytes()
        if len(v6_raw) % 32 != 0:
            raise ValueError(f"ru_v6.bin length {len(v6_raw)} is not a multiple of 32")
        self._v6_starts: list[int] = []
        self._v6_ends: list[int] = []
        for off in range(0, len(v6_raw), 32):
            start = int.from_bytes(v6_raw[off : off + 16], "big")
            end = int.from_bytes(v6_raw[off + 16 : off + 32], "big")
            self._v6_starts.append(start)
            self._v6_ends.append(end)

        self.builtin_domains: list[str] = _parse_builtin_domains(
            self.rubypass_dir / "domains.go"
        )
        self._domain_set: frozenset[str] = frozenset(self.builtin_domains)

    def stats(self) -> dict[str, int]:
        return {
            "v4_ranges": len(self._v4_starts),
            "v6_ranges": len(self._v6_starts),
            "builtin_domains": len(self.builtin_domains),
        }

    def is_russian_ip(self, ip_str: str) -> bool:
        s = (ip_str or "").strip().strip("[]")
        if not s:
            return False
        if "%" in s:
            s = s.split("%", 1)[0]
        try:
            addr = ipaddress.ip_address(s)
        except ValueError:
            return False
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        if isinstance(addr, ipaddress.IPv4Address):
            u = int(addr)
            if _is_non_routable_v4(u):
                return False
            idx = bisect_right(self._v4_starts, u) - 1
            return idx >= 0 and u <= self._v4_ends[idx]
        u6 = int(addr)
        if _is_non_routable_v6(u6):
            return False
        idx = bisect_right(self._v6_starts, u6) - 1
        return idx >= 0 and u6 <= self._v6_ends[idx]

    def is_russian_domain(self, domain: str) -> bool:
        norm = _to_ascii_lower(domain or "")
        if not norm:
            return False
        if norm in self._domain_set:
            return True
        parts = norm.split(".")
        for i in range(1, len(parts)):
            suffix = ".".join(parts[i:])
            if suffix in self._domain_set:
                return True
        return False

    @staticmethod
    def is_yandex_dns_ip(ip_str: str) -> bool:
        s = (ip_str or "").strip().strip("[]")
        if not s:
            return False
        try:
            addr = ipaddress.ip_address(s)
        except ValueError:
            return False
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        return addr in _YANDEX_DNS_IPS

    def sample_random_ru_v4(
        self, rng: random.Random, count: int
    ) -> list[str]:
        if count <= 0 or not self._v4_starts:
            return []
        result: list[str] = []
        seen: set[int] = set()
        n_ranges = len(self._v4_starts)
        max_attempts = max(count * 25, 200)
        attempts = 0
        while len(result) < count and attempts < max_attempts:
            attempts += 1
            idx = rng.randrange(n_ranges)
            start = self._v4_starts[idx]
            end = self._v4_ends[idx]
            span = end - start + 1
            candidate = start if span == 1 else rng.randint(start, end)
            last_octet = candidate & 0xFF
            if last_octet in (0, 255):
                if span > 2:
                    candidate = start + 1 if last_octet == 0 else end - 1
                    last_octet = candidate & 0xFF
                if last_octet in (0, 255):
                    continue
            if _is_non_routable_v4(candidate) or candidate in seen:
                continue
            seen.add(candidate)
            result.append(str(ipaddress.IPv4Address(candidate)))
        return result

    def sample_random_ru_v6(
        self, rng: random.Random, count: int
    ) -> list[str]:
        if count <= 0 or not self._v6_starts:
            return []
        result: list[str] = []
        seen: set[int] = set()
        n_ranges = len(self._v6_starts)
        max_attempts = max(count * 25, 200)
        attempts = 0
        while len(result) < count and attempts < max_attempts:
            attempts += 1
            idx = rng.randrange(n_ranges)
            start = self._v6_starts[idx]
            end = self._v6_ends[idx]
            candidate = start if start == end else rng.randint(start, end)
            if _is_non_routable_v6(candidate) or candidate in seen:
                continue
            seen.add(candidate)
            result.append(str(ipaddress.IPv6Address(candidate)))
        return result


__all__ = ["RuBypassLocal"]
