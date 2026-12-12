"""Agent sessions from ``sessions.yaml``, with expiry and live changes (#156).

Each entry is ``{principal, role, token_sha256, expires_at?}``. ``expires_at`` is ISO 8601
in UTC (``2026-12-13T05:00:00Z``) or epoch seconds; a token is refused from that moment.

The file is re-read when its mtime or size changes (one ``stat`` per lookup), so removing an
entry with ``mcp-contain revoke-token`` takes effect on the next call, without a restart. If
a changed file cannot be parsed (a half-written edit), every token is refused until it can
be: failing open would let a revoked token back in.
"""

from __future__ import annotations

import os
import re
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from mcp_lab.gateway.identity import Principal, hash_token

_TTL = re.compile(r"(\d+)([dhms])")
_UNIT = {"d": 86400, "h": 3600, "m": 60, "s": 1}


def parse_ttl(text: str) -> int:
    """``90``, ``30m``, ``8h``, ``2d`` or combinations such as ``1h30m``, in seconds."""
    text = text.strip()
    if text.isdigit():
        seconds = int(text)
    elif text and _TTL.sub("", text) == "":
        seconds = sum(int(n) * _UNIT[u] for n, u in _TTL.findall(text))
    else:
        raise ValueError(f"not a duration: {text!r} (use e.g. 90, 30m, 8h, 2d)")
    if seconds <= 0:
        raise ValueError("a token lifetime must be positive")
    return seconds


def format_expiry(epoch: float) -> str:
    return datetime.fromtimestamp(int(epoch), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _expiry(value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, int | float) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, datetime):  # YAML parses unquoted timestamps itself
        return (value if value.tzinfo else value.replace(tzinfo=UTC)).timestamp()
    if isinstance(value, str):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return (parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)).timestamp()
    raise ValueError(f"expires_at must be ISO 8601 or epoch seconds, got {value!r}")


def _load(path: Path) -> dict[str, tuple[Principal, float | None]]:
    data = yaml.safe_load(path.read_text()) or {}
    entries = data.get("sessions", []) if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise ValueError(f"{path}: 'sessions' must be a list")
    out = {}
    for s in entries:
        principal = Principal(name=str(s["principal"]), role=str(s["role"]))
        out[str(s["token_sha256"])] = (principal, _expiry(s.get("expires_at")))
    return out


class SessionFile:
    """A drop-in for ``SessionRegistry`` (``resolve``), plus ``lookup`` for the reason."""

    def __init__(self, path: str | os.PathLike[str], clock: Callable[[], float] = time.time):
        self.path = Path(path)
        self._clock = clock
        self._sig = self._signature()
        try:
            self._entries: dict[str, tuple[Principal, float | None]] | None = _load(self.path)
        except (OSError, yaml.YAMLError, KeyError, TypeError, ValueError) as e:
            raise ValueError(f"cannot read sessions file {self.path}: {e}") from None

    def _signature(self) -> tuple[int, int] | None:
        try:
            st = os.stat(self.path)
        except OSError:
            return None
        return (st.st_mtime_ns, st.st_size)

    def _refresh(self) -> None:
        sig = self._signature()
        if sig == self._sig:
            return
        self._sig = sig
        try:
            self._entries = _load(self.path)
        except (OSError, yaml.YAMLError, KeyError, TypeError, ValueError, AttributeError):
            self._entries = None  # fail closed until the file parses again

    def lookup(self, token: str | None) -> tuple[str, str | None]:
        """("ok" | "expired" | "unknown" | "unavailable", principal name or None)."""
        if not token:
            return ("unknown", None)
        self._refresh()
        if self._entries is None:
            return ("unavailable", None)
        hit = self._entries.get(hash_token(token))
        if hit is None:
            return ("unknown", None)
        principal, expires = hit
        if expires is not None and self._clock() >= expires:
            return ("expired", principal.name)
        return ("ok", principal.name)

    def resolve(self, token: str | None) -> Principal | None:
        status, _ = self.lookup(token)
        if status != "ok" or self._entries is None or not token:
            return None
        return self._entries[hash_token(token)][0]
