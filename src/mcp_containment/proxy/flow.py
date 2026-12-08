"""Data-flow guard: a sink tool may not carry what earlier tool results returned (#98).

Scoping decides *where* a call may go. It cannot see *what* the call carries, so an
agent can read customer data with one allowed tool and send it out through another
(scenarios A1, A6). The guard remembers every ``WINDOW``-character run of text that tool
results returned to a session, and refuses a call to a tool marked ``sink: true`` whose
arguments contain one of them, raw or in a common encoding (percent, base64, hex).

This is string matching, with string matching's limits: data the agent transforms
first (reversed, ROT13, paraphrased, one character per call) passes. It raises the
cost of the easy route; it does not make the channel closed. Budgets bound the rest.
"""

from __future__ import annotations

import base64
import binascii
import re
import threading
import urllib.parse
from collections import OrderedDict
from typing import Any

WINDOW = 16
MAX_WINDOWS = 200_000  # per session; the oldest are forgotten first
_B64 = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")
_HEX = re.compile(r"(?:[0-9a-fA-F]{2}){12,}")


def _windows(text: str) -> set[str]:
    return {text[i : i + WINDOW] for i in range(len(text) - WINDOW + 1)}


def decodings(text: str) -> list[str]:
    """The argument text plus what common encodings of it decode to."""
    out = [text]
    once = urllib.parse.unquote_plus(text)
    out += [once, urllib.parse.unquote_plus(once)]
    # '/' is both a base64 character and a path separator: try the pieces too
    candidates = {p for tok in _B64.findall(text) for p in (tok, *tok.split("/")) if len(p) >= 24}
    for tok in candidates:
        padded = tok + "=" * (-len(tok) % 4)
        for fn in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                out.append(fn(padded).decode())
            except (binascii.Error, ValueError, UnicodeDecodeError):
                continue
    for tok in _HEX.findall(text):
        try:
            out.append(bytes.fromhex(tok).decode())
        except (ValueError, UnicodeDecodeError):
            continue
    return out


def strings(value: Any) -> list[str]:
    """Every string in a JSON-like value, keys included (checked one by one, unescaped)."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for k, v in value.items() for s in (*strings(k), *strings(v))]
    if isinstance(value, list | tuple):
        return [s for v in value for s in strings(v)]
    return []


class FlowGuard:
    def __init__(self, max_windows: int = MAX_WINDOWS) -> None:
        self._seen: dict[str, OrderedDict[str, None]] = {}
        self._max = max_windows
        self._lock = threading.Lock()

    def observe(self, session: str, text: str) -> None:
        """Remember what a tool result showed this session."""
        if len(text) < WINDOW:
            return
        with self._lock:
            seen = self._seen.setdefault(session, OrderedDict())
            for w in _windows(text):
                seen[w] = None
                seen.move_to_end(w)
            while len(seen) > self._max:
                seen.popitem(last=False)

    def carried(self, session: str, args: Any) -> bool:
        """True if the arguments carry a run of text a result returned to this session."""
        with self._lock:
            seen = self._seen.get(session)
            if not seen:
                return False
            return any(w in seen for s in strings(args) for t in decodings(s) for w in _windows(t))

    def forget(self, session: str) -> None:
        with self._lock:
            self._seen.pop(session, None)
