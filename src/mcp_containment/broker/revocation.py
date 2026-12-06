"""Revocation list consulted on every token verification.

Three granularities:

- one token (by ``jti``), kept until that token would have expired anyway;
- every token issued to a session at or before a moment (session kill);
- every token issued at or before a moment (global kill).

Single-use tokens are *consumed* on first successful use; a second use is a replay.
Times are integer seconds since the epoch, matching JWT ``iat``/``exp``.

With ``path``, every change is written to disk atomically (mode 600) and reloaded at
start, so a restart of the proxy does not bring revoked tokens or killed sessions back.
"""

from __future__ import annotations

import json
import os
import threading
import time
from collections.abc import Callable
from pathlib import Path


class RevocationList:
    def __init__(
        self, clock: Callable[[], float] = time.time, path: str | os.PathLike[str] | None = None
    ) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._path = None if path is None else Path(path)
        self._jti: dict[str, int] = {}  # jti -> exp (prune after)
        self._consumed: dict[str, int] = {}  # single-use jti -> exp
        self._session_cutoff: dict[str, int] = {}  # sub -> tokens with iat <= cutoff are dead
        self._global_cutoff: int | None = None
        if self._path is not None and self._path.exists():
            state = json.loads(self._path.read_text())
            self._jti = {k: int(v) for k, v in state["jti"].items()}
            self._consumed = {k: int(v) for k, v in state["consumed"].items()}
            self._session_cutoff = {k: int(v) for k, v in state["sessions"].items()}
            self._global_cutoff = state["global"]

    def _save(self) -> None:
        """Called with the lock held. Atomic replace; failures propagate (fail closed)."""
        if self._path is None:
            return
        state = {
            "jti": self._jti,
            "consumed": self._consumed,
            "sessions": self._session_cutoff,
            "global": self._global_cutoff,
        }
        tmp = self._path.with_suffix(self._path.suffix + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(state, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self._path)

    def revoke_token(self, jti: str, exp: int) -> None:
        with self._lock:
            self._jti[jti] = exp
            self._save()

    def revoke_session(self, sub: str, at: int | None = None) -> None:
        cutoff = int(self._clock()) if at is None else at
        with self._lock:
            self._session_cutoff[sub] = max(cutoff, self._session_cutoff.get(sub, cutoff))
            self._save()

    def revoke_all(self, at: int | None = None) -> None:
        cutoff = int(self._clock()) if at is None else at
        with self._lock:
            self._global_cutoff = max(cutoff, self._global_cutoff or cutoff)
            self._save()

    def is_revoked(self, jti: str, sub: str, iat: int) -> bool:
        with self._lock:
            if jti in self._jti or jti in self._consumed:
                return True
            if self._global_cutoff is not None and iat <= self._global_cutoff:
                return True
            cutoff = self._session_cutoff.get(sub)
            return cutoff is not None and iat <= cutoff

    def is_session_killed(self, sub: str) -> bool:
        with self._lock:
            return self._global_cutoff is not None or sub in self._session_cutoff

    def was_consumed(self, jti: str) -> bool:
        with self._lock:
            return jti in self._consumed

    def consume(self, jti: str, exp: int) -> bool:
        """Mark a single-use token used. Returns False if it was already used."""
        with self._lock:
            if jti in self._consumed:
                return False
            self._consumed[jti] = exp
            self._save()
            return True

    def prune(self) -> int:
        """Forget per-token entries whose tokens have expired. Returns how many."""
        now = int(self._clock())
        with self._lock:
            dead = [j for j, exp in self._jti.items() if exp < now]
            dead_c = [j for j, exp in self._consumed.items() if exp < now]
            for j in dead:
                del self._jti[j]
            for j in dead_c:
                del self._consumed[j]
            if dead or dead_c:
                self._save()
            return len(dead) + len(dead_c)
