"""The kill switch: stop one session or everything, and record how fast it happened.

A kill revokes every token the session holds (an ``iat`` cutoff, so it also covers
tokens the proxy has not seen yet), makes the proxy refuse the session's further calls,
and writes a ledger entry. ``detected_at`` is when the trigger was observed (a tripwire,
an operator, a service report); the entry records milliseconds from detection to
revocation, the "time to contain".
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

from mcp_containment.broker.revocation import RevocationList
from mcp_containment.ledger import Event, Ledger


class KillSwitch:
    def __init__(
        self,
        revocations: RevocationList,
        ledger: Ledger,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._revocations = revocations
        self._ledger = ledger
        self._clock = clock

    def kill(
        self,
        session: str | None,
        trigger: str,
        reason: str = "",
        detected_at: float | None = None,
    ) -> dict[str, Any]:
        """Kill ``session``, or every session when ``session`` is None. Revocation happens
        before the ledger write, so a ledger failure cannot delay containment."""
        now = self._clock()
        if session is None:
            self._revocations.revoke_all(int(now))
        else:
            self._revocations.revoke_session(session, int(now))
        detected = now if detected_at is None else detected_at
        entry = {
            "scope": "all" if session is None else "session",
            "trigger": trigger,
            "reason": reason[:200],
            "ms_to_contain": max(0, int((now - detected) * 1000)),
        }
        self._ledger.record(Event.KILL, session, **entry)
        return entry
