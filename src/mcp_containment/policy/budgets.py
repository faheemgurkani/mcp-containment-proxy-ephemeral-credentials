"""Budgets: how much an agent session may do, independent of what it may do.

- ``calls_per_minute``: sliding 60 s window, per session (role budget) and per
  session+tool (tool budget);
- ``total_calls``: per session for the role, per session+tool for the tool;
- ``bytes_out``: bytes of tool results returned to the agent in this session.

``check_and_consume`` is atomic: a call is counted only if every budget allows it, so a
denied call does not use up budget.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable

from mcp_containment.policy.model import Budget

WINDOW_S = 60.0


class BudgetTracker:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._window: dict[tuple[str, str | None], deque[float]] = defaultdict(deque)
        self._total: dict[tuple[str, str | None], int] = defaultdict(int)
        self._bytes: dict[str, int] = defaultdict(int)

    def check_and_consume(
        self, session: str, tool: str, role_budget: Budget, tool_budget: Budget
    ) -> str | None:
        """Returns None if allowed (and records the call), else which budget is exhausted."""
        now = self._clock()
        with self._lock:
            for key, budget, label in (
                ((session, None), role_budget, "session"),
                ((session, tool), tool_budget, f"tool {tool}"),
            ):
                window = self._window[key]
                while window and window[0] <= now - WINDOW_S:
                    window.popleft()
                if budget.calls_per_minute is not None and len(window) >= budget.calls_per_minute:
                    return f"{label} calls_per_minute={budget.calls_per_minute}"
                if budget.total_calls is not None and self._total[key] >= budget.total_calls:
                    return f"{label} total_calls={budget.total_calls}"
            if role_budget.bytes_out is not None and self._bytes[session] >= role_budget.bytes_out:
                return f"session bytes_out={role_budget.bytes_out}"
            for key in ((session, None), (session, tool)):
                self._window[key].append(now)
                self._total[key] += 1
            return None

    def record_output(self, session: str, n_bytes: int) -> None:
        with self._lock:
            self._bytes[session] += max(0, n_bytes)

    def bytes_out(self, session: str) -> int:
        with self._lock:
            return self._bytes[session]
