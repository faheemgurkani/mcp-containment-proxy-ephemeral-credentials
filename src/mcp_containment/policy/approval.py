"""Approval gate for high-risk tools.

The approver lives outside the agent zone (the proxy's console, a callback, later a
webhook). ``request_approval`` turns every failure into a denial: a timeout, an
exception, or any answer other than ``True``.
"""

from __future__ import annotations

import asyncio
import inspect
import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import IO, Any, Protocol


@dataclass(frozen=True)
class ApprovalRequest:
    session: str
    role: str
    tool: str
    resource: str | None
    arguments: dict[str, Any] = field(repr=False)

    def summary(self, max_len: int = 500) -> str:
        # Everything the agent controls is JSON-escaped (ASCII only), so control
        # characters and terminal escape sequences cannot disguise the request.
        args = json.dumps(self.arguments, sort_keys=True, default=str)
        if len(args) > max_len:
            args = args[:max_len] + "...(truncated)"
        esc = json.dumps
        return (
            f"session={esc(self.session)} role={esc(self.role)} tool={esc(self.tool)} "
            f"resource={esc(self.resource)} args={args}"
        )


class Approver(Protocol):
    async def approve(self, request: ApprovalRequest) -> bool: ...


class DenyAll:
    """The default: nothing that needs approval is approved."""

    async def approve(self, request: ApprovalRequest) -> bool:
        return False


class CallbackApprover:
    def __init__(self, fn: Callable[[ApprovalRequest], bool | Awaitable[bool]]) -> None:
        self._fn = fn

    async def approve(self, request: ApprovalRequest) -> bool:
        result = self._fn(request)
        if inspect.isawaitable(result):
            result = await result
        return result is True


class TerminalApprover:
    """Asks on the proxy's own console (not the agent's). Only an exact ``yes`` approves."""

    def __init__(self, inp: IO[str], out: IO[str]) -> None:
        self._in, self._out = inp, out
        self._lock = asyncio.Lock()

    async def approve(self, request: ApprovalRequest) -> bool:
        async with self._lock:  # one prompt at a time
            self._out.write(f"\n[mcp-contain] approval needed: {request.summary()}\nyes/no> ")
            self._out.flush()
            answer = await asyncio.to_thread(self._in.readline)
            return answer.strip() == "yes"


async def request_approval(approver: Approver, request: ApprovalRequest, timeout_s: float) -> bool:
    try:
        return (await asyncio.wait_for(approver.approve(request), timeout_s)) is True
    except Exception:  # noqa: BLE001 - any failure is a denial
        return False
