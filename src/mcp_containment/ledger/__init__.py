"""Hash-chained ledger of every containment decision.

A thin layer over the audit chain from ``mcp-gateway-lab``: RFC 8785 canonical JSON, an
HMAC-SHA256 chain with sequence numbers, fsync'd writes that fail closed, and an optional
head anchor kept outside the agent zone. This module fixes the event vocabulary so the
judge and ``mcp-gateway-lab``'s verifier read the same records.
"""

from __future__ import annotations

import os
from enum import StrEnum
from typing import Any

from mcp_lab.gateway.audit.anchor import FileAnchor
from mcp_lab.gateway.audit.chain import AuditChain, AuditWriteError
from mcp_lab.gateway.audit.verify import VerifyReport, verify_log

__all__ = ["AuditWriteError", "Event", "Ledger", "VerifyReport"]


class Event(StrEnum):
    """Every kind of record the proxy writes."""

    SESSION_OPEN = "session.open"
    DECISION = "policy.decision"
    MINT = "credential.mint"
    REVOKE = "credential.revoke"
    CALL_RESULT = "call.result"
    REDACTION = "output.redaction"
    TRIPWIRE = "tripwire.hit"
    KILL = "session.kill"


class Ledger:
    """Append-only record. ``record`` raises ``AuditWriteError`` if the write fails;
    callers must then refuse the action (fail closed)."""

    def __init__(
        self,
        path: str | os.PathLike[str],
        key: bytes,
        anchor_path: str | os.PathLike[str] | None = None,
    ) -> None:
        anchor = FileAnchor(anchor_path) if anchor_path is not None else None
        self._chain = AuditChain(path, key, anchor)

    @property
    def chain(self) -> AuditChain:
        return self._chain

    def record(self, event: Event, session: str | None = None, **fields: Any) -> dict[str, Any]:
        return self._chain.append(str(event), dict(fields), session=session)

    @staticmethod
    def verify(
        path: str | os.PathLike[str],
        key: bytes,
        anchor_path: str | os.PathLike[str] | None = None,
    ) -> VerifyReport:
        head = FileAnchor(anchor_path).read() if anchor_path is not None else None
        return verify_log(path, key, anchor_head=head)
