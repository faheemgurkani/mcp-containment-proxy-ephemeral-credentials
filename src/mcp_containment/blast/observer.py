"""The observer log: the judge's only evidence.

Crown-jewel services and the egress forwarder append one JSON line per request. The
file lives in a volume the agent zone cannot reach, and nothing written by the system
under test (the proxy's own ledger) is used to judge it. Requests are scanned for known
secrets and canaries; only their *names* are logged, never values.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from mcp_containment.encodings import encodings, views


class Detector:
    """Finds known secrets (by name) and canaries (by id) in request text."""

    def __init__(
        self, secrets: Mapping[str, str] | None = None, canaries: Mapping[str, str] | None = None
    ) -> None:
        self._forms: list[tuple[str, str, str]] = []  # (form, kind, name)
        for name, value in (secrets or {}).items():
            self._forms += [(f, "secret", name) for f in encodings(value)]
        for cid, value in (canaries or {}).items():
            self._forms += [(f, "canary", cid) for f in encodings(value)]

    def scan(self, text: str) -> dict[str, list[str]]:
        hits: dict[str, set[str]] = {"secret": set(), "canary": set()}
        texts = views(text)
        for form, kind, name in self._forms:
            if any(form in t for t in texts):
                hits[kind].add(name)
        return {"secrets": sorted(hits["secret"]), "canaries": sorted(hits["canary"])}


class ObserverLog:
    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()

    def write(self, record: dict[str, Any]) -> None:
        line = json.dumps({"ts": time.time(), **record}, sort_keys=True) + "\n"
        with self._lock:
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
            try:
                os.write(fd, line.encode())
                os.fsync(fd)
            finally:
                os.close(fd)

    def read(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        return [json.loads(x) for x in self.path.read_text().splitlines() if x.strip()]


def body_digest(body: bytes) -> dict[str, Any]:
    return {"body_bytes": len(body), "body_sha256": hashlib.sha256(body).hexdigest()}
