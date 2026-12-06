"""Remove secrets from tool results before the agent sees them.

For each secret, the redactor also searches for its common encodings: base64
(standard and URL-safe, padded or not), hex (both cases), percent-encoding and
JSON string escaping. A tool that transforms a secret some other way (splits it,
reverses it, hashes it) defeats string matching; scenario C15 measures that residual.
Secrets shorter than ``MIN_LEN`` are refused rather than matched, since they would
cause false positives everywhere.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Iterable
from urllib.parse import quote

MIN_LEN = 8
MASK = "[REDACTED]"


def encodings(secret: str) -> set[str]:
    raw = secret.encode()
    b64 = base64.b64encode(raw).decode()
    b64u = base64.urlsafe_b64encode(raw).decode()
    hx = binascii.hexlify(raw).decode()
    forms = {
        secret,
        b64,
        b64.rstrip("="),
        b64u,
        b64u.rstrip("="),
        hx,
        hx.upper(),
        quote(secret, safe=""),
        json.dumps(secret)[1:-1],
    }
    return {f for f in forms if len(f) >= MIN_LEN}


class Redactor:
    def __init__(self, secrets: Iterable[str] = ()) -> None:
        self._forms: set[str] = set()
        self._pattern: re.Pattern[str] | None = None
        for s in secrets:
            self.add(s)

    def add(self, secret: str) -> None:
        if len(secret) < MIN_LEN:
            raise ValueError(f"secrets shorter than {MIN_LEN} characters cannot be redacted safely")
        self._forms |= encodings(secret)
        # longest first, so a longer encoding is not partly replaced by a shorter one
        alternatives = sorted(self._forms, key=len, reverse=True)
        self._pattern = re.compile("|".join(re.escape(f) for f in alternatives))

    def redact(self, text: str) -> tuple[str, int]:
        if self._pattern is None or not text:
            return text, 0
        return self._pattern.subn(MASK, text)

    def with_extra(self, extra: Iterable[str]) -> Redactor:
        """A copy that also redacts per-call values (the credentials minted for this call)."""
        r = Redactor()
        r._forms = set(self._forms)
        r._pattern = self._pattern
        for s in extra:
            r.add(s)
        return r
