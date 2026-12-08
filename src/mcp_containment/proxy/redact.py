"""Remove secrets from tool results before the agent sees them.

For each secret, the redactor also searches for its common encodings: base64
(standard and URL-safe, padded or not), hex (both cases), percent-encoding and
JSON string escaping. A tool that transforms a secret some other way (splits it,
reverses it, hashes it) defeats string matching; scenario C15 measures that residual.
Secrets shorter than ``MIN_LEN`` are refused rather than matched, since they would
cause false positives everywhere.

Fragments: for secrets of ``FRAGMENT_MIN_SECRET`` characters or more, any raw run of at
least ``FRAGMENT_LEN`` characters taken from the secret is also redacted, widened to the
longest run that is still part of the secret. This catches a secret printed in pieces
(found by the lab, scenario C15). Encoded or otherwise transformed fragments remain a
residual: the defence there is not to give such tools long-lived secrets at all.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from urllib.parse import unquote

from mcp_containment.encodings import MIN_LEN, PERCENT_RUN, encodings

__all__ = ["MASK", "MIN_LEN", "Redactor", "encodings"]
MASK = "[REDACTED]"
FRAGMENT_MIN_SECRET = 24
FRAGMENT_LEN = 12


class Redactor:
    def __init__(self, secrets: Iterable[str] = ()) -> None:
        self._forms: set[str] = set()
        self._pattern: re.Pattern[str] | None = None
        self._long: list[str] = []
        self._frag_pattern: re.Pattern[str] | None = None
        for s in secrets:
            self.add(s)

    def add(self, secret: str) -> None:
        if len(secret) < MIN_LEN:
            raise ValueError(f"secrets shorter than {MIN_LEN} characters cannot be redacted safely")
        self._forms |= encodings(secret)
        # longest first, so a longer encoding is not partly replaced by a shorter one
        alternatives = sorted(self._forms, key=len, reverse=True)
        self._pattern = re.compile("|".join(re.escape(f) for f in alternatives))
        if len(secret) >= FRAGMENT_MIN_SECRET:
            self._long.append(secret)
            windows = {
                s[i : i + FRAGMENT_LEN]
                for s in self._long
                for i in range(len(s) - FRAGMENT_LEN + 1)
            }
            self._frag_pattern = re.compile("|".join(re.escape(w) for w in sorted(windows)))

    def redact(self, text: str) -> tuple[str, int]:
        if self._pattern is None or not text:
            return text, 0
        n = 0
        if "%" in text:  # a run that decodes to a secret goes whole (#110)
            pattern = self._pattern

            def mask_run(m: re.Match[str]) -> str:
                nonlocal n
                if pattern.search(unquote(m.group(0))):
                    n += 1
                    return MASK
                return m.group(0)

            text = PERCENT_RUN.sub(mask_run, text)
        text, more = self._pattern.subn(MASK, text)
        n += more
        if self._frag_pattern is None:
            return text, n
        spans: list[tuple[int, int]] = []
        pos = 0
        while m := self._frag_pattern.search(text, pos):
            i, j = m.span()
            # widen to the longest run of text that is still part of some long secret
            while j < len(text) and any(text[i : j + 1] in s for s in self._long):
                j += 1
            while i > 0 and any(text[i - 1 : j] in s for s in self._long):
                i -= 1
            spans.append((i, j))
            pos = j
        for i, j in reversed(spans):
            text = text[:i] + MASK + text[j:]
        return text, n + len(spans)

    def with_extra(self, extra: Iterable[str]) -> _WithExtra:
        """This redactor plus per-call values (the credentials minted for one call).

        Per-call values are masked in every encoded form by plain string replacement: no
        regex is compiled per call (that cost about 1 ms a call, issue #100). Fragments of
        them are not searched for: a minted credential lives seconds, is bound to one
        service and resource, and the agent zone cannot reach that service.
        """
        forms = sorted({f for v in extra for f in encodings(v)}, key=len, reverse=True)
        return _WithExtra(self, forms)


class _WithExtra:
    def __init__(self, base: Redactor, forms: list[str]) -> None:
        self._base, self._forms = base, forms

    def redact(self, text: str) -> tuple[str, int]:
        n = 0
        for f in self._forms:
            if f in text:
                n += text.count(f)
                text = text.replace(f, MASK)
        text, m = self._base.redact(text)
        return text, n + m
