"""The encoded forms of a secret that redaction and honeytoken detection look for.

Shared by ``proxy.redact`` and ``tripwire.honeytokens``; kept separate so neither
package has to import the other.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from urllib.parse import quote, unquote

MIN_LEN = 8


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


# A run of URL text with at least one %XX escape. quote() leaves letters and digits as
# they are, but a secret with *every* byte escaped is just as valid and decodes the same
# (issue #110), so matching also looks at the decoded run.
PERCENT_RUN = re.compile(
    r"(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9._~+/=-])*%[0-9A-Fa-f]{2}(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9._~+/=-])*"
)


def views(text: str) -> list[str]:
    """The text, and the text with percent-escapes decoded (if it has any)."""
    return [text, unquote(text)] if "%" in text else [text]
