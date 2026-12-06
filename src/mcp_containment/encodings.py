"""The encoded forms of a secret that redaction and honeytoken detection look for.

Shared by ``proxy.redact`` and ``tripwire.honeytokens``; kept separate so neither
package has to import the other.
"""

from __future__ import annotations

import base64
import binascii
import json
from urllib.parse import quote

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
