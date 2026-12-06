"""For tool servers behind ``mcp-contain``: where the proxy puts the per-call credential.

The proxy sends the credential in the tools/call request's ``_meta`` under these keys.
The agent never sees ``_meta`` on the way in (the proxy drops whatever the agent sent)
or on the way out, so a tool server that reads credentials only from here never needs
a long-lived secret in its own environment.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

META_PREFIX = "io.github.faheemgurkani.mcp-contain/"
META_CREDENTIAL = META_PREFIX + "credential"  # JWT minted for this call
META_SECRET = META_PREFIX + "secret"  # static upstream secret, if the policy injects one
META_SESSION = META_PREFIX + "session"


def from_meta(meta: Mapping[str, Any] | None, key: str) -> str | None:
    if not meta:
        return None
    value = meta.get(key)
    return value if isinstance(value, str) and value else None


def credential(meta: Mapping[str, Any] | None) -> str | None:
    return from_meta(meta, META_CREDENTIAL)


def secret(meta: Mapping[str, Any] | None) -> str | None:
    return from_meta(meta, META_SECRET)
