"""Resource rules: which paths, hosts or names a tool argument may refer to.

Matching happens on a normalised form so the agent cannot dress up a forbidden
resource: paths are made absolute-only and collapsed (``/w/../etc`` -> ``/etc``), hosts
are lower-cased and stripped of credentials and ports. Patterns use ``*`` (anything but
``/``) and ``**`` (anything, including ``/``).
"""

from __future__ import annotations

import posixpath
import re
from functools import lru_cache
from urllib.parse import urlsplit


class ResourceError(ValueError):
    """The argument cannot be normalised; treat as a denial."""


def normalise_path(value: str) -> str:
    if "\x00" in value:
        raise ResourceError("path contains NUL")
    if not value.startswith("/"):
        raise ResourceError("path must be absolute")
    norm = posixpath.normpath(value)
    return "/" + norm.lstrip("/")  # normpath keeps a leading '//' as-is; collapse it


def normalise_host(value: str) -> str:
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"}:
        raise ResourceError("URL scheme must be http or https")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise ResourceError("URL has no host")
    return host


def normalise_name(value: str) -> str:
    if "\x00" in value or not value:
        raise ResourceError("name is empty or contains NUL")
    return value


NORMALISERS = {"path": normalise_path, "host": normalise_host, "name": normalise_name}


@lru_cache(maxsize=1024)
def _compile(pattern: str, sep: str) -> re.Pattern[str]:
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append(f"[^{re.escape(sep)}]*")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out))


def matches(kind: str, value: str, patterns: list[str]) -> bool:
    sep = "." if kind == "host" else "/"
    return any(_compile(p, sep).fullmatch(value) for p in patterns)
