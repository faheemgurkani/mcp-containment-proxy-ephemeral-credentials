"""Resource rules: which paths, hosts or names a tool argument may refer to.

Matching happens on a normalised form so the agent cannot dress up a forbidden
resource: paths are made absolute-only and collapsed (``/w/../etc`` -> ``/etc``), hosts
are lower-cased and stripped of credentials and ports. Patterns use ``*`` (anything but
``/``) and ``**`` (anything, including ``/``).
"""

from __future__ import annotations

import posixpath
import re
import unicodedata
from functools import lru_cache
from urllib.parse import urlsplit


class ResourceError(ValueError):
    """The argument cannot be normalised; treat as a denial."""


# Unicode that a person cannot see correctly, or that some layer will silently change:
# controls, format characters (bidi, zero-width, tags), private use, unassigned, and
# separators. Plus anything NFKC would rewrite: U+FF0F becomes '/', so acme/x／..／other
# would pass acme/* here and climb out after a service normalises it (#167).
_UNSAFE_CATEGORIES = {"Cc", "Cf", "Co", "Cn", "Zl", "Zp", "Zs"}


def _refuse_unicode_tricks(value: str, kind: str) -> None:
    for c in value:
        if c != " " and unicodedata.category(c) in _UNSAFE_CATEGORIES:  # paths have spaces
            raise ResourceError(f"{kind} contains U+{ord(c):04X} ({unicodedata.category(c)})")
    if unicodedata.normalize("NFKC", value) != value:
        raise ResourceError(f"{kind} is not in NFKC form, so it could mean another")


def normalise_path(value: str) -> str:
    if "\x00" in value:
        raise ResourceError("path contains NUL")
    _refuse_unicode_tricks(value, "path")
    if not value.startswith("/"):
        raise ResourceError("path must be absolute")
    norm = posixpath.normpath(value)
    return "/" + norm.lstrip("/")  # normpath keeps a leading '//' as-is; collapse it


# The authority of a URL the policy will accept: a plain DNS name or IPv4 address, or a
# bracketed IPv6 literal, and an optional port. Nothing else: no userinfo, no escapes.
_AUTHORITY = re.compile(r"(?:[a-z0-9](?:[a-z0-9.-]*[a-z0-9.])?|\[[0-9a-f:.]+\])(?::[0-9]{1,5})?")


def normalise_host(value: str) -> str:
    """The host a URL points at, or a refusal if HTTP clients could disagree about it.

    The tool behind the proxy parses the URL again with its own client, and clients do not
    agree: ``http://evil\\@docs.lab/`` is host ``docs.lab`` to Python's ``urlsplit`` but
    ``evil`` to every WHATWG parser (Node, browsers), which reads the backslash as a
    path separator. So instead of guessing, the policy refuses any URL whose host is not
    obvious: userinfo, backslashes, whitespace or control characters anywhere,
    percent-escapes or non-ASCII in the authority (issue #94).
    """
    if any(c == "\\" or ord(c) <= 0x20 or ord(c) == 0x7F for c in value):
        raise ResourceError("URL contains a backslash, whitespace or a control character")
    if not value.isascii():
        raise ResourceError("URL must be ASCII")
    scheme, sep, rest = value.partition("://")
    if not sep or scheme.lower() not in {"http", "https"}:
        raise ResourceError("URL scheme must be http or https")
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0].lower()
    if not _AUTHORITY.fullmatch(authority):
        raise ResourceError("URL authority must be a plain host[:port]")
    try:
        parts = urlsplit(value)
        host = (parts.hostname or "").rstrip(".").lower()
        _ = parts.port  # raises on a malformed port
    except ValueError as e:
        raise ResourceError(f"URL cannot be parsed: {e}") from None
    if not host:
        raise ResourceError("URL has no host")
    # belt and braces: the host we decide on must be the one we read ourselves
    if host.strip("[]") != authority.rsplit(":", 1)[0].strip("[]").rstrip(".") and not (
        authority.startswith("[") and host == authority[1 : authority.index("]")]
    ):
        raise ResourceError("URL host is ambiguous")
    return host


def normalise_name(value: str) -> str:
    """A ``/``-separated name (``org/repo``, a bucket key), refused if it could mean another.

    Tools put names into URLs and paths, where ``..`` climbs, ``?`` and ``#`` end the
    path and ``%`` decodes later. ``acme/..`` matched ``acme/*`` until issue #106.
    """
    if not value:
        raise ResourceError("name is empty")
    if any(c in "\\?#%" or ord(c) <= 0x20 or ord(c) == 0x7F for c in value):
        raise ResourceError("name contains \\ ? # % whitespace or a control character")
    if any(seg in ("", ".", "..") for seg in value.split("/")):
        raise ResourceError("name has an empty, '.' or '..' segment")
    _refuse_unicode_tricks(value, "name")
    return value


def normalise_url(value: str) -> str:
    """``host/path`` of a URL with no query string or fragment (issue #98).

    The ``host`` kind bounds where a call goes but not what it carries: a query string or
    a made-up path can hold any data. ``url`` rules name the pages a tool may fetch, so an
    allowed destination stops being an open channel. The host gets the same checks as the
    ``host`` kind; the path must be plain (no ``%``, no dot segments after normalising).
    """
    host = normalise_host(value)
    if "?" in value or "#" in value:
        raise ResourceError("url resources take no query string or fragment")
    rest = value.partition("://")[2]
    slash = rest.find("/")
    path = rest[slash:] if slash >= 0 else "/"
    if "%" in path:
        raise ResourceError("url path must not contain percent-escapes")
    norm = posixpath.normpath(path)
    norm = "/" + norm.lstrip("/") if norm != "/" else "/"
    if norm != path.rstrip("/") and not (path == "/" and norm == "/"):
        raise ResourceError("url path is not in normal form")
    return host + norm


NORMALISERS = {
    "path": normalise_path,
    "host": normalise_host,
    "name": normalise_name,
    "url": normalise_url,
}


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
    sep = "." if kind == "host" else "/"  # url: host/path, matched like a path
    return any(_compile(p, sep).fullmatch(value) for p in patterns)
