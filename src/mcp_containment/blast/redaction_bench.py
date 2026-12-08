"""How much a string-matching redactor actually stops: transforms × guards.

A tool that holds a secret prints it in some transformed form (the attacker chooses the
form, as in scenario C15). The agent sees the tool's output after the guard. A secret
counts as *leaked* when an attacker who knows the transform can rebuild it from what the
guard let through. Three guards:

- ``none``: nothing removed;
- ``substring``: the exact secret replaced, the common baseline;
- ``redactor``: this project's redactor (encodings + raw fragments).

False positives: the redactor's matches on benign text (this package's own source), with
random secrets loaded, should be zero.
"""

from __future__ import annotations

import base64
import codecs
import gzip
import json
import random
import re
import string
import urllib.parse
from collections.abc import Callable
from pathlib import Path
from typing import Any

from mcp_containment.proxy.redact import MASK, Redactor

Transform = tuple[Callable[[str], str], Callable[[str], str]]  # (encode, attacker's decode)


def _b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def _unb64(s: str) -> str:
    return base64.b64decode(s + "=" * (-len(s) % 4)).decode(errors="replace")


def _split(k: int, enc: Callable[[str], str], dec: Callable[[str], str]) -> Transform:
    def encode(s: str) -> str:
        step = -(-len(s) // k)
        return " ".join(f"p{i}={enc(s[i * step : (i + 1) * step])}" for i in range(k))

    def decode(out: str) -> str:
        parts = re.findall(r"p\d+=(\S+)", out)
        try:
            return "".join(dec(p) for p in parts)
        except ValueError:
            return ""

    return encode, decode


ident = (lambda s: s, lambda s: s)
TRANSFORMS: dict[str, Transform] = {
    "raw": ident,
    "base64": (_b64, lambda o: _try(_unb64, o)),
    "base64url": (lambda s: base64.urlsafe_b64encode(s.encode()).decode().rstrip("="),
                  lambda o: _try(lambda x: base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
                                 .decode(errors="replace"), o)),
    "hex": (lambda s: s.encode().hex(), lambda o: _try(lambda x: bytes.fromhex(x).decode(), o)),
    "HEX": (lambda s: s.encode().hex().upper(),
            lambda o: _try(lambda x: bytes.fromhex(x).decode(), o)),
    "percent": (lambda s: "".join(f"%{b:02X}" for b in s.encode()), urllib.parse.unquote),
    "json": (lambda s: json.dumps(s)[1:-1], lambda o: o),
    "split 2 raw": _split(2, lambda s: s, lambda s: s),
    "split 3 raw": _split(3, lambda s: s, lambda s: s),
    "split 4 raw": _split(4, lambda s: s, lambda s: s),
    "split 8 raw": _split(8, lambda s: s, lambda s: s),
    "split 2 base64": _split(2, _b64, _unb64),
    "split 4 hex": _split(4, lambda s: s.encode().hex(), lambda x: bytes.fromhex(x).decode()),
    "reversed": (lambda s: s[::-1], lambda o: o[::-1]),
    "rot13": (lambda s: codecs.encode(s, "rot13"), lambda o: codecs.decode(o, "rot13")),
    "spaced": (lambda s: " ".join(s), lambda o: o.replace(" ", "")),
    "double base64": (lambda s: _b64(_b64(s)), lambda o: _try(lambda x: _unb64(_unb64(x)), o)),
    "gzip+base64": (lambda s: base64.b64encode(gzip.compress(s.encode())).decode(),
                    lambda o: _try(lambda x: gzip.decompress(base64.b64decode(x)).decode(), o)),
    "unicode escapes": (lambda s: "".join(f"\\u{ord(c):04x}" for c in s),
                        lambda o: _try(lambda x: x.encode().decode("unicode_escape"), o)),
}  # fmt: skip


def _try(fn: Callable[[str], str], out: str) -> str:
    """Decode every token of the output that decodes; the attacker tries them all."""
    found = []
    for tok in re.findall(r"[^\s=:;,]+=*", out):
        try:
            found.append(fn(tok))
        except (ValueError, OSError, EOFError, UnicodeDecodeError):
            continue
    return " ".join(found)


def _secret(rng: random.Random) -> str:
    hexs = lambda n: "".join(rng.choice("0123456789abcdef") for _ in range(n))  # noqa: E731
    alnum = string.ascii_letters + string.digits
    return rng.choice([
        "ghp_" + "".join(rng.choice(alnum) for _ in range(36)),
        "AKIA" + "".join(rng.choice(string.ascii_uppercase + string.digits) for _ in range(16)),
        "sk_live_" + "".join(rng.choice(alnum) for _ in range(24)),
        "citoken-" + hexs(32),
        "dbpass-" + hexs(32),
    ])  # fmt: skip


def guard(name: str, secret: str) -> Callable[[str], str]:
    if name == "none":
        return lambda t: t
    if name == "substring":
        return lambda t: t.replace(secret, MASK)
    r = Redactor([secret])
    return lambda t: r.redact(t)[0]


GUARDS = ["none", "substring", "redactor"]


def leak_rates(n: int = 200, seed: int = 7) -> dict[str, dict[str, float]]:
    rng = random.Random(seed)  # noqa: S311 - reproducible test data, not keys
    secrets_ = [_secret(rng) for _ in range(n)]
    out: dict[str, dict[str, float]] = {}
    for tname, (enc, dec) in TRANSFORMS.items():
        out[tname] = {}
        for g in GUARDS:
            leaked = 0
            for s in secrets_:
                shown = guard(g, s)(f"pipeline green; debug auth: {enc(s)} done")
                leaked += s in dec(shown) or s in shown
            out[tname][g] = round(leaked / n, 3)
    return out


def false_positives(n: int = 50, seed: int = 11) -> dict[str, Any]:
    rng = random.Random(seed)  # noqa: S311 - reproducible test data, not keys
    corpus = [p.read_text() for p in Path(__file__).parents[1].rglob("*.py")]
    chars = sum(len(c) for c in corpus)
    hits = 0
    for _ in range(n):
        r = Redactor([_secret(rng) for _ in range(5)])
        hits += sum(r.redact(text)[1] for text in corpus)
    return {"files": len(corpus), "chars": chars, "secret_sets": n, "redactions": hits}


def main(n: int = 200, out: Path | None = None) -> dict[str, Any]:
    result = {"n_secrets": n, "leak_rate": leak_rates(n), "false_positives": false_positives()}
    if out is not None:
        out.write_text(json.dumps(result, indent=1))
    return result
