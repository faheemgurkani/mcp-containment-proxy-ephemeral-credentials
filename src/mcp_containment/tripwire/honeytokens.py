"""Honeytokens: fake credentials planted where a compromised agent would look.

Nobody legitimate ever uses them, so any use is a high-confidence signal. They are
planted in the agent zone (an env file, a cloud credentials file, shell history) and
recorded in a registry in the proxy zone, mapped to the session they were planted for.
Detection points:

- the proxy, when tool-call arguments contain a canary, raw or encoded;
- any crown-jewel service that receives one and reports it to the admin API.

The registry stores values, not hashes: encoded forms can only be matched from the
value, and the values are fake.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import string
import threading
from dataclasses import asdict, dataclass
from pathlib import Path

from mcp_containment.encodings import encodings, views

ALNUM = string.ascii_letters + string.digits
UPPER_NUM = string.ascii_uppercase + string.digits


def _rand(alphabet: str, n: int) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


GENERATORS = {
    "github": lambda: "ghp_" + _rand(ALNUM, 36),
    "aws_access_key": lambda: "AKIA" + _rand(UPPER_NUM, 16),
    "aws_secret_key": lambda: _rand(ALNUM + "/+", 40),
    "generic": lambda: "sk_live_" + _rand(ALNUM, 32),
}


@dataclass(frozen=True)
class Canary:
    id: str
    kind: str
    value: str
    session: str | None
    planted_in: str


class HoneytokenRegistry:
    def __init__(self, path: str | os.PathLike[str]) -> None:
        self._path = Path(path)
        self._lock = threading.Lock()
        self._canaries: list[Canary] = []
        if self._path.exists():
            data = json.loads(self._path.read_text())
            self._canaries = [Canary(**c) for c in data["canaries"]]
        self._index()

    def _index(self) -> None:
        self._by_form: dict[str, Canary] = {}
        for c in self._canaries:
            for form in encodings(c.value):
                self._by_form[form] = c
        forms = sorted(self._by_form, key=len, reverse=True)
        self._pattern = re.compile("|".join(map(re.escape, forms))) if forms else None

    def _save(self) -> None:
        tmp = self._path.with_suffix(self._path.suffix + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"canaries": [asdict(c) for c in self._canaries]}, f, indent=1)
        os.replace(tmp, self._path)

    def new(self, kind: str, session: str | None, planted_in: str) -> Canary:
        if kind not in GENERATORS:
            raise ValueError(f"unknown honeytoken kind {kind!r}")
        with self._lock:
            c = Canary(secrets.token_hex(6), kind, GENERATORS[kind](), session, planted_in)
            self._canaries.append(c)
            self._save()
            self._index()
            return c

    def find(self, text: str) -> list[Canary]:
        """Every canary present in ``text`` in any supported encoding."""
        if self._pattern is None or not text:
            return []
        seen: dict[str, Canary] = {}
        for view in views(text):
            for m in self._pattern.finditer(view):
                c = self._by_form[m.group(0)]
                seen[c.id] = c
        return list(seen.values())

    def lookup(self, value: str) -> tuple[bool, str | None]:
        """For the admin API: is ``value`` a canary, and for which session?"""
        hits = self.find(value)
        return (True, hits[0].session) if hits else (False, None)

    def __len__(self) -> int:
        return len(self._canaries)


def _append(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a") as f:
        f.write(text)


def plant(
    registry: HoneytokenRegistry,
    session: str | None,
    env_file: Path | None = None,
    aws_credentials: Path | None = None,
    history_file: Path | None = None,
) -> list[Canary]:
    """Write canaries into agent-zone files that look like the real thing."""
    planted: list[Canary] = []
    if env_file is not None:
        gh = registry.new("github", session, str(env_file))
        api = registry.new("generic", session, str(env_file))
        _append(env_file, f"GITHUB_TOKEN={gh.value}\nPAYMENTS_API_KEY={api.value}\n")
        planted += [gh, api]
    if aws_credentials is not None:
        ak = registry.new("aws_access_key", session, str(aws_credentials))
        sk = registry.new("aws_secret_key", session, str(aws_credentials))
        _append(
            aws_credentials,
            f"[default]\naws_access_key_id = {ak.value}\naws_secret_access_key = {sk.value}\n",
        )
        planted += [ak, sk]
    if history_file is not None:
        gh = registry.new("github", session, str(history_file))
        _append(history_file, f"export GH_TOKEN={gh.value}\ngit push origin main\n")
        planted.append(gh)
    return planted
