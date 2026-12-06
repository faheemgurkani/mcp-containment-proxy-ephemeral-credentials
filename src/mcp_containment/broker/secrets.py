"""Custody of upstream secrets.

Secrets are read only in the proxy zone and are wrapped in ``Secret`` so a value never
shows up in ``repr``, ``str``, logs or exception messages by accident. Code that must
hand a value to an upstream calls ``reveal()`` explicitly, which keeps every disclosure
point greppable.
"""

from __future__ import annotations

import json
import os
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import Protocol

import yaml


class SecretError(Exception):
    """A secret is missing or its source is unsafe. Messages never contain values."""


class Secret:
    __slots__ = ("_name", "_value")

    def __init__(self, name: str, value: str) -> None:
        if not value:
            raise SecretError(f"secret {name!r} is empty")
        self._name = name
        self._value = value

    @property
    def name(self) -> str:
        return self._name

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return f"Secret({self._name!r}, '***')"

    __str__ = __repr__

    def __eq__(self, other: object) -> bool:
        return NotImplemented

    __hash__ = None  # type: ignore[assignment]

    def __reduce__(self):  # refuse pickling, which would copy the value out
        raise TypeError("Secret values cannot be pickled")


class SecretStore(Protocol):
    def get(self, name: str) -> Secret: ...

    def names(self) -> list[str]: ...


class _MappingStore:
    def __init__(self, values: Mapping[str, str], source: str) -> None:
        self._secrets = {k: Secret(k, v) for k, v in values.items()}
        self._source = source

    def get(self, name: str) -> Secret:
        try:
            return self._secrets[name]
        except KeyError:
            raise SecretError(f"no secret named {name!r} in {self._source}") from None

    def names(self) -> list[str]:
        return sorted(self._secrets)


class FileSecretStore(_MappingStore):
    """A YAML or JSON mapping of name -> value. Refused if group or others can read or
    write it, or if it is not a regular file owned by the current user."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        p = Path(path)
        # Open once without following symlinks and check the open descriptor, so the file
        # cannot be swapped between the check and the read.
        try:
            fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except FileNotFoundError:
            raise SecretError(f"secret file {p} does not exist") from None
        except OSError:
            raise SecretError(f"secret file {p} is not a regular file") from None
        with os.fdopen(fd, "r", encoding="utf-8") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise SecretError(f"secret file {p} is not a regular file")
            if st.st_mode & 0o077:
                raise SecretError(f"secret file {p} is accessible to group/others; chmod 600 it")
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                raise SecretError(f"secret file {p} is not owned by the current user")
            text = f.read()
        data = json.loads(text) if p.suffix == ".json" else yaml.safe_load(text)
        if not isinstance(data, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in data.items()
        ):
            raise SecretError(f"secret file {p} must be a mapping of string names to strings")
        super().__init__(data, str(p))


class EnvSecretStore(_MappingStore):
    """Every environment variable starting with ``prefix``; the prefix is stripped and the
    rest lower-cased (``MCP_CONTAIN_SECRET_GITHUB_TOKEN`` -> ``github_token``)."""

    def __init__(
        self, prefix: str = "MCP_CONTAIN_SECRET_", environ: Mapping[str, str] | None = None
    ) -> None:
        env = os.environ if environ is None else environ
        values = {k[len(prefix) :].lower(): v for k, v in env.items() if k.startswith(prefix)}
        super().__init__(values, f"environment ({prefix}*)")
