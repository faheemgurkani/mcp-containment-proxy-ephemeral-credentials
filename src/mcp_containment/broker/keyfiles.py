"""Reading the proxy's own keys and tokens: the signing key, the ledger key, the admin,
introspection and upstream tokens (#128).

These matter more than the secrets the proxy holds for tools. Whoever reads the signing
key can mint a credential every service accepts, and whoever reads the ledger key can
rewrite the ledger so that it still verifies. So, like ``FileSecretStore``, a file is
refused if other users could read it, and always refused if they could change it.

``allow_shared`` permits group/other *read* for container bind mounts, where the file's
owner is not the proxy's user and isolation comes from what is mounted where (the lab
mounts each zone's directory read-only into that zone only). It never permits write.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

MIN_TOKEN_CHARS = 16


class KeyFileError(Exception):
    pass


def read_private(path: str | os.PathLike[str], *, allow_shared: bool = False) -> bytes:
    p = Path(path)
    # Open once without following symlinks and check the open descriptor, so the file
    # cannot be swapped between the check and the read.
    try:
        fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        raise KeyFileError(f"{p} does not exist") from None
    except OSError:
        raise KeyFileError(f"{p} is not a regular file (symlinks are refused)") from None
    try:
        st = os.fstat(fd)  # on the descriptor: a directory must not reach fdopen
        if not stat.S_ISREG(st.st_mode):
            raise KeyFileError(f"{p} is not a regular file (symlinks are refused)")
        if st.st_mode & 0o022:
            raise KeyFileError(f"{p} is writable by group/others; chmod 600 it")
        if st.st_mode & 0o044 and not allow_shared:
            raise KeyFileError(
                f"{p} is readable by group/others; chmod 600 it "
                "(or pass --allow-shared-key-files for a read-only container mount)"
            )
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as f:
        return f.read()


def read_token(path: str | os.PathLike[str], *, allow_shared: bool = False) -> str:
    token = read_private(path, allow_shared=allow_shared).decode().strip()
    if len(token) < MIN_TOKEN_CHARS:
        raise KeyFileError(f"{path}: a token must be at least {MIN_TOKEN_CHARS} characters")
    return token
