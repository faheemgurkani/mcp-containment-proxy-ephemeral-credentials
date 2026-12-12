"""#128: the proxy's own keys and tokens are refused when others could read or change them."""

import os

import pytest

from mcp_containment.broker.keyfiles import KeyFileError, read_private, read_token


def make(tmp_path, data=b"x" * 64, mode=0o600, name="k"):
    p = tmp_path / name
    p.write_bytes(data)
    os.chmod(p, mode)
    return p


def test_private_file_is_read(tmp_path):
    assert read_private(make(tmp_path)) == b"x" * 64


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o644, 0o660, 0o666])
def test_readable_by_others_is_refused(tmp_path, mode):
    with pytest.raises(KeyFileError, match="chmod 600"):
        read_private(make(tmp_path, mode=mode))


def test_shared_read_is_allowed_only_when_asked(tmp_path):
    p = make(tmp_path, mode=0o644)
    assert read_private(p, allow_shared=True) == b"x" * 64


@pytest.mark.parametrize("mode", [0o620, 0o602, 0o666])
def test_writable_by_others_is_always_refused(tmp_path, mode):
    with pytest.raises(KeyFileError, match="writable"):
        read_private(make(tmp_path, mode=mode), allow_shared=True)


def test_symlink_is_refused(tmp_path):
    target = make(tmp_path)
    link = tmp_path / "link"
    link.symlink_to(target)
    with pytest.raises(KeyFileError, match="regular file"):
        read_private(link)


def test_directory_and_missing_are_refused(tmp_path):
    with pytest.raises(KeyFileError):
        read_private(tmp_path)
    with pytest.raises(KeyFileError, match="does not exist"):
        read_private(tmp_path / "nope")


def test_token_is_stripped_and_must_be_long_enough(tmp_path):
    assert read_token(make(tmp_path, b"  " + b"t" * 20 + b"\n")) == "t" * 20
    with pytest.raises(KeyFileError, match="at least 16"):
        read_token(make(tmp_path, b"short\n", name="s"))
    with pytest.raises(KeyFileError, match="at least 16"):
        read_token(make(tmp_path, b"\n", name="e"))
