"""#156: session tokens can expire, and removing one takes effect without a restart."""

import os
import time

import pytest
import yaml
from mcp_lab.gateway.identity import hash_token

from mcp_containment.proxy.sessions import SessionFile, parse_ttl

NOW = 2_000_000_000.0


def write(path, *entries, mtime=None):
    path.write_text(yaml.safe_dump({"sessions": list(entries)}))
    if mtime is not None:
        os.utime(path, (mtime, mtime))


def entry(principal, token, expires_at=None):
    e = {"principal": principal, "role": "developer", "token_sha256": hash_token(token)}
    if expires_at is not None:
        e["expires_at"] = expires_at
    return e


def test_a_token_without_expiry_resolves(tmp_path):
    p = tmp_path / "s.yaml"
    write(p, entry("alice", "tok-a"))
    s = SessionFile(p, clock=lambda: NOW)
    assert s.resolve("tok-a").name == "alice"
    assert s.lookup("tok-a")[0] == "ok"
    assert s.resolve("nope") is None and s.lookup("nope")[0] == "unknown"
    assert s.resolve(None) is None


def test_an_expired_token_is_refused(tmp_path):
    p = tmp_path / "s.yaml"
    write(p, entry("alice", "tok-a", "2033-05-18T03:33:19Z"), entry("bob", "tok-b", NOW + 60))
    s = SessionFile(p, clock=lambda: NOW)
    assert s.resolve("tok-a") is None and s.lookup("tok-a") == ("expired", "alice")
    assert s.resolve("tok-b").name == "bob"
    later = SessionFile(p, clock=lambda: NOW + 61)
    assert later.resolve("tok-b") is None


def test_removing_a_session_needs_no_restart(tmp_path):
    p = tmp_path / "s.yaml"
    write(p, entry("alice", "tok-a"), entry("bob", "tok-b"), mtime=time.time() - 10)
    s = SessionFile(p)
    assert s.resolve("tok-b").name == "bob"
    write(p, entry("alice", "tok-a"))
    assert s.resolve("tok-b") is None and s.resolve("tok-a").name == "alice"


def test_a_broken_file_after_a_change_refuses_everyone_until_fixed(tmp_path):
    p = tmp_path / "s.yaml"
    write(p, entry("alice", "tok-a"), mtime=time.time() - 10)
    s = SessionFile(p)
    assert s.resolve("tok-a")
    p.write_text("sessions: [ {principal: alice, ")  # half-written edit
    assert s.resolve("tok-a") is None and s.lookup("tok-a")[0] == "unavailable"
    write(p, entry("alice", "tok-a"))
    assert s.resolve("tok-a").name == "alice"


def test_a_broken_file_at_start_is_an_error(tmp_path):
    p = tmp_path / "s.yaml"
    p.write_text("sessions: [ {")
    with pytest.raises(ValueError):
        SessionFile(p)


@pytest.mark.parametrize(("text", "seconds"), [("90", 90), ("30m", 1800), ("8h", 28800),
                                               ("2d", 172800), ("1h30m", 5400)])  # fmt: skip
def test_ttl_parsing(text, seconds):
    assert parse_ttl(text) == seconds


@pytest.mark.parametrize("text", ["", "0", "-5m", "8x", "h", "1e9"])
def test_bad_ttls_are_refused(text):
    with pytest.raises(ValueError):
        parse_ttl(text)
