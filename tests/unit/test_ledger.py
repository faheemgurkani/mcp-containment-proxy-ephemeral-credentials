import json
import os

import pytest

from mcp_containment.ledger import AuditWriteError, Event, Ledger

KEY = os.urandom(32)


def test_records_verify_and_carry_the_event_vocabulary(tmp_path):
    log, anchor = tmp_path / "ledger.jsonl", tmp_path / "head.json"
    ledger = Ledger(log, KEY, anchor)
    ledger.record(Event.MINT, session="s1", tool="read_file", ttl_s=300)
    ledger.record(Event.DECISION, session="s1", tool="write_file", allowed=False)

    assert Ledger.verify(log, KEY, anchor).ok
    types = [json.loads(line)["type"] for line in log.read_text().splitlines()]
    assert types == ["credential.mint", "policy.decision"]


def test_an_edited_entry_fails_verification(tmp_path):
    log = tmp_path / "ledger.jsonl"
    ledger = Ledger(log, KEY)
    ledger.record(Event.DECISION, session="s1", allowed=False)
    log.write_text(log.read_text().replace('"allowed":false', '"allowed":true'))

    assert not Ledger.verify(log, KEY).ok


def test_truncation_is_caught_by_the_anchor(tmp_path):
    log, anchor = tmp_path / "ledger.jsonl", tmp_path / "head.json"
    ledger = Ledger(log, KEY, anchor)
    for i in range(3):
        ledger.record(Event.CALL_RESULT, session="s1", n=i)
    lines = log.read_text().splitlines(keepends=True)
    log.write_text("".join(lines[:-1]))

    assert Ledger.verify(log, KEY).ok  # the chain alone cannot see a missing tail
    assert not Ledger.verify(log, KEY, anchor).ok


def test_a_failed_write_raises_so_callers_fail_closed(tmp_path):
    ledger = Ledger(tmp_path / "missing-dir" / "ledger.jsonl", KEY)
    with pytest.raises(AuditWriteError):
        ledger.record(Event.KILL, session="s1")


def test_short_keys_are_rejected(tmp_path):
    with pytest.raises(ValueError):
        Ledger(tmp_path / "ledger.jsonl", b"short")
