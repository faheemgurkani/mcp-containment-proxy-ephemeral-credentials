"""Property tests: any sequence of records verifies, and any single changed byte in an
entry's content is caught."""

import os

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from mcp_containment.ledger import Event, Ledger

KEY = os.urandom(32)
fields = st.dictionaries(
    st.text(alphabet="abcdefghij", min_size=1, max_size=5),
    st.one_of(st.integers(-1000, 1000), st.booleans(), st.text(max_size=20)),
    max_size=4,
)
records = st.lists(st.tuples(st.sampled_from(list(Event)), fields), min_size=1, max_size=8)
cfg = settings(
    max_examples=60, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture]
)


@cfg
@given(records)
def test_any_sequence_of_records_verifies(tmp_path, recs):
    log = tmp_path / f"{os.urandom(6).hex()}.jsonl"
    ledger = Ledger(log, KEY)
    for event, f in recs:
        ledger.record(event, session="s", **f)
    assert Ledger.verify(log, KEY).ok


@cfg
@given(records, st.data())
def test_flipping_any_payload_byte_is_detected(tmp_path, recs, data):
    log = tmp_path / f"{os.urandom(6).hex()}.jsonl"
    ledger = Ledger(log, KEY)
    for event, f in recs:
        ledger.record(event, session="s", **f)
    raw = bytearray(log.read_bytes())
    start = raw.index(b'"payload":') + len(b'"payload":')
    end = raw.index(b',"prev_mac"', start)
    i = data.draw(st.integers(start, end - 1))
    raw[i] = ord("x") if raw[i] != ord("x") else ord("y")
    log.write_bytes(bytes(raw))
    assert not Ledger.verify(log, KEY).ok
