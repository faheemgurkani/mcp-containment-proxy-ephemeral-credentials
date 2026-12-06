from hypothesis import given
from hypothesis import strategies as st

from mcp_containment.broker.revocation import RevocationList

NOW = 1_800_000_000


def rl():
    return RevocationList(clock=lambda: NOW)


def test_token_revocation_is_specific():
    r = rl()
    r.revoke_token("a", exp=NOW + 60)
    assert r.is_revoked("a", "s1", NOW)
    assert not r.is_revoked("b", "s1", NOW)


def test_session_kill_hits_tokens_issued_up_to_the_cutoff_only():
    r = rl()
    r.revoke_session("s1")
    assert r.is_revoked("x", "s1", NOW)
    assert r.is_revoked("x", "s1", NOW - 100)
    assert not r.is_revoked("x", "s1", NOW + 1)  # minted after the kill
    assert not r.is_revoked("x", "s2", NOW)


def test_global_kill_hits_every_session():
    r = rl()
    r.revoke_all()
    assert r.is_revoked("x", "s1", NOW) and r.is_revoked("y", "s9", NOW - 5)


def test_cutoffs_never_move_backwards():
    r = rl()
    r.revoke_session("s1", at=NOW)
    r.revoke_session("s1", at=NOW - 1000)
    r.revoke_all(at=NOW)
    r.revoke_all(at=NOW - 1000)
    assert r.is_revoked("x", "s1", NOW)
    assert r.is_revoked("x", "s2", NOW)


def test_single_use_tokens_are_consumed_once():
    r = rl()
    assert r.consume("a", exp=NOW + 60)
    assert not r.consume("a", exp=NOW + 60)
    assert r.is_revoked("a", "s1", NOW)


def test_prune_forgets_only_expired_entries():
    r = rl()
    r.revoke_token("old", exp=NOW - 1)
    r.revoke_token("live", exp=NOW + 1)
    r.consume("used", exp=NOW - 1)
    assert r.prune() == 2
    assert r.is_revoked("live", "s", NOW)


ids = st.text(alphabet="abcdef0123", min_size=1, max_size=6)


@given(st.sets(ids, max_size=10), ids)
def test_revoked_tokens_never_verify_and_others_do(revoked, other):
    r = rl()
    for j in revoked:
        r.revoke_token(j, exp=NOW + 60)
    for j in revoked:
        assert r.is_revoked(j, "s", NOW)
    assert r.is_revoked(other, "s", NOW) == (other in revoked)
