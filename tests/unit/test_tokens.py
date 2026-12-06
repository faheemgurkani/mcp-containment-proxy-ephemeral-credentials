import time

import jwt
import pytest

from mcp_containment.broker.keys import (
    generate_signing_key,
    load_public_key,
    load_signing_key,
    public_pem,
    write_signing_key,
)
from mcp_containment.broker.revocation import RevocationList
from mcp_containment.broker.tokens import (
    Grant,
    MintRefused,
    Reason,
    TokenMinter,
    TokenRejected,
    TokenVerifier,
)

ISS, AUD = "mcp-contain", "git-forge"
KEY = generate_signing_key()


def setup(clock=time.time, key=KEY):
    rl = RevocationList()
    minter = TokenMinter(key, ISS, rl, clock=clock)
    verifier = TokenVerifier(KEY.public_key(), ISS, AUD, rl)
    return rl, minter, verifier


def grant(**kw):
    base = dict(session="s1", audience=AUD, scopes=("repo:read",))
    return Grant(**{**base, **kw})


def rejected(verifier, token, scope="repo:read", resource=None):
    with pytest.raises(TokenRejected) as e:
        verifier.verify(token, scope, resource)
    return e.value.reason


def raw(claims, alg="EdDSA", key=KEY, headers=None):
    return jwt.encode(claims, key, algorithm=alg, headers=headers)


def claims(**kw):
    now = int(time.time())
    base = {
        "iss": ISS, "sub": "s1", "aud": AUD, "iat": now, "nbf": now,
        "exp": now + 60, "jti": "j1", "scope": "repo:read",
    }  # fmt: skip
    base.update(kw)
    return {k: v for k, v in base.items() if v is not None}


def test_a_minted_token_verifies_with_its_claims():
    _, minter, verifier = setup()
    m = minter.mint(grant(resource="org/repo"))
    c = verifier.verify(m.token, "repo:read", "org/repo")
    assert (c["sub"], c["aud"], c["res"], c["jti"]) == ("s1", AUD, "org/repo", m.jti)
    assert c["exp"] - c["iat"] == 300


def test_alg_none_is_rejected():
    tok = jwt.encode(claims(), None, algorithm="none")
    assert rejected(setup()[2], tok) == Reason.BAD_ALGORITHM


def test_hmac_signed_tokens_are_rejected():
    # algorithm confusion: a verifier must never accept a symmetric algorithm
    tok = jwt.encode(claims(), b"x" * 32, algorithm="HS256")
    assert rejected(setup()[2], tok) == Reason.BAD_ALGORITHM


def test_a_token_signed_by_another_key_is_rejected():
    tok = raw(claims(), key=generate_signing_key())
    assert rejected(setup()[2], tok) == Reason.BAD_SIGNATURE


@pytest.mark.parametrize("claim", ["iss", "sub", "aud", "exp", "nbf", "iat", "jti", "scope"])
def test_every_required_claim_is_enforced(claim):
    tok = raw(claims(**{claim: None}))
    assert rejected(setup()[2], tok) in {
        Reason.MISSING_CLAIM,
        Reason.WRONG_AUDIENCE,
        Reason.WRONG_ISSUER,
    }


def test_expired_and_not_yet_valid():
    _, minter, verifier = setup(clock=lambda: time.time() - 1000)
    assert rejected(verifier, minter.mint(grant(ttl_s=60)).token) == Reason.EXPIRED
    _, minter, verifier = setup(clock=lambda: time.time() + 1000)
    assert rejected(verifier, minter.mint(grant()).token) == Reason.NOT_YET_VALID


def test_wrong_audience_and_list_audience_are_rejected():
    _, minter, verifier = setup()
    assert rejected(verifier, minter.mint(grant(audience="db")).token) == Reason.WRONG_AUDIENCE
    tok = raw(claims(aud=[AUD, "db"]))
    assert rejected(verifier, tok) == Reason.WRONG_AUDIENCE


def test_wrong_issuer_is_rejected():
    assert rejected(setup()[2], raw(claims(iss="someone-else"))) == Reason.WRONG_ISSUER


def test_scope_must_be_granted_exactly():
    _, minter, verifier = setup()
    tok = minter.mint(grant(scopes=("repo:read",))).token
    assert rejected(verifier, tok, scope="repo:write") == Reason.SCOPE_NOT_GRANTED
    assert rejected(verifier, tok, scope="repo") == Reason.SCOPE_NOT_GRANTED


def test_resource_bound_tokens_work_only_for_that_resource():
    _, minter, verifier = setup()
    tok = minter.mint(grant(resource="org/a")).token
    assert rejected(verifier, tok, resource="org/b") == Reason.WRONG_RESOURCE
    assert rejected(verifier, tok, resource=None) == Reason.WRONG_RESOURCE


def test_revoked_token_and_killed_session_are_rejected():
    rl, minter, verifier = setup()
    m = minter.mint(grant())
    rl.revoke_token(m.jti, m.exp)
    assert rejected(verifier, m.token) == Reason.REVOKED
    m2 = minter.mint(grant(session="s2"))
    rl.revoke_session("s2")
    assert rejected(verifier, m2.token) == Reason.REVOKED


def test_a_killed_session_cannot_get_new_tokens():
    rl, minter, _ = setup()
    rl.revoke_session("s1")
    with pytest.raises(MintRefused, match="revoked"):
        minter.mint(grant())


def test_single_use_tokens_cannot_be_replayed():
    _, minter, verifier = setup()
    tok = minter.mint(grant(single_use=True)).token
    verifier.verify(tok, "repo:read")
    assert rejected(verifier, tok) == Reason.REPLAYED


@pytest.mark.parametrize("ttl", [0, -1, 901, 10_000])
def test_ttl_outside_the_cap_is_refused(ttl):
    with pytest.raises(MintRefused):
        setup()[1].mint(grant(ttl_s=ttl))


@pytest.mark.parametrize("bad", [(), ("",), ("a b",)])
def test_scopes_must_be_well_formed(bad):
    with pytest.raises(ValueError):
        grant(scopes=bad)


def test_garbage_is_malformed():
    assert rejected(setup()[2], "not.a.jwt") == Reason.MALFORMED


def test_minted_repr_hides_the_token():
    m = setup()[1].mint(grant())
    assert m.token not in repr(m)


def test_key_round_trip_and_file_mode(tmp_path):
    p = tmp_path / "signing.pem"
    write_signing_key(KEY, p)
    assert p.stat().st_mode & 0o777 == 0o600
    loaded = load_signing_key(p)
    assert public_pem(loaded) == public_pem(KEY)
    assert public_pem(load_public_key(public_pem(KEY))) == public_pem(KEY)
    with pytest.raises(FileExistsError):
        write_signing_key(KEY, p)  # never overwrite a key
