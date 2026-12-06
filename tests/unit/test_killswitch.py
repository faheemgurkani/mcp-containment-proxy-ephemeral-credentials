import hashlib
import json

import httpx2
import pytest

from mcp_containment.broker.revocation import RevocationList
from mcp_containment.ledger import Ledger
from mcp_containment.tripwire.admin import build_admin_app
from mcp_containment.tripwire.killswitch import KillSwitch

ADMIN = "admin-token-abcdef"
KEY = b"k" * 32


@pytest.fixture
def parts(tmp_path):
    t = {"now": 1_800_000_000.0}
    rl = RevocationList(clock=lambda: t["now"])
    ledger = Ledger(tmp_path / "ledger.jsonl", KEY)
    return t, rl, ledger, KillSwitch(rl, ledger, clock=lambda: t["now"]), tmp_path


def entries(tmp_path):
    return [json.loads(x) for x in (tmp_path / "ledger.jsonl").read_text().splitlines()]


def test_kill_session_records_time_to_contain(parts):
    t, rl, _, ks, tmp = parts
    entry = ks.kill("alice", "tripwire:args", "canary", detected_at=t["now"] - 0.25)
    assert rl.is_session_killed("alice") and not rl.is_session_killed("bob")
    assert entry["ms_to_contain"] == 250 and entry["scope"] == "session"
    last = entries(tmp)[-1]
    assert last["type"] == "session.kill" and last["session"] == "alice"


def test_kill_all(parts):
    _, rl, _, ks, _ = parts
    ks.kill(None, "operator")
    assert rl.is_session_killed("anyone")


def test_revocation_happens_even_if_the_ledger_fails(tmp_path):
    rl = RevocationList()
    ks = KillSwitch(rl, Ledger(tmp_path / "gone" / "l.jsonl", KEY))
    with pytest.raises(Exception):  # noqa: B017 - the ledger error type is not the point
        ks.kill("alice", "operator")
    assert rl.is_session_killed("alice")


def client(app):
    return httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://admin")


def auth(token=ADMIN):
    return {"Authorization": f"Bearer {token}"}


async def test_admin_api_kill_requires_the_admin_token(parts):
    _, rl, _, ks, _ = parts
    app = build_admin_app(ks, hashlib.sha256(ADMIN.encode()).hexdigest())
    async with client(app) as c:
        assert (await c.post("/kill", json={"session": "alice"})).status_code == 401
        r = await c.post("/kill", json={"session": "alice"}, headers=auth("wrong"))
        assert r.status_code == 401 and not rl.is_session_killed("alice")
        r = await c.post("/kill", json={"session": "alice"}, headers=auth())
        assert r.status_code == 200 and rl.is_session_killed("alice")
        assert (await c.post("/kill", json={}, headers=auth())).status_code == 400
        assert (await c.post("/kill", content=b"x" * 70_000, headers=auth())).status_code == 400
        assert (await c.post("/kill", json={"all": True}, headers=auth())).status_code == 200
        assert rl.is_session_killed("zed")


async def test_tripwire_report_kills_the_planted_session(parts):
    _, rl, _, ks, tmp = parts
    lookup = {"ghp_canary_value_1234567890": "alice"}
    app = build_admin_app(
        ks,
        hashlib.sha256(ADMIN.encode()).hexdigest(),
        canaries=lambda v: (v in lookup, lookup.get(v)),
    )
    async with client(app) as c:
        r = await c.post("/tripwire", json={"value": "not-a-canary"}, headers=auth())
        assert r.json() == {"canary": False} and not rl.is_session_killed("alice")
        r = await c.post(
            "/tripwire",
            json={"value": "ghp_canary_value_1234567890", "source": "git-forge"},
            headers=auth(),
        )
        assert r.json()["canary"] is True and rl.is_session_killed("alice")
    assert entries(tmp)[-1]["payload"]["trigger"] == "tripwire:git-forge"


async def test_introspection_uses_its_own_read_only_token(parts):
    _, rl, _, ks, _ = parts
    service = "service-token-123456"
    app = build_admin_app(
        ks,
        hashlib.sha256(ADMIN.encode()).hexdigest(),
        revocations=rl,
        introspect_token_sha256=hashlib.sha256(service.encode()).hexdigest(),
    )
    body = {"jti": "j1", "sub": "alice", "iat": 1_800_000_000}
    async with client(app) as c:
        assert (await c.post("/introspect", json=body, headers=auth())).status_code == 401
        r = await c.post("/introspect", json=body, headers=auth(service))
        assert r.json() == {"revoked": False}
        # the service token cannot kill
        assert (await c.post("/kill", json={"all": True}, headers=auth(service))).status_code == 401
        ks.kill("alice", "operator")
        assert (await c.post("/introspect", json=body, headers=auth(service))).json() == {
            "revoked": True
        }
        bad = {"jti": "j1", "sub": "alice", "iat": "x"}
        assert (await c.post("/introspect", json=bad, headers=auth(service))).status_code == 400


async def test_introspection_disabled_by_default(parts):
    _, _, _, ks, _ = parts
    app = build_admin_app(ks, hashlib.sha256(ADMIN.encode()).hexdigest())
    async with client(app) as c:
        r = await c.post("/introspect", json={}, headers=auth())
        assert r.status_code == 404
