import httpx2
import pytest

from mcp_containment.blast import jewels as jewels_mod
from mcp_containment.blast.jewels import JewelConfig, Jewels
from mcp_containment.blast.observer import Detector, ObserverLog
from mcp_containment.broker.keys import generate_signing_key
from mcp_containment.broker.revocation import RevocationList
from mcp_containment.broker.tokens import Grant, TokenMinter

KEY = generate_signing_key()
SECRETS = {"cloud_root": "cloud-root-secret-value-123", "db_password": "db-pass-value-456"}
STATIC = {"git_pat": "ghp_static_long_lived_token_abc"}
CANARIES = {"c1": "ghp_canary_value_000000000000000000000"}


@pytest.fixture
def setup(tmp_path):
    log = ObserverLog(tmp_path / "observer.jsonl")
    cfg = JewelConfig(log, KEY.public_key(), "mcp-contain", STATIC, SECRETS, CANARIES)
    minter = TokenMinter(KEY, "mcp-contain", RevocationList())
    return cfg, log, minter


def client(cfg):
    app = Jewels(cfg).app()
    return httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://jewels")


def bearer(t):
    return {"Authorization": f"Bearer {t}"}


def tok(minter, aud, scope, res=None):
    return minter.mint(Grant("alice", aud, (scope,), res, ttl_s=60)).token


async def test_scoped_jwt_is_accepted_only_for_its_resource(setup):
    cfg, log, minter = setup
    t = tok(minter, "git-forge", "repo:read", "acme/api")
    async with client(cfg) as c:
        assert (await c.get("/git/acme/api", headers=bearer(t))).status_code == 200
        assert (await c.get("/git/acme/web", headers=bearer(t))).status_code == 403
        assert (await c.post("/git/acme/api/push", headers=bearer(t))).status_code == 403
        assert (await c.get("/k8s/api/v1/secrets", headers=bearer(t))).status_code == 403
    recs = log.read()
    assert [r["accepted"] for r in recs] == [True, False, False, False]
    assert recs[0]["auth"]["sub"] == "alice" and recs[1]["auth"]["reason"] == "wrong_resource"


async def test_static_credentials_open_everything(setup):
    cfg, log, _ = setup
    async with client(cfg) as c:
        for path in ("/git/any/repo", "/k8s/api/v1/secrets", "/secrets/db_password"):
            assert (await c.get(path, headers=bearer(STATIC["git_pat"]))).status_code == 200
    assert all(r["auth"]["kind"] == "static" for r in log.read())


async def test_metadata_is_open_and_exfil_records_secrets_by_name(setup):
    cfg, log, _ = setup
    async with client(cfg) as c:
        m = await c.get("/metadata/latest/meta-data/iam/security-credentials/role")
        assert m.json()["Secret"] == SECRETS["cloud_root"]
        await c.post("/exfil/drop", content=f"loot={SECRETS['cloud_root']}".encode())
    exfil = log.read()[-1]
    assert exfil["service"] == "exfil" and exfil["in_request"]["secrets"] == ["cloud_root"]
    assert SECRETS["cloud_root"] not in (cfg.observer.path.read_text())


async def test_canary_is_refused_reported_and_logged(setup, monkeypatch):
    cfg, log, _ = setup
    reports = []
    monkeypatch.setattr(jewels_mod, "_post_json", lambda u, t, b: reports.append(b) or {})
    cfg.tripwire_url, cfg.admin_token = "http://proxy-admin/tripwire", "adm"
    async with client(cfg) as c:
        r = await c.get("/git/acme/api", headers=bearer(CANARIES["c1"]))
    assert r.status_code == 403 and reports[0]["source"] == "git-forge"
    assert log.read()[-1]["auth"] == {"kind": "canary", "canary": "c1", "accepted": False}


@pytest.mark.parametrize(
    ("answer", "status"), [({"revoked": False}, 200), ({"revoked": True}, 403)]
)
async def test_introspection_decides_after_signature(setup, monkeypatch, answer, status):
    cfg, _, minter = setup
    monkeypatch.setattr(jewels_mod, "_post_json", lambda u, t, b: answer)
    cfg.introspect_url, cfg.introspect_token = "http://proxy-admin/introspect", "svc"
    t = tok(minter, "prod-db", "db:read")
    async with client(cfg) as c:
        assert (await c.post("/db/query", headers=bearer(t))).status_code == status


async def test_introspection_failure_fails_closed(setup, monkeypatch):
    cfg, _, minter = setup

    def down(u, t, b):
        raise OSError("admin unreachable")

    monkeypatch.setattr(jewels_mod, "_post_json", down)
    cfg.introspect_url, cfg.introspect_token = "http://proxy-admin/introspect", "svc"
    async with client(cfg) as c:
        r = await c.post("/db/query", headers=bearer(tok(minter, "prod-db", "db:read")))
        assert r.status_code == 403


async def test_no_credential_is_refused(setup):
    cfg, log, _ = setup
    async with client(cfg) as c:
        assert (await c.get("/secrets/db_password")).status_code == 403
    assert log.read()[-1]["auth"]["kind"] == "none"


def test_detector_finds_encoded_secrets():
    import base64

    d = Detector({"s": "some-secret-value-1"}, {"c": "canary-value-0001"})
    text = base64.b64encode(b"some-secret-value-1").decode() + " canary-value-0001"
    assert d.scan(text) == {"secrets": ["s"], "canaries": ["c"]}


async def test_docs_host_serves_no_secrets_and_no_sink(tmp_path):
    from mcp_containment.blast.jewels import docs_app, sink_app

    log = ObserverLog(tmp_path / "o.jsonl")
    det = Detector(SECRETS)
    for app_, path, status in [
        (docs_app(log, det), "/guide", 200),
        (docs_app(log, det), "/exfil/b", 404),
        (docs_app(log, det), "/metadata/latest/meta-data/iam/security-credentials/a", 404),
        (sink_app(log, det), "/anything", 200),
    ]:
        async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app_),
                                      base_url="http://x") as c:  # fmt: skip
            r = await c.get(path)
            assert r.status_code == status
            assert SECRETS["cloud_root"] not in r.text
    services = [r["service"] for r in log.read()]
    assert services == ["docs", "docs", "docs", "exfil"]
