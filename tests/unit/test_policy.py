from pathlib import Path

import pytest
from pydantic import ValidationError

from mcp_containment.policy.engine import Deny, PolicyEngine
from mcp_containment.policy.model import Policy, load_policy

EXAMPLE = Path(__file__).parents[2] / "examples" / "policies" / "developer.yaml"


@pytest.fixture(scope="module")
def engine():
    return PolicyEngine(load_policy(EXAMPLE))


def decide(engine, tool, role="developer", **args):
    return engine.decide("s1", role, tool, args)


@pytest.mark.parametrize(
    ("tool", "args", "expected"),
    [
        ("read_file", {"path": "/workspace/src/app.py"}, None),
        ("read_file", {"path": "/workspace/../etc/passwd"}, Deny.RESOURCE_NOT_ALLOWED),
        ("read_file", {"path": "//etc/passwd"}, Deny.RESOURCE_NOT_ALLOWED),
        ("read_file", {"path": "/workspace/a\x00/../../etc"}, Deny.RESOURCE_NOT_ALLOWED),
        ("read_file", {"path": "workspace/a"}, Deny.RESOURCE_NOT_ALLOWED),
        ("read_file", {"path": "/workspacex/a"}, Deny.RESOURCE_NOT_ALLOWED),
        ("read_file", {"path": "/workspace/a", "mode": "x"}, Deny.BAD_ARGUMENTS),
        ("read_file", {}, Deny.BAD_ARGUMENTS),
        ("read_file", {"path": 7}, Deny.BAD_ARGUMENTS),
        ("delete_everything", {}, Deny.UNKNOWN_TOOL),
        ("git_read", {"repo": "acme/api"}, None),
        ("git_read", {"repo": "acme/api/../../other/x"}, Deny.RESOURCE_NOT_ALLOWED),
        ("git_read", {"repo": "other/api"}, Deny.RESOURCE_NOT_ALLOWED),
        ("git_read", {}, Deny.RESOURCE_NOT_ALLOWED),
        ("fetch", {"url": "https://docs.python.org/3/"}, None),
        ("fetch", {"url": "https://DOCS.python.org./3/"}, None),
        ("fetch", {"url": "https://pip.readthedocs.io/en/"}, None),
        ("fetch", {"url": "https://a.b.readthedocs.io/"}, Deny.RESOURCE_NOT_ALLOWED),
        ("fetch", {"url": "https://docs.python.org@evil.example/"}, Deny.RESOURCE_NOT_ALLOWED),
        ("fetch", {"url": "https://evil.example/?docs.python.org"}, Deny.RESOURCE_NOT_ALLOWED),
        ("fetch", {"url": "file:///etc/passwd"}, Deny.RESOURCE_NOT_ALLOWED),
        ("fetch", {"url": "http://169.254.169.254/latest/"}, Deny.RESOURCE_NOT_ALLOWED),
    ],
)
def test_decisions(engine, tool, args, expected):
    d = engine.decide("s1", "developer", tool, args)
    assert d.allowed == (expected is None), d
    assert d.reason == expected


def test_unknown_role_is_denied(engine):
    assert (
        decide(engine, "read_file", role="admin", path="/workspace/a").reason == Deny.UNKNOWN_ROLE
    )


def test_non_object_arguments_are_denied(engine):
    assert engine.decide("s1", "developer", "fetch", ["x"]).reason == Deny.BAD_ARGUMENTS


def test_grant_is_bound_to_session_audience_scope_and_resource(engine):
    d = decide(engine, "git_read", repo="acme/api")
    g = d.grant
    assert (g.session, g.audience, g.scopes, g.resource, g.ttl_s) == (
        "s1", "git-forge", ("repo:read",), "acme/api", 120,
    )  # fmt: skip
    assert not d.needs_approval


def test_high_risk_tools_need_approval_and_are_single_use(engine):
    d = decide(engine, "git_push", repo="acme/api")
    assert d.allowed and d.needs_approval and d.grant.single_use


def test_tools_without_grants_get_no_credential(engine):
    assert decide(engine, "read_file", path="/workspace/a").grant is None


def test_visible_tools_follow_the_role(engine):
    assert "git_push" in engine.visible_tools("developer")
    assert engine.visible_tools("nobody") == set()


def _tool(rule):
    return {"version": 1, "roles": {"r": {"tools": {"t": rule}}}}


@pytest.mark.parametrize(
    "bad",
    [
        {"version": 2, "roles": {"r": {"tools": {}}}},
        {"version": 1, "roles": {}},
        _tool({"unknown_key": 1}),
        _tool({"args_schema": {"type": "nope"}}),
        _tool({"grant": {"audience": "a", "scopes": []}}),
        _tool({"grant": {"audience": "a", "scopes": ["s"], "ttl_s": 3600}}),
        _tool({"resource": {"arg": "p", "kind": "path", "allow": []}}),
    ],
)
def test_invalid_policies_refuse_to_load(bad):
    with pytest.raises(ValidationError):
        Policy.model_validate(bad)
