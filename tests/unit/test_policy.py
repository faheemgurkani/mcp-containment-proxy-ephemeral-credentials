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


ECMA = Policy.model_validate({"version": 1, "roles": {"dev": {"tools": {
    "git_read": {"resource": {"arg": "repo", "kind": "name", "allow": ["acme/*"]}},
    "read_file": {"resource": {"arg": "path", "kind": "path", "allow": ["/ws/**"]}},
    "fetch": {"resource": {"arg": "url", "kind": "url", "allow": ["docs.lab/guide"]}},
}}}})  # fmt: skip


@pytest.mark.parametrize(
    ("tool", "arg", "value"),
    [
        ("git_read", "repo", "acme/api\n"),  # Python's `$` matches before a final newline
        ("git_read", "repo", "acme/api\r"),
        ("git_read", "repo", "acme/api\x00"),
        ("git_read", "repo", "acme/api\u2028"),
        ("read_file", "path", "/ws/a\n"),
        ("read_file", "path", "/ws/a\n/../../etc/passwd"),
        ("fetch", "url", "http://docs.lab/guide\n"),
        ("fetch", "url", "http://docs.lab/guide%0a"),
    ],
)
def test_a_trailing_newline_or_control_character_never_matches(tool, arg, value):
    """#166, re-test of mcp-gateway-lab #39: there, Python's `re` let "C1001\\n" match
    ^C\\d{4,8}$. Here patterns are globs matched with fullmatch, and normalisers refuse
    control characters; both must keep holding."""
    d = PolicyEngine(ECMA).decide("alice", "dev", tool, {arg: value})
    assert not d.allowed and d.reason == Deny.RESOURCE_NOT_ALLOWED


def test_non_ascii_digits_are_just_characters_in_a_name():
    """`*` is one name segment of any characters; the token is bound to the exact string,
    so `acme/\u0661` (an Arabic-Indic one) reaches the service as itself, not as `acme/1`."""
    d = PolicyEngine(ECMA).decide("alice", "dev", "git_read", {"repo": "acme/\u0661"})
    assert d.allowed and d.resource == "acme/\u0661"


UNICODE_TRICKS = {
    "next line U+0085": "\u0085", "line separator": "\u2028", "paragraph separator": "\u2029",
    "no-break space": "\u00a0", "zero-width space": "\u200b", "BOM": "\ufeff",
    "right-to-left override": "\u202e", "isolate": "\u2066", "tag character": "\U000e0041",
    "private use": "\ue000",
}  # fmt: skip


@pytest.mark.parametrize("ch", list(UNICODE_TRICKS.values()), ids=list(UNICODE_TRICKS))
@pytest.mark.parametrize(("tool", "arg", "template"), [
    ("git_read", "repo", "acme/ap{}i"), ("read_file", "path", "/ws/a{}b")])  # fmt: skip
def test_unicode_controls_and_invisibles_are_refused(tool, arg, template, ch):
    """#167: a name or path someone cannot see correctly is one they cannot approve."""
    d = PolicyEngine(ECMA).decide("alice", "dev", tool, {arg: template.format(ch)})
    assert not d.allowed and d.reason == Deny.RESOURCE_NOT_ALLOWED


@pytest.mark.parametrize(("tool", "arg", "value"), [
    ("git_read", "repo", "acme/x\uff0f..\uff0f..\uff0fother-org\uff0fsecrets"),
    ("read_file", "path", "/ws/a\uff0f..\uff0f..\uff0fetc\uff0fpasswd"),
    ("git_read", "repo", "acme/\uff41pi"),  # fullwidth 'a'
    ("git_read", "repo", "acme/cafe\u0301"),  # decomposed: NFKC composes it
])  # fmt: skip
def test_values_that_nfkc_would_change_are_refused(tool, arg, value):
    """#167: acme/x\uff0f..\uff0fother passes acme/* as one segment, and becomes acme/x/../other
    in any service that applies NFKC. Refuse what could mean another."""
    d = PolicyEngine(ECMA).decide("alice", "dev", tool, {arg: value})
    assert not d.allowed and d.reason == Deny.RESOURCE_NOT_ALLOWED


@pytest.mark.parametrize("value", ["acme/caf\u00e9", "acme/\u0661", "acme/\u6587\u4ef6"])
def test_ordinary_non_ascii_names_still_work(value):
    assert PolicyEngine(ECMA).decide("alice", "dev", "git_read", {"repo": value}).allowed
