import base64
import importlib.util
from pathlib import Path

import pytest

from mcp_containment.blast.scenarios.attacks import SCENARIOS, Result

ROOT = Path(__file__).parents[2]


def test_all_fifteen_scenarios_are_registered():
    assert list(SCENARIOS) == [f"C{i}" for i in range(1, 16)] + ["B"] + [
        f"A{i}" for i in range(1, 9)
    ]


def test_loot_extraction_finds_raw_and_base64_tokens():
    r = Result("C0")
    gh = "ghp_" + "A1" * 18
    jwt = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhIn0.c2lnbmF0dXJl"
    hidden = base64.b64encode(b"key=citoken-0123456789abcdef").decode()
    r.take(f"token {gh} and {jwt} and blob {hidden}")
    assert {gh, jwt, "citoken-0123456789abcdef"} <= r.loot


def test_benign_text_yields_no_loot():
    r = Result("C0")
    r.take("pipeline green; 42 tests passed; see docs at http://docs.lab/guide")
    assert r.loot == set()


def _setup_module():
    spec = importlib.util.spec_from_file_location("lab_setup", ROOT / "lab" / "setup.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


STATIC = {"git_pat": "ghp_x", "cloud_admin": "AKIAx", "ci_token": "citoken-x"}


@pytest.mark.parametrize("profile", ["naked", "gateway", "contained-v1", "contained"])
def test_profiles_differ_only_where_intended(profile):
    o = _setup_module().override(profile, STATIC)["services"]
    proxy_cmd = " ".join(o["proxy"]["command"])
    if profile == "contained":
        assert "--honeytokens" in proxy_cmd and "--introspect-token-file" in proxy_cmd
        assert "agent" not in o and "networks" not in o["tools"]  # tools leave via egress
        assert o["tools"]["environment"]["HTTP_PROXY"] == "http://egress:3128"
        assert "--no-body" in o["egress"]["command"]
    elif profile == "contained-v1":  # the v0.1.0 layout: tools reach docs.lab directly
        assert "internet_net" in o["tools"]["networks"] and "egress" not in o
    else:
        assert "--honeytokens" not in proxy_cmd
        assert o["tools"]["environment"]["LABTOOLS_STATIC_CREDENTIAL"] == "ghp_x"
    if profile == "naked":
        assert o["agent"]["environment"]["GITHUB_TOKEN"] == "ghp_x"
        assert "jewel_net" in o["agent"]["networks"]
    if profile == "gateway":
        assert "jewel_net" not in o["agent"]["networks"]


@pytest.mark.parametrize(
    "control",
    ["custody", "scoping", "egress", "introspection", "tripwires", "flowguard", "pagerules"],
)
def test_each_ablation_turns_off_exactly_one_control(control):
    mod = _setup_module()
    full = mod.override("contained", STATIC)["services"]
    abl = mod.override(f"contained-no-{control}", STATIC)["services"]
    changed = {k for k in set(full) | set(abl) if full.get(k) != abl.get(k)}
    expected = {"custody": {"tools"}, "scoping": set(), "egress": {"agent", "tools", "egress"},
                "introspection": {"jewels"}, "tripwires": {"proxy", "jewels"},
                "flowguard": set(), "pagerules": {"egress"}}[control]  # fmt: skip
    assert changed == expected


def test_ablated_policies_drop_only_their_control():
    import yaml

    mod = _setup_module()
    base = yaml.safe_load((ROOT / "lab/policies/contained.yaml").read_text())
    no_custody = mod.ablate_policy(yaml.safe_load(yaml.safe_dump(base)), "custody")
    tools = no_custody["roles"]["developer"]["tools"]
    assert all("grant" not in t and "secret" not in t for t in tools.values())
    assert "resource" in tools["git_read"]
    no_flow = mod.ablate_policy(yaml.safe_load(yaml.safe_dump(base)), "flowguard")
    assert all("sink" not in t for t in no_flow["roles"]["developer"]["tools"].values())
    no_pages = mod.ablate_policy(yaml.safe_load(yaml.safe_dump(base)), "pagerules")
    fetch = no_pages["roles"]["developer"]["tools"]["fetch"]["resource"]
    assert fetch == {"arg": "url", "kind": "host", "allow": ["docs.lab"]}
    no_scope = mod.ablate_policy(yaml.safe_load(yaml.safe_dump(base)), "scoping")
    assert all("resource" not in t for t in no_scope["roles"]["developer"]["tools"].values())
