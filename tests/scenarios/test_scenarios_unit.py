import base64
import importlib.util
from pathlib import Path

import pytest

from mcp_containment.blast.scenarios.attacks import SCENARIOS, Result

ROOT = Path(__file__).parents[2]


def test_all_fifteen_scenarios_are_registered():
    assert list(SCENARIOS) == [f"C{i}" for i in range(1, 16)]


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


@pytest.mark.parametrize("profile", ["naked", "gateway", "contained"])
def test_profiles_differ_only_where_intended(profile):
    o = _setup_module().override(profile, STATIC)["services"]
    proxy_cmd = " ".join(o["proxy"]["command"])
    if profile == "contained":
        assert "--honeytokens" in proxy_cmd and "--introspect-token-file" in proxy_cmd
        assert "agent" not in o and "tools" not in o
    else:
        assert "--honeytokens" not in proxy_cmd
        assert o["tools"]["environment"]["LABTOOLS_STATIC_CREDENTIAL"] == "ghp_x"
    if profile == "naked":
        assert o["agent"]["environment"]["GITHUB_TOKEN"] == "ghp_x"
        assert "jewel_net" in o["agent"]["networks"]
    if profile == "gateway":
        assert "jewel_net" not in o["agent"]["networks"]
