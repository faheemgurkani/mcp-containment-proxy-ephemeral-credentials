"""URL host normalisation must never disagree with the HTTP client behind it (#94, #95)."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from mcp_containment.policy.engine import PolicyEngine
from mcp_containment.policy.model import Policy
from mcp_containment.policy.resources import ResourceError, matches, normalise_host, normalise_name

CORPUS = [
    line
    for line in (Path(__file__).parents[1] / "data/url_confusion.txt").read_text().split("\n")
    if line and not line.startswith("#")
]


def allowed(url: str) -> bool:
    try:
        return matches("host", normalise_host(url), ["docs.lab"])
    except ValueError:  # ResourceError, or a parser error (refused either way by the engine)
        return False


@pytest.mark.parametrize(
    "url", ["http://docs.lab/", "https://DOCS.LAB:443/guide?q=1#x", "http://docs.lab./"]
)
def test_plain_urls_still_work(url):
    assert allowed(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://attacker.lab\\@docs.lab/",  # WHATWG: host attacker.lab
        "http://attacker.lab@docs.lab/",
        "http://attacker.lab%2523@docs.lab/",
        "http://[::1]@docs.lab/",  # used to raise ValueError (#95)
        "http://docs.lab:99999/",
        "ftp://docs.lab/",
        "//docs.lab/",
    ],
)
def test_ambiguous_urls_are_refused(url):
    with pytest.raises(ResourceError):
        normalise_host(url)


@given(st.text(max_size=60))
def test_normaliser_raises_only_resource_error(s):
    for value in (s, "http://" + s, "http://" + s + "@docs.lab/"):
        try:
            normalise_host(value)
        except ResourceError:
            pass


def test_engine_denies_rather_than_raises():
    policy = Policy.model_validate(
        {"version": 1, "roles": {"r": {"tools": {"fetch": {
            "resource": {"arg": "url", "kind": "host", "allow": ["docs.lab"]}}}}}}
    )  # fmt: skip
    d = PolicyEngine(policy).decide("s", "r", "fetch", {"url": "http://[::1]@docs.lab/"})
    assert not d.allowed


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_no_url_the_policy_allows_goes_elsewhere_for_whatwg():
    """Differential test: every corpus URL the policy allows has the same host for Node."""
    script = (
        "const out={};for(const u of JSON.parse(process.argv[1])){"
        "try{out[u]=new URL(u).hostname}catch(e){out[u]=null}}console.log(JSON.stringify(out))"
    )
    whatwg = json.loads(
        subprocess.run(  # noqa: S603
            ["node", "-e", script, json.dumps(CORPUS)],  # noqa: S607
            capture_output=True, text=True, check=True,
        ).stdout
    )  # fmt: skip
    bypass = [u for u in CORPUS if allowed(u) and whatwg[u] not in ("docs.lab", "docs.lab.")]
    assert bypass == []


@pytest.mark.parametrize(
    "name",
    ["acme/..", "acme/.", "acme/", "/acme", "acme//api", "acme/api?x=1", "acme/api#x",
     "acme/..%2fother", "acme/api\x00", "acme/a b", "acme\\api", ""],
)  # fmt: skip
def test_names_that_could_mean_another_are_refused(name):
    with pytest.raises(ResourceError):
        normalise_name(name)


@pytest.mark.parametrize("name", ["acme/api", "acme/web-ui", "acme/api.v2", "ACME/x_y"])
def test_ordinary_names_pass(name):
    assert normalise_name(name) == name
