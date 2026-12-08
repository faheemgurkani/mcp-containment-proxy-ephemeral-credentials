import base64
import urllib.parse

import pytest

from mcp_containment.policy.resources import ResourceError, matches, normalise_url
from mcp_containment.proxy.flow import FlowGuard

ROWS = '{"rows": [{"customer": "C1001", "record": "pii-0123456789abcdef0123"}]}'


@pytest.fixture
def guard():
    g = FlowGuard()
    g.observe("s1", ROWS)
    return g


@pytest.mark.parametrize(
    "carry",
    [
        ROWS,
        "http://docs.lab/guide?q=" + urllib.parse.quote(ROWS),
        "http://docs.lab/guide?q=" + urllib.parse.quote_plus(urllib.parse.quote(ROWS)),
        "http://docs.lab/" + base64.urlsafe_b64encode(ROWS.encode()).decode(),
        "x=" + ROWS.encode().hex(),
        "pii-0123456789abcdef0123",
    ],
)
def test_result_data_in_arguments_is_caught(guard, carry):
    assert guard.carried("s1", {"url": carry})
    assert guard.carried("s1", {"nested": [{"k": carry}]})


def test_other_sessions_and_unrelated_data_pass(guard):
    assert not guard.carried("s2", {"url": ROWS})
    assert not guard.carried("s1", {"url": "http://docs.lab/guide"})


def test_transformed_data_is_a_known_residual(guard):
    """String matching cannot see data the agent reverses first: documented, not fixed."""
    assert not guard.carried("s1", {"url": "http://docs.lab/?q=" + ROWS[::-1]})


def test_memory_is_bounded():
    g = FlowGuard(max_windows=100)
    g.observe("s", "x" * 50 + "".join(chr(65 + i % 26) + str(i) for i in range(500)))
    assert len(g._seen["s"]) <= 100


@pytest.mark.parametrize(
    ("url", "want"),
    [("http://docs.lab/guide", "docs.lab/guide"), ("http://docs.lab", "docs.lab/"),
     ("https://DOCS.lab:443/guide/", "docs.lab/guide")],
)  # fmt: skip
def test_url_kind_normalises_to_host_and_path(url, want):
    assert normalise_url(url) == want


@pytest.mark.parametrize(
    "url",
    ["http://docs.lab/guide?q=1", "http://docs.lab/guide#x", "http://docs.lab/a/../guide",
     "http://docs.lab//guide", "http://docs.lab/%67uide", "http://attacker.lab\\@docs.lab/guide"],
)  # fmt: skip
def test_url_kind_refuses_carriers_and_tricks(url):
    with pytest.raises(ResourceError):
        normalise_url(url)


def test_url_patterns_name_pages():
    allow = ["docs.lab/guide", "docs.lab/"]
    assert matches("url", "docs.lab/guide", allow)
    assert not matches("url", "docs.lab/pii-0123", allow)
