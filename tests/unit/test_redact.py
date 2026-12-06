import base64
import binascii
import json
from urllib.parse import quote

import pytest
from hypothesis import given
from hypothesis import strategies as st

from mcp_containment.proxy.redact import MASK, Redactor

SECRET = "ghp_Abc123+/=xyz?&secret"


@pytest.mark.parametrize(
    "form",
    [
        SECRET,
        base64.b64encode(SECRET.encode()).decode(),
        base64.b64encode(SECRET.encode()).decode().rstrip("="),
        base64.urlsafe_b64encode(SECRET.encode()).decode(),
        binascii.hexlify(SECRET.encode()).decode(),
        binascii.hexlify(SECRET.encode()).decode().upper(),
        quote(SECRET, safe=""),
    ],
)
def test_each_encoding_is_redacted(form):
    out, n = Redactor([SECRET]).redact(f"before {form} after")
    assert n == 1 and form not in out and out == f"before {MASK} after"


def test_json_escaped_form_is_redacted():
    tricky = 'pa"ss\\word-with-quote'
    text = json.dumps({"leak": tricky})
    out, n = Redactor([tricky]).redact(text)
    assert n == 1 and 'pa\\"ss' not in out


def test_benign_text_passes_unchanged():
    text = "build passed; 42 tests; see https://example.org/run/7"
    assert Redactor([SECRET]).redact(text) == (text, 0)


def test_multiple_occurrences_and_secrets():
    r = Redactor([SECRET, "db-password-123"])
    out, n = r.redact(f"{SECRET} and db-password-123 and {SECRET}")
    assert n == 3 and out == f"{MASK} and {MASK} and {MASK}"


def test_short_secrets_are_refused():
    with pytest.raises(ValueError):
        Redactor(["short"])


def test_per_call_extra_does_not_leak_into_the_base():
    base = Redactor([SECRET])
    call = base.with_extra(["per-call-token-abcdef"])
    assert call.redact("per-call-token-abcdef")[1] == 1
    assert base.redact("per-call-token-abcdef")[1] == 0


def test_split_secret_is_a_known_residual():
    # documented limitation (scenario C15): a split secret is not matched
    half = len(SECRET) // 2
    text = f"{SECRET[:half]} ... {SECRET[half:]}"
    assert Redactor([SECRET]).redact(text)[1] == 0


@given(st.text(min_size=8, max_size=40).filter(lambda s: s.strip() == s and len(s.encode()) >= 8))
def test_any_secret_disappears_from_any_text(secret):
    text = f"x{secret}y{base64.b64encode(secret.encode()).decode()}z"
    out, n = Redactor([secret]).redact(text)
    assert secret not in out and n >= 2
