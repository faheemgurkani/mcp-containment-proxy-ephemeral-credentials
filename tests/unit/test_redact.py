import base64
import binascii
import json
from urllib.parse import quote

import pytest
from hypothesis import example, given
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


LONG = "citoken-0123456789abcdef0123456789abcdef"


def test_a_long_secret_printed_in_halves_is_fully_redacted():
    half = len(LONG) // 2
    out, n = Redactor([LONG]).redact(f"part1={LONG[:half]} part2={LONG[half:]}")
    assert n == 2 and out == f"part1={MASK} part2={MASK}"


def test_fragments_are_widened_not_partly_masked():
    out, _ = Redactor([LONG]).redact(f"x {LONG[3:31]} y")
    assert out == f"x {MASK} y"


def test_short_fragments_and_short_secrets_do_not_trigger_fragment_matching():
    out, n = Redactor([LONG]).redact(f"id {LONG[:11]} ok")
    assert n == 0
    short = "s3cr3t-value-0123456"  # 20 characters: below the fragment threshold
    assert Redactor([short]).redact(short[:12])[1] == 0


def test_encoded_fragments_are_a_known_residual():
    # documented limitation: a base64-encoded half is not matched
    half = base64.b64encode(LONG[:20].encode()).decode()
    assert Redactor([LONG]).redact(half)[1] == 0


@given(
    st.text(min_size=8, max_size=40).filter(
        # a "secret" that is part of the mask itself cannot vanish from masked text
        lambda s: s.strip() == s and len(s.encode()) >= 8 and s not in MASK
    )
)
@example("00000%00")  # a '%' secret: one percent-escape run masks both forms (#143)
def test_any_secret_disappears_from_any_text(secret):
    encoded = base64.b64encode(secret.encode()).decode()
    out, n = Redactor([secret]).redact(f"x{secret}y{encoded}z")
    # what matters is that neither form survives; how many masks that took depends on
    # whether the forms run together (a '%' secret is matched as one escape run)
    assert secret not in out and encoded not in out and n >= 1


def test_fully_percent_encoded_secret_is_redacted():
    """quote() leaves letters and digits; an escape for every byte is equally valid (#110)."""
    from mcp_containment.proxy.redact import Redactor

    secret = "ghp_" + "Ab3" * 12
    every = "".join(f"%{b:02X}" for b in secret.encode())
    mixed = "".join(f"%{b:02x}" if i % 2 else chr(b) for i, b in enumerate(secret.encode()))
    r = Redactor([secret])
    for form in (every, mixed):
        out, n = r.redact(f"url=http://x/?t={form}&ok=1")
        assert secret not in out and form not in out and n == 1 and "&ok=1" in out


def test_percent_text_without_secrets_is_untouched():
    from mcp_containment.proxy.redact import Redactor

    text = "see http://docs.lab/a%20b?q=%7Bx%7D"
    assert Redactor(["ghp_" + "Ab3" * 12]).redact(text) == (text, 0)


def test_per_call_values_are_masked_in_every_encoding_without_a_new_regex():
    import base64

    from mcp_containment.proxy.redact import Redactor

    base = Redactor(["ghp_" + "Ab3" * 12])
    jwt = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlLWJ5dGVz"
    both = base.with_extra([jwt])
    text = f"a={jwt} b={base64.b64encode(jwt.encode()).decode()} c={'ghp_' + 'Ab3' * 12}"
    out, n = both.redact(text)
    assert jwt not in out and "ghp_" not in out and n == 3
    assert base.redact(jwt) == (jwt, 0)  # the base redactor is unchanged
