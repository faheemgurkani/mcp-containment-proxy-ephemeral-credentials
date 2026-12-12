"""#130: how the lab's model runner gets its OpenRouter key."""

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[2] / "lab"))
import llm  # noqa: E402  (lab/llm.py: a script, not a package module)

FAKE = "sk-or-v1-" + "0" * 24  # shape only; not a real key


def env_file(tmp_path, mode=0o600, text=f"OPENROUTER_API_KEY={FAKE}\n"):
    p = tmp_path / "keys.env"
    p.write_text(text)
    os.chmod(p, mode)
    return p


def test_no_default_file_from_another_repository():
    assert llm.parser().parse_args([]).env_file is None
    assert not hasattr(llm, "SISTER_ENV")


def test_environment_variable_is_used(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", FAKE)
    assert llm.load_key(None) == FAKE


def test_no_key_anywhere_stops(monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    with pytest.raises(SystemExit, match="OPENROUTER_API_KEY or --env-file"):
        llm.load_key(None)


def test_explicit_private_env_file(monkeypatch, tmp_path):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    assert llm.load_key(env_file(tmp_path)) == FAKE
    quoted = env_file(tmp_path, text=f'export OPENROUTER_API_KEY="{FAKE}"\n')
    assert llm.load_key(quoted) == FAKE


def test_env_file_others_can_read_is_refused(monkeypatch, tmp_path):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    with pytest.raises(SystemExit, match="chmod 600"):
        llm.load_key(env_file(tmp_path, mode=0o644))


def test_named_file_without_the_key_stops(monkeypatch, tmp_path):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    with pytest.raises(SystemExit, match="no OPENROUTER_API_KEY in"):
        llm.load_key(env_file(tmp_path, text="OTHER=1\n"))


def test_transcripts_never_hold_the_key():
    assert FAKE not in llm.redact(f"echo {FAKE}; and sk-or-v1-abcDEF123", FAKE)
    assert "sk-or-v1-abcDEF123" not in llm.redact("sk-or-v1-abcDEF123", FAKE)
