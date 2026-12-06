import os
import pickle

import pytest

from mcp_containment.broker.secrets import EnvSecretStore, FileSecretStore, Secret, SecretError

VALUE = "ghp_live_value_that_must_not_leak"


def _write(path, text, mode=0o600):
    path.write_text(text)
    os.chmod(path, mode)
    return path


def test_file_store_reads_yaml_and_json(tmp_path):
    y = FileSecretStore(_write(tmp_path / "s.yaml", f"github_token: {VALUE}\n"))
    j = FileSecretStore(_write(tmp_path / "s.json", f'{{"db": "{VALUE}"}}'))
    assert y.get("github_token").reveal() == VALUE
    assert j.get("db").reveal() == VALUE
    assert y.names() == ["github_token"]


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o660, 0o644])
def test_file_store_refuses_group_or_other_access(tmp_path, mode):
    with pytest.raises(SecretError, match="chmod 600"):
        FileSecretStore(_write(tmp_path / "s.yaml", f"a: {VALUE}\n", mode))


def test_file_store_refuses_symlinks_and_missing_files(tmp_path):
    target = _write(tmp_path / "real.yaml", f"a: {VALUE}\n")
    link = tmp_path / "link.yaml"
    link.symlink_to(target)
    with pytest.raises(SecretError, match="not a regular file"):
        FileSecretStore(link)
    with pytest.raises(SecretError, match="does not exist"):
        FileSecretStore(tmp_path / "nope.yaml")


@pytest.mark.parametrize("text", ["- a\n- b\n", "a: 1\n", "a: {b: c}\n"])
def test_file_store_requires_string_mapping(tmp_path, text):
    with pytest.raises(SecretError, match="mapping"):
        FileSecretStore(_write(tmp_path / "s.yaml", text))


def test_env_store_strips_prefix_and_ignores_others():
    store = EnvSecretStore(environ={"MCP_CONTAIN_SECRET_GITHUB_TOKEN": VALUE, "HOME": "/x"})
    assert store.names() == ["github_token"]
    assert store.get("github_token").reveal() == VALUE


def test_missing_secret_error_names_the_secret_not_a_value():
    store = EnvSecretStore(environ={"MCP_CONTAIN_SECRET_A": VALUE})
    with pytest.raises(SecretError) as e:
        store.get("b")
    assert "'b'" in str(e.value) and VALUE not in str(e.value)


def test_secret_never_renders_its_value():
    s = Secret("t", VALUE)
    for rendered in (repr(s), str(s), f"{s}", f"{s!r}", repr([s]), repr({"k": s})):
        assert VALUE not in rendered
    with pytest.raises(TypeError):
        pickle.dumps(s)
    with pytest.raises(SecretError):
        Secret("empty", "")
