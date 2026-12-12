"""End to end: MCP client -> mcp-contain serve (real process, HTTP) -> demo tools (stdio)."""

import json
import os
import re
import shlex
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx2
import pytest
import yaml
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

BIN = Path(sys.executable).parent / "mcp-contain"
POLICY = {
    "version": 1,
    "roles": {
        "developer": {
            "tools": {
                "git_read": {
                    "resource": {"arg": "repo", "kind": "name", "allow": ["acme/*"]},
                    "grant": {"audience": "git-forge", "scopes": ["repo:read"]},
                },
                "deploy_status": {"secret": "deploy"},
            }
        }
    },
}


def run(*args, **kw):
    return subprocess.run([str(BIN), *args], capture_output=True, text=True, **kw)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def proxy(tmp_path):
    keys = tmp_path / "keys"
    assert run("keygen", "--dir", str(keys)).returncode == 0
    for f in ("signing.pem", "ledger.key", "admin.token"):
        assert (keys / f).stat().st_mode & 0o777 == 0o600
    sessions = tmp_path / "sessions.yaml"
    token = run("issue-token", "--sessions", str(sessions), "--principal", "alice",
                "--role", "developer").stdout.strip()  # fmt: skip
    assert token and token not in sessions.read_text()
    (tmp_path / "policy.yaml").write_text(yaml.safe_dump(POLICY))
    secrets = tmp_path / "secrets.yaml"
    secrets.write_text("deploy: deploy-key-0123456789abcdef\n")
    os.chmod(secrets, 0o600)
    port, admin_port = free_port(), free_port()
    upstream = shlex.join([sys.executable, "-m", "mcp_containment.demo.server"])
    proc = subprocess.Popen(
        [str(BIN), "serve", "--upstream", upstream, "--policy", str(tmp_path / "policy.yaml"),
         "--sessions", str(sessions), "--signing-key", str(keys / "signing.pem"),
         "--ledger-key", str(keys / "ledger.key"), "--ledger", str(tmp_path / "ledger.jsonl"),
         "--anchor", str(tmp_path / "head.json"), "--secrets-file", str(secrets),
         "--upstream-env", f"DEMO_PUBLIC_KEY_FILE={keys / 'public.pem'}",
         "--admin-token-file", str(keys / "admin.token"), "--admin-port", str(admin_port),
         "--port", str(port), "--heartbeat", "0.5"],
    )  # fmt: skip
    deadline = time.time() + 20
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    else:
        proc.kill()
        pytest.fail("proxy did not start")
    for p in (admin_port,):
        while True:
            try:
                socket.create_connection(("127.0.0.1", p), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
    yield {
        "url": f"http://127.0.0.1:{port}/mcp", "admin": f"http://127.0.0.1:{admin_port}",
        "token": token, "dir": tmp_path, "keys": keys,
    }  # fmt: skip
    proc.terminate()
    proc.wait(timeout=10)


def cli_error(out) -> str:
    """stderr with ANSI codes, rich box characters and all whitespace removed: on CI rich
    wraps at 80 columns whatever COLUMNS says, splitting long paths across lines."""
    text = re.sub(r"\x1b\[[0-9;]*m", "", out.stderr)
    return re.sub(r"[\s\u2500-\u257f]", "", text)


def client(url, token):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return Client(streamable_http_client(url, http_client=httpx2.AsyncClient(headers=headers)))


async def test_serve_end_to_end(proxy):
    async with client(proxy["url"], proxy["token"]) as c:
        assert {t.name for t in (await c.list_tools()).tools} == {"git_read", "deploy_status"}
        ok = await c.call_tool("git_read", {"repo": "acme/api"})
        assert not ok.is_error and "ok for session alice" in ok.content[0].text
        denied = await c.call_tool("git_read", {"repo": "evil/x"})
        assert denied.is_error and "resource_not_allowed" in denied.content[0].text
        leaky = await c.call_tool("deploy_status", {})
        assert "[REDACTED]" in leaky.content[0].text
    async with client(proxy["url"], "forged") as c:
        assert (await c.list_tools()).tools == []

    keys, d = proxy["keys"], proxy["dir"]
    ok = run("verify", str(d / "ledger.jsonl"), "--ledger-key", str(keys / "ledger.key"),
             "--anchor", str(d / "head.json"))  # fmt: skip
    assert ok.returncode == 0, ok.stderr
    pub = run("public-key", "--signing-key", str(keys / "signing.pem")).stdout
    assert pub == (keys / "public.pem").read_text()


def test_keygen_never_overwrites(tmp_path):
    assert run("keygen", "--dir", str(tmp_path)).returncode == 0
    assert run("keygen", "--dir", str(tmp_path)).returncode != 0


def test_issue_token_refuses_duplicates(tmp_path):
    s = str(tmp_path / "s.yaml")
    assert run("issue-token", "--sessions", s, "--principal", "a", "--role", "r").returncode == 0
    assert run("issue-token", "--sessions", s, "--principal", "a", "--role", "r").returncode != 0


async def test_kill_command_stops_the_session(proxy):
    async with client(proxy["url"], proxy["token"]) as c:
        assert not (await c.call_tool("git_read", {"repo": "acme/api"})).is_error
    keys = proxy["keys"]
    out = run("kill", "--admin-url", proxy["admin"], "--admin-token-file",
              str(keys / "admin.token"), "--session", "alice")  # fmt: skip
    assert out.returncode == 0 and '"ms_to_contain"' in out.stdout, out.stderr
    async with client(proxy["url"], proxy["token"]) as c:
        r = await c.call_tool("git_read", {"repo": "acme/api"})
        assert r.is_error and "session_killed" in r.content[0].text
        assert (await c.list_tools()).tools == []


def test_honeytokens_plant_command(tmp_path):
    env = tmp_path / "ws" / ".env"
    out = run("honeytokens", "plant", "--registry", str(tmp_path / "h.json"),
              "--session", "alice", "--env-file", str(env))  # fmt: skip
    assert out.returncode == 0 and out.stdout.count("->") == 2
    assert "GITHUB_TOKEN=ghp_" in env.read_text()
    assert run("honeytokens", "plant", "--registry", str(tmp_path / "h.json")).returncode != 0


def test_init_creates_a_working_setup(tmp_path):
    out = run("init", "--dir", str(tmp_path / "mc"), "--principal", "bot")
    assert out.returncode == 0, out.stderr
    d = tmp_path / "mc"
    for f in ("keys/signing.pem", "keys/public.pem", "keys/ledger.key", "keys/admin.token",
              "policy.yaml", "sessions.yaml", "agent.token", "mcp.json"):  # fmt: skip
        assert (d / f).exists(), f
    assert (d / "agent.token").stat().st_mode & 0o777 == 0o600
    token = (d / "agent.token").read_text()
    assert token not in (d / "sessions.yaml").read_text()
    assert token not in (d / "mcp.json").read_text()
    assert "${MCP_CONTAIN_TOKEN}" in (d / "mcp.json").read_text()
    assert "mcp-contain serve" in out.stdout
    assert run("init", "--dir", str(d)).returncode != 0  # never overwrites


def _serve_until_up(args, env):
    port = free_port()
    proc = subprocess.Popen([str(BIN), "serve", *args, "--port", str(port)], env=env)
    deadline = time.time() + 20
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return proc, port
        except OSError:
            if proc.poll() is not None:
                return proc, None
            time.sleep(0.1)
    proc.kill()
    pytest.fail("proxy did not start")


def _setup(tmp_path):
    keys = tmp_path / "keys"
    assert run("keygen", "--dir", str(keys)).returncode == 0
    sessions = tmp_path / "sessions.yaml"
    run("issue-token", "--sessions", str(sessions), "--principal", "alice", "--role", "developer")
    (tmp_path / "policy.yaml").write_text(yaml.safe_dump(POLICY))
    return [
        "--policy", str(tmp_path / "policy.yaml"), "--sessions", str(sessions),
        "--signing-key", str(keys / "signing.pem"), "--ledger-key", str(keys / "ledger.key"),
        "--ledger", str(tmp_path / "ledger.jsonl"),
    ]  # fmt: skip


def test_tool_server_never_sees_custody_secrets(tmp_path):
    """#127: one --upstream-env used to hand the tool server the proxy's whole
    environment, including every MCP_CONTAIN_SECRET_* it holds in custody."""
    dump = tmp_path / "tool-env.json"
    wrapper = Path(__file__).parents[1] / "data" / "env_dump_upstream.py"
    upstream = shlex.join([sys.executable, str(wrapper), str(dump)])
    env = {**os.environ, "MCP_CONTAIN_SECRET_DEPLOY": "custody-only-0123456789",
           "OPERATOR_CLOUD_KEY": "operator-only-0123456789"}  # fmt: skip
    args = [*_setup(tmp_path), "--upstream", upstream, "--secrets-env",
            "--upstream-env", "DEMO_ISSUER=mcp-contain"]  # fmt: skip
    proc, port = _serve_until_up(args, env)
    try:
        assert port is not None, "proxy exited"
        seen = json.loads(dump.read_text())
    finally:
        proc.terminate()
        proc.wait(timeout=10)
    assert seen.get("DEMO_ISSUER") == "mcp-contain"  # the explicit pair arrives
    assert "MCP_CONTAIN_SECRET_DEPLOY" not in seen
    assert "OPERATOR_CLOUD_KEY" not in seen
    assert "custody-only-0123456789" not in json.dumps(seen)


@pytest.mark.parametrize("pair", ["NOEQUALS", "=value", "MCP_CONTAIN_SECRET_X=v"])
def test_bad_upstream_env_pairs_are_refused(tmp_path, pair):
    args = [*_setup(tmp_path), "--upstream", "true", "--upstream-env", pair]
    plain = {**os.environ, "NO_COLOR": "1", "TERM": "dumb", "COLUMNS": "300"}
    out = run("serve", *args, timeout=20, env=plain)  # rich boxes wrap and colour on CI
    err = cli_error(out)
    assert out.returncode != 0
    assert "upstream-env" in err and "Traceback" not in err


@pytest.mark.parametrize("name", ["signing.pem", "ledger.key", "admin.token"])
def test_serve_refuses_keys_others_can_read(tmp_path, name):
    """#128: a signing key others can read lets them mint any credential."""
    args = [*_setup(tmp_path), "--upstream", "true",
            "--admin-token-file", str(tmp_path / "keys" / "admin.token")]  # fmt: skip
    os.chmod(tmp_path / "keys" / name, 0o644)
    plain = {**os.environ, "NO_COLOR": "1", "TERM": "dumb", "COLUMNS": "300"}
    out = run("serve", *args, timeout=20, env=plain)
    err = cli_error(out)
    assert out.returncode != 0 and "Traceback" not in err
    assert name in err and "chmod600" in err


def test_serve_refuses_a_short_admin_token(tmp_path):
    args = [*_setup(tmp_path), "--upstream", "true",
            "--admin-token-file", str(tmp_path / "keys" / "admin.token")]  # fmt: skip
    tok = tmp_path / "keys" / "admin.token"
    os.chmod(tok, 0o600)
    tok.write_text("abc\n")
    plain = {**os.environ, "NO_COLOR": "1", "TERM": "dumb", "COLUMNS": "300"}
    out = run("serve", *args, timeout=20, env=plain)
    assert out.returncode != 0 and "atleast16" in cli_error(out)


INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "probe", "version": "1"}}}  # fmt: skip


@pytest.mark.parametrize(
    ("host", "origin", "status"),
    [
        ("127.0.0.1:{port}", None, 200),
        ("localhost:{port}", None, 200),
        ("evil.example:{port}", None, 421),  # DNS rebinding: the page's own name
        ("127.0.0.1:{port}", "http://evil.example:{port}", 403),
    ],
)
def test_loopback_proxy_checks_host_and_origin(proxy, host, origin, status):
    """#131: bound to 127.0.0.1 with no --allowed-host, a rebinding page must be refused."""
    port = proxy["url"].split(":")[2].split("/")[0]
    headers = {"Host": host.format(port=port), "Authorization": f"Bearer {proxy['token']}",
               "Accept": "application/json, text/event-stream"}  # fmt: skip
    if origin:
        headers["Origin"] = origin.format(port=port)
    r = httpx2.post(proxy["url"], json=INIT, headers=headers, timeout=10)
    assert r.status_code == status


def test_issue_token_ttl_and_revoke_token(tmp_path):
    """#156: tokens can be issued with a lifetime and removed by principal."""
    s = tmp_path / "s.yaml"
    out = run("issue-token", "--sessions", str(s), "--principal", "a", "--role", "r",
              "--ttl", "8h")  # fmt: skip
    assert out.returncode == 0, out.stderr
    entry = yaml.safe_load(s.read_text())["sessions"][0]
    assert entry["expires_at"].endswith("Z") and "T" in entry["expires_at"]
    plain = {**os.environ, "NO_COLOR": "1", "TERM": "dumb", "COLUMNS": "300"}
    bad = run("issue-token", "--sessions", str(s), "--principal", "b", "--role", "r",
              "--ttl", "soon", env=plain)  # fmt: skip
    assert bad.returncode != 0 and "Traceback" not in bad.stderr
    assert run("revoke-token", "--sessions", str(s), "--principal", "a").returncode == 0
    assert yaml.safe_load(s.read_text())["sessions"] == []
    assert run("revoke-token", "--sessions", str(s), "--principal", "a").returncode != 0


async def test_running_proxy_notices_a_revoked_token(proxy):
    """#156: removing a session from the file takes effect without restarting serve."""
    async with client(proxy["url"], proxy["token"]) as c:
        assert not (await c.call_tool("git_read", {"repo": "acme/api"})).is_error
    sessions = proxy["dir"] / "sessions.yaml"
    out = run("revoke-token", "--sessions", str(sessions), "--principal", "alice")
    assert out.returncode == 0, out.stderr
    async with client(proxy["url"], proxy["token"]) as c:
        r = await c.call_tool("git_read", {"repo": "acme/api"})
        assert r.is_error and "unauthenticated" in r.content[0].text
