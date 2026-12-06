"""End to end: MCP client -> mcp-contain serve (real process, HTTP) -> demo tools (stdio)."""

import os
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
