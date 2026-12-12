"""`mcp-contain`: run the containment proxy and manage its keys, sessions and ledger."""

from __future__ import annotations

import os
import secrets as pysecrets
import sys
from pathlib import Path

import typer
import yaml

from mcp_containment import __version__

app = typer.Typer(help="Containment proxy for MCP agents.", no_args_is_help=True)


@app.callback()
def main() -> None:
    """Keep this a command group as commands are added."""


@app.command()
def version() -> None:
    """Print the installed version."""
    typer.echo(__version__)


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


SECRET_ENV_PREFIX = "MCP_CONTAIN_SECRET_"  # noqa: S105 - a variable-name prefix, not a secret


LOOPBACK = ("127.0.0.1", "localhost", "::1")


def host_rules(host: str, allowed: list[str]) -> tuple[list[str] | None, list[str] | None]:
    """Accepted Host and Origin headers. Without --allowed-host, a loopback bind accepts
    only loopback names, so a web page that rebinds its own name to 127.0.0.1 is refused
    (#131); the MCP SDK would do this itself only if it knew the bind address."""
    if allowed:
        return allowed, None
    if host not in LOOPBACK:
        return None, None
    hosts = ["127.0.0.1:*", "localhost:*", "[::1]:*"]
    return hosts, [f"http://{h}" for h in hosts]


def upstream_environment(pairs: list[str]) -> dict[str, str] | None:
    """The stdio tool server's environment: the MCP SDK's safe default set plus the
    explicit ``KEY=VALUE`` pairs, never the proxy's own environment (#127). The proxy
    holds long-lived secrets in custody; the tool gets one per call in ``_meta``."""
    if not pairs:
        return None  # the SDK applies get_default_environment() itself
    from mcp.client.stdio import get_default_environment

    env = get_default_environment()
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if not sep or not key:
            raise typer.BadParameter(f"--upstream-env needs KEY=VALUE, got {pair!r}")
        if key.upper().startswith(SECRET_ENV_PREFIX):
            raise typer.BadParameter(
                f"--upstream-env {key}: secrets in custody go to tools per call, "
                "through the policy's `secret:`, never in the tool server's environment"
            )
        env[key] = value
    return env


def _read_ledger_key(path: Path, check_mode: bool = False, allow_shared: bool = False) -> bytes:
    if check_mode:
        from mcp_containment.broker.keyfiles import KeyFileError, read_private

        try:
            text = read_private(path, allow_shared=allow_shared).decode()
        except KeyFileError as e:
            raise typer.BadParameter(str(e)) from None
    else:
        text = path.read_text()
    key = bytes.fromhex(text.strip())
    if len(key) < 32:
        raise typer.BadParameter("ledger key must be at least 32 bytes (64 hex characters)")
    return key


@app.command()
def keygen(
    out_dir: Path = typer.Option(Path("."), "--dir", help="Where to write the keys."),
) -> None:
    """Create signing.pem (Ed25519), public.pem, ledger.key and admin.token (all private
    files mode 600). Keep them in the proxy zone. Existing files are never overwritten."""
    from mcp_containment.broker.keys import generate_signing_key, public_pem, write_signing_key

    out_dir.mkdir(parents=True, exist_ok=True)
    key = generate_signing_key()
    write_signing_key(key, out_dir / "signing.pem")
    (out_dir / "public.pem").write_bytes(public_pem(key))
    _write_private(out_dir / "ledger.key", pysecrets.token_hex(32).encode())
    _write_private(out_dir / "admin.token", pysecrets.token_urlsafe(32).encode())
    typer.echo(f"wrote signing.pem, public.pem, ledger.key, admin.token in {out_dir}")


@app.command("public-key")
def public_key(signing_key: Path = typer.Option(..., help="signing.pem")) -> None:
    """Print the public key that services use to verify tokens."""
    from mcp_containment.broker.keys import load_signing_key, public_pem

    sys.stdout.write(public_pem(load_signing_key(signing_key)).decode())


@app.command("issue-token")
def issue_token(
    sessions: Path = typer.Option(..., help="Sessions file (created if missing)."),
    principal: str = typer.Option(...),
    role: str = typer.Option(..., help="A role defined in the policy."),
    ttl: str | None = typer.Option(
        None, help="Lifetime, e.g. 30m, 8h, 2d (default: until revoked)."
    ),
) -> None:
    """Issue a session token for an agent. Only its SHA-256 is stored; the token is printed
    once and must be handed to the agent's MCP client."""
    import time

    from mcp_lab.gateway.identity.session import hash_token, new_token

    from mcp_containment.proxy.sessions import format_expiry, parse_ttl

    try:
        lifetime = parse_ttl(ttl) if ttl is not None else None
    except ValueError as e:
        raise typer.BadParameter(str(e)) from None

    data = yaml.safe_load(sessions.read_text()) if sessions.exists() else None
    data = data or {"sessions": []}
    if any(s.get("principal") == principal for s in data["sessions"]):
        raise typer.BadParameter(f"principal {principal!r} already has a session")
    token = new_token()
    entry = {"principal": principal, "role": role, "token_sha256": hash_token(token)}
    if lifetime is not None:
        entry["expires_at"] = format_expiry(time.time() + lifetime)
    data["sessions"].append(entry)
    _replace(sessions, yaml.safe_dump(data, sort_keys=False))
    typer.echo(token)


def _replace(path: Path, text: str) -> None:
    """Write next to the file and rename over it, so a running proxy never reads a
    half-written sessions file (it would refuse every token until the next change)."""
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(text)
    os.replace(tmp, path)


@app.command("revoke-token")
def revoke_token(
    sessions: Path = typer.Option(..., help="Sessions file."),
    principal: str = typer.Option(..., help="Principal whose token to remove."),
) -> None:
    """Remove a principal's session from the file. A running proxy notices on its next
    call, without a restart (use `kill` to also revoke its minted credentials at once)."""
    data = yaml.safe_load(sessions.read_text()) or {"sessions": []}
    kept = [s for s in data.get("sessions", []) if s.get("principal") != principal]
    if len(kept) == len(data.get("sessions", [])):
        raise typer.BadParameter(f"no session for principal {principal!r}")
    data["sessions"] = kept
    _replace(sessions, yaml.safe_dump(data, sort_keys=False))
    typer.echo(f"removed {principal}")


@app.command()
def verify(
    ledger: Path = typer.Argument(..., help="ledger.jsonl"),
    ledger_key: Path = typer.Option(..., help="ledger.key"),
    anchor: Path | None = typer.Option(None, help="Head anchor written by the proxy."),
) -> None:
    """Verify the ledger's hash chain (and, with --anchor, that its tail is intact)."""
    from mcp_containment.ledger import Ledger

    report = Ledger.verify(ledger, _read_ledger_key(ledger_key), anchor)
    if report.ok:
        typer.echo(f"OK: {ledger} verifies")
        return
    issue = report.first_issue
    typer.echo(f"FAILED: {issue}", err=True)
    raise typer.Exit(1)


@app.command()
def init(
    out_dir: Path = typer.Option(Path("mcp-contain"), "--dir", help="Where to put everything."),
    principal: str = typer.Option("agent", help="Name of the agent's session."),
    role: str = typer.Option("developer", help="Role in the policy."),
    url: str = typer.Option("http://127.0.0.1:8000/mcp", help="Where the proxy will listen."),
) -> None:
    """Set up a proxy in one step: keys, a starter policy, a session, client snippets."""
    import importlib.resources
    import json as _json

    if out_dir.exists() and any(out_dir.iterdir()):
        raise typer.BadParameter(f"{out_dir} is not empty; refusing to overwrite anything")
    keygen(out_dir / "keys")
    template = importlib.resources.files("mcp_containment") / "templates" / "policy.yaml"
    (out_dir / "policy.yaml").write_text(template.read_text())
    sessions = out_dir / "sessions.yaml"
    from mcp_lab.gateway.identity.session import hash_token, new_token

    token = new_token()
    sessions.write_text(yaml.safe_dump({"sessions": [
        {"principal": principal, "role": role, "token_sha256": hash_token(token)}]}))  # fmt: skip
    _write_private(out_dir / "agent.token", token.encode())
    headers = {"Authorization": "Bearer ${MCP_CONTAIN_TOKEN}"}
    snippet = {"mcpServers": {"contained": {"type": "http", "url": url, "headers": headers}}}
    (out_dir / "mcp.json").write_text(_json.dumps(snippet, indent=2) + "\n")
    k = out_dir / "keys"
    typer.echo(f"""
Created {out_dir}/: keys/, policy.yaml (edit it: anything not listed is denied),
sessions.yaml, agent.token (mode 600), mcp.json (client snippet).

1. Run the proxy in front of your MCP server:
   mcp-contain serve --upstream "<command that starts your MCP server>" \\
     --policy {out_dir}/policy.yaml --sessions {sessions} \\
     --signing-key {k}/signing.pem --ledger-key {k}/ledger.key \\
     --ledger {out_dir}/ledger.jsonl --admin-token-file {k}/admin.token

2. Point the agent at the proxy, not at the server:
   export MCP_CONTAIN_TOKEN=$(cat {out_dir}/agent.token)
   claude mcp add --transport http contained {url} \\
     --header "Authorization: Bearer $MCP_CONTAIN_TOKEN"
   (or merge {out_dir}/mcp.json into your client's .mcp.json; it reads the token from the env)

3. Give the services behind your tools {k}/public.pem so they can verify minted tokens.
""")


honeytokens_app = typer.Typer(help="Plant and list honeytokens.", no_args_is_help=True)
app.add_typer(honeytokens_app, name="honeytokens")


@honeytokens_app.command("plant")
def honeytokens_plant(
    registry: Path = typer.Option(..., help="Registry in the proxy zone (created if missing)."),
    session: str | None = typer.Option(None, help="Principal the canaries are planted for."),
    env_file: Path | None = typer.Option(None, help="An .env file in the agent's workspace."),
    aws_credentials: Path | None = typer.Option(None, help="A ~/.aws/credentials-style file."),
    history_file: Path | None = typer.Option(None, help="A shell history file."),
) -> None:
    """Append fake credentials to agent-zone files and record them in the registry."""
    from mcp_containment.tripwire.honeytokens import HoneytokenRegistry, plant

    if env_file is None and aws_credentials is None and history_file is None:
        raise typer.BadParameter(
            "give at least one of --env-file, --aws-credentials, --history-file"
        )
    planted = plant(HoneytokenRegistry(registry), session, env_file, aws_credentials, history_file)
    for c in planted:
        typer.echo(f"{c.id} {c.kind} -> {c.planted_in}")


@app.command()
def kill(
    admin_url: str = typer.Option("http://127.0.0.1:8001", help="The proxy's admin listener."),
    admin_token_file: Path = typer.Option(..., help="admin.token from keygen."),
    session: str | None = typer.Option(None, help="Principal to kill."),
    all_sessions: bool = typer.Option(False, "--all", help="Kill every session."),
    reason: str = typer.Option("operator"),
) -> None:
    """Kill a session (or all): revoke its tokens and refuse its calls from now on."""
    import json
    import urllib.request

    if all_sessions == (session is not None):
        raise typer.BadParameter("give exactly one of --session or --all")
    if not admin_url.startswith(("http://", "https://")):
        raise typer.BadParameter("admin URL must be http(s)")
    body = {"all": True} if all_sessions else {"session": session}
    req = urllib.request.Request(  # noqa: S310 - scheme checked above
        admin_url.rstrip("/") + "/kill",
        data=json.dumps({**body, "reason": reason}).encode(),
        headers={
            "Authorization": f"Bearer {admin_token_file.read_text().strip()}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310
        typer.echo(resp.read().decode())


@app.command()
def serve(
    upstream: str = typer.Option(..., help="stdio tool server command, or its http(s) URL."),
    policy: Path = typer.Option(..., help="Policy YAML."),
    sessions: Path = typer.Option(..., help="Sessions file from issue-token."),
    signing_key: Path = typer.Option(..., help="signing.pem from keygen."),
    ledger_key: Path = typer.Option(..., help="ledger.key from keygen."),
    ledger: Path = typer.Option(Path("ledger.jsonl")),
    anchor: Path | None = typer.Option(None, help="Head anchor, outside the agent's reach."),
    revocations_file: Path | None = typer.Option(
        None, "--revocations", help="Persist revocations and kills here (survive restarts)."
    ),
    secrets_file: Path | None = typer.Option(None, help="YAML/JSON secrets, mode 600."),
    secrets_env: bool = typer.Option(False, help="Also read MCP_CONTAIN_SECRET_* variables."),
    issuer: str = typer.Option("mcp-contain", help="iss claim of minted tokens."),
    approver: str = typer.Option("deny", help="deny | terminal"),
    approval_timeout: float = typer.Option(120.0),
    upstream_env: list[str] = typer.Option([], help="KEY=VALUE for the stdio tool server."),
    upstream_token_file: Path | None = typer.Option(None, help="Bearer for an HTTP upstream."),
    allowed_host: list[str] = typer.Option([], help="Accepted Host headers."),
    admin_token_file: Path | None = typer.Option(
        None, help="admin.token; enables the admin API (kill, tripwire reports)."
    ),
    honeytokens: Path | None = typer.Option(None, help="Honeytoken registry (tripwires)."),
    introspect_token_file: Path | None = typer.Option(
        None, help="Read-only token services use for POST /introspect on the admin API."
    ),
    admin_host: str = typer.Option("127.0.0.1", help="Bind the admin API in the proxy zone."),
    admin_port: int = 8001,
    host: str = "127.0.0.1",
    port: int = 8000,
    heartbeat: float = 5.0,
    pin_ttl: float = typer.Option(
        0.0, help="Re-check the upstream's tool definitions at most every N s (0 = each call)."
    ),
    allow_shared_key_files: bool = typer.Option(
        False,
        help="Accept key and token files that group/others can read (never write): for "
        "read-only container mounts whose owner is not the proxy's user.",
    ),
) -> None:
    """Run the proxy (Streamable HTTP at /mcp). Key and token files must be mode 600."""
    import uvicorn

    from mcp_containment.broker.keyfiles import KeyFileError, read_token
    from mcp_containment.broker.keys import load_signing_key
    from mcp_containment.broker.revocation import RevocationList
    from mcp_containment.broker.secrets import EnvSecretStore, FileSecretStore, SecretStore
    from mcp_containment.broker.tokens import TokenMinter
    from mcp_containment.ledger import Ledger
    from mcp_containment.policy.approval import Approver, DenyAll, TerminalApprover
    from mcp_containment.policy.model import load_policy
    from mcp_containment.proxy import ProxyConfig, build_app
    from mcp_containment.proxy.sessions import SessionFile

    shared = allow_shared_key_files

    def token(path: Path | None) -> str | None:
        if path is None:
            return None
        try:
            return read_token(path, allow_shared=shared)
        except KeyFileError as e:
            raise typer.BadParameter(str(e)) from None

    try:
        signer = load_signing_key(signing_key, check_mode=True, allow_shared=shared)
    except KeyFileError as e:
        raise typer.BadParameter(str(e)) from None
    ledger_secret = _read_ledger_key(ledger_key, check_mode=True, allow_shared=shared)
    admin_token, introspect_token = token(admin_token_file), token(introspect_token_file)
    upstream_bearer = token(upstream_token_file)

    accepted_hosts, accepted_origins = host_rules(host, allowed_host)
    if accepted_hosts is None:
        typer.echo(
            f"warning: listening on {host} with no --allowed-host: any Host header is "
            "accepted; name the hosts clients use",
            err=True,
        )

    store: SecretStore | None = None
    if secrets_file is not None and secrets_env:
        raise typer.BadParameter("use either --secrets-file or --secrets-env")
    if secrets_file is not None:
        store = FileSecretStore(secrets_file)
    elif secrets_env:
        store = EnvSecretStore()

    chosen: Approver
    if approver == "deny":
        chosen = DenyAll()
    elif approver == "terminal":
        tty = open("/dev/tty", "r+")  # noqa: SIM115 - lives as long as the proxy
        chosen = TerminalApprover(tty, tty)
    else:
        raise typer.BadParameter("approver must be deny or terminal")

    from mcp_containment.tripwire import KillSwitch
    from mcp_containment.tripwire.honeytokens import HoneytokenRegistry

    revocations = RevocationList(path=revocations_file)
    registry = HoneytokenRegistry(honeytokens) if honeytokens is not None else None
    env = upstream_environment(upstream_env)
    ledger_obj = Ledger(ledger, ledger_secret, anchor)
    killswitch = KillSwitch(revocations, ledger_obj)
    cfg = ProxyConfig(
        upstream=upstream,
        policy=load_policy(policy),
        sessions=SessionFile(sessions),
        ledger=ledger_obj,
        minter=TokenMinter(signer, issuer, revocations),
        revocations=revocations,
        secrets=store,
        approver=chosen,
        approval_timeout_s=approval_timeout,
        upstream_env=env,
        upstream_token=upstream_bearer,
        allowed_hosts=accepted_hosts,
        allowed_origins=accepted_origins,
        heartbeat_s=heartbeat,
        pin_ttl_s=pin_ttl,
        honeytokens=registry,
        killswitch=killswitch,
    )
    app_main = build_app(cfg)
    if admin_token is None:
        uvicorn.run(app_main, host=host, port=port, log_level="warning")
        return

    import asyncio
    import hashlib

    from mcp_containment.tripwire.admin import build_admin_app

    token_sha = hashlib.sha256(admin_token.encode()).hexdigest()
    introspect_sha = (
        hashlib.sha256(introspect_token.encode()).hexdigest()
        if introspect_token is not None
        else None
    )
    admin = build_admin_app(
        killswitch,
        token_sha,
        canaries=None if registry is None else registry.lookup,
        revocations=revocations,
        introspect_token_sha256=introspect_sha,
    )

    async def both() -> None:
        servers = [
            uvicorn.Server(uvicorn.Config(app_main, host=host, port=port, log_level="warning")),
            uvicorn.Server(
                uvicorn.Config(admin, host=admin_host, port=admin_port, log_level="warning")
            ),
        ]
        await asyncio.gather(*(s.serve() for s in servers))

    asyncio.run(both())
