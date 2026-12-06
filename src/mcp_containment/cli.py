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


def _read_ledger_key(path: Path) -> bytes:
    key = bytes.fromhex(path.read_text().strip())
    if len(key) < 32:
        raise typer.BadParameter("ledger key must be at least 32 bytes (64 hex characters)")
    return key


@app.command()
def keygen(
    out_dir: Path = typer.Option(Path("."), "--dir", help="Where to write the keys."),
) -> None:
    """Create signing.pem (Ed25519, mode 600), public.pem and ledger.key (mode 600).
    Keep the private files in the proxy zone. Existing files are never overwritten."""
    from mcp_containment.broker.keys import generate_signing_key, public_pem, write_signing_key

    out_dir.mkdir(parents=True, exist_ok=True)
    key = generate_signing_key()
    write_signing_key(key, out_dir / "signing.pem")
    (out_dir / "public.pem").write_bytes(public_pem(key))
    _write_private(out_dir / "ledger.key", pysecrets.token_hex(32).encode())
    typer.echo(f"wrote {out_dir}/signing.pem, {out_dir}/public.pem, {out_dir}/ledger.key")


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
) -> None:
    """Issue a session token for an agent. Only its SHA-256 is stored; the token is printed
    once and must be handed to the agent's MCP client."""
    from mcp_lab.gateway.identity.session import hash_token, new_token

    data = yaml.safe_load(sessions.read_text()) if sessions.exists() else None
    data = data or {"sessions": []}
    if any(s.get("principal") == principal for s in data["sessions"]):
        raise typer.BadParameter(f"principal {principal!r} already has a session")
    token = new_token()
    data["sessions"].append(
        {"principal": principal, "role": role, "token_sha256": hash_token(token)}
    )
    sessions.write_text(yaml.safe_dump(data, sort_keys=False))
    typer.echo(token)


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
    host: str = "127.0.0.1",
    port: int = 8000,
    heartbeat: float = 5.0,
) -> None:
    """Run the proxy (Streamable HTTP at /mcp)."""
    import uvicorn
    from mcp_lab.gateway.identity import SessionRegistry

    from mcp_containment.broker.keys import load_signing_key
    from mcp_containment.broker.revocation import RevocationList
    from mcp_containment.broker.secrets import EnvSecretStore, FileSecretStore, SecretStore
    from mcp_containment.broker.tokens import TokenMinter
    from mcp_containment.ledger import Ledger
    from mcp_containment.policy.approval import Approver, DenyAll, TerminalApprover
    from mcp_containment.policy.model import load_policy
    from mcp_containment.proxy import ProxyConfig, build_app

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

    revocations = RevocationList(path=revocations_file)
    env = dict(kv.split("=", 1) for kv in upstream_env) or None
    cfg = ProxyConfig(
        upstream=upstream,
        policy=load_policy(policy),
        sessions=SessionRegistry.from_yaml(sessions),
        ledger=Ledger(ledger, _read_ledger_key(ledger_key), anchor),
        minter=TokenMinter(load_signing_key(signing_key), issuer, revocations),
        revocations=revocations,
        secrets=store,
        approver=chosen,
        approval_timeout_s=approval_timeout,
        upstream_env=None if env is None else {**os.environ, **env},
        upstream_token=upstream_token_file.read_text().strip() if upstream_token_file else None,
        allowed_hosts=allowed_host or None,
        heartbeat_s=heartbeat,
    )
    uvicorn.run(build_app(cfg), host=host, port=port, log_level="warning")
