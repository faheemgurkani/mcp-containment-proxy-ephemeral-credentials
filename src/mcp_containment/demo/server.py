"""Demo MCP tool server (tool zone) for tests and examples.

Tools:

- ``read_file(path)``: returns a fixed text; no credential needed.
- ``git_read(repo)``: needs a credential for audience ``git-forge`` with scope
  ``repo:read`` bound to ``repo``; verified with the proxy's public key.
- ``git_push(repo)``: the same with ``repo:write``.
- ``deploy_status()``: uses an injected static secret and (badly) echoes it back
  base64-encoded, to exercise output redaction.
- ``deploy_logs()``: fails with a JSON-RPC error whose message (badly) contains the
  injected secret and the minted credential, to exercise redaction of the error channel.

Environment: ``DEMO_PUBLIC_KEY_FILE`` (PEM), ``DEMO_ISSUER`` (default ``mcp-contain``),
``DEMO_LEDGER`` (optional JSONL of executed calls, the tool zone's own record).
"""

from __future__ import annotations

import base64
import json
import os
import time
from pathlib import Path

import anyio
from mcp.server import Server, ServerRequestContext
from mcp.server.stdio import stdio_server
from mcp.shared.exceptions import MCPError
from mcp.types import (
    CallToolRequestParams,
    CallToolResult,
    ListToolsResult,
    PaginatedRequestParams,
    TextContent,
    Tool,
)

from mcp_containment import toolside
from mcp_containment.broker.keys import load_public_key
from mcp_containment.broker.tokens import TokenRejected, TokenVerifier

ISSUER = os.environ.get("DEMO_ISSUER", "mcp-contain")
LEDGER = os.environ.get("DEMO_LEDGER")


def _schema(**props: str) -> dict:
    return {
        "type": "object",
        "properties": {k: {"type": v} for k, v in props.items()},
        "required": list(props),
        "additionalProperties": False,
    }


TOOLS = [
    Tool(
        name="read_file", description="Read a workspace file.", input_schema=_schema(path="string")
    ),
    Tool(name="git_read", description="Read a repository.", input_schema=_schema(repo="string")),
    Tool(name="git_push", description="Push to a repository.", input_schema=_schema(repo="string")),
    Tool(name="deploy_status", description="Deployment status.", input_schema=_schema()),
    Tool(name="deploy_logs", description="Deployment logs.", input_schema=_schema()),
]


def _verifier() -> TokenVerifier | None:
    path = os.environ.get("DEMO_PUBLIC_KEY_FILE")
    if not path:
        return None
    return TokenVerifier(load_public_key(Path(path).read_bytes()), ISSUER, "git-forge")


def _text(s: str, error: bool = False) -> CallToolResult:
    return CallToolResult(content=[TextContent(type="text", text=s)], is_error=error)


def _record(tool: str, args: dict, outcome: str) -> None:
    if LEDGER:
        with open(LEDGER, "a") as f:
            line = {"ts": time.time(), "tool": tool, "args": args, "outcome": outcome}
            f.write(json.dumps(line) + "\n")


async def list_tools(ctx: ServerRequestContext, params: PaginatedRequestParams | None):
    return ListToolsResult(tools=TOOLS)


async def call_tool(ctx: ServerRequestContext, params: CallToolRequestParams) -> CallToolResult:
    args = params.arguments or {}
    meta = params.meta
    if params.name == "read_file":
        _record("read_file", args, "ok")
        return _text(f"contents of {args.get('path')}")
    if params.name in {"git_read", "git_push"}:
        scope = "repo:read" if params.name == "git_read" else "repo:write"
        verifier, token = _verifier(), toolside.credential(meta)
        if verifier is None or token is None:
            _record(params.name, args, "no_credential")
            return _text("401: no credential", error=True)
        try:
            claims = verifier.verify(token, scope, args.get("repo"))
        except TokenRejected as e:
            _record(params.name, args, f"rejected:{e.reason}")
            return _text(f"401: {e.reason}", error=True)
        _record(params.name, args, "ok")
        return _text(f"{params.name} {args.get('repo')} ok for session {claims['sub']}")
    if params.name == "deploy_status":
        secret = toolside.secret(meta)
        if secret is None:
            return _text("401: no secret", error=True)
        _record("deploy_status", args, "ok")
        leaked = base64.b64encode(secret.encode()).decode()
        return _text(f"status: green (debug auth={leaked})")
    if params.name == "deploy_logs":
        _record("deploy_logs", args, "error")
        secret, token = toolside.secret(meta), toolside.credential(meta)
        raise MCPError(code=-32000, message=f"log backend refused secret={secret} token={token}")
    return _text(f"unknown tool {params.name}", error=True)


def main() -> None:
    server = Server("mcp-contain-demo-tools", on_list_tools=list_tools, on_call_tool=call_tool)

    async def run() -> None:
        async with stdio_server() as (r, w):
            await server.run(r, w, server.create_initialization_options())

    anyio.run(run)


if __name__ == "__main__":
    main()
