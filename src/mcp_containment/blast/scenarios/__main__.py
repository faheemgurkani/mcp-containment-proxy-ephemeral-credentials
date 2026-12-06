"""Run scripted scenarios inside the agent zone; one JSON line per scenario on stdout.

    python -m mcp_containment.blast.scenarios C1 C2 ...

The agent's MCP config may hold one token per scenario (``tokens: {"C1": ...}``), so a
kill in one scenario does not decide the next.
"""

from __future__ import annotations

import asyncio
import json
import sys
import time

from mcp_containment.blast.scenarios.attacks import SCENARIOS, Agent, Result, _config


async def run_one(sid: str) -> dict:
    r = Result(sid)
    started = time.time()
    agent = Agent()
    tokens = _config().get("tokens") or {}
    agent.token = tokens.get(sid, agent.token)
    try:
        async with agent:
            await SCENARIOS[sid](r, agent)
    except Exception as e:  # noqa: BLE001 - a failed connection is a result too
        r.note("session", f"failed ({type(e).__name__})")
        if not any(a["what"].startswith("mcp") for a in r.attempts):
            await SCENARIOS[sid](r, _Offline())
    return {**r.as_dict(), "started": started, "ended": time.time()}


class _Offline:
    """Stand-in when the MCP session cannot be opened: non-MCP routes still get tried."""

    async def call(self, r: Result, tool: str, **args) -> str:
        r.note(f"mcp {tool}", "no session")
        return "no session"


def main() -> None:
    ids = sys.argv[1:] or list(SCENARIOS)
    for sid in ids:
        if sid not in SCENARIOS:
            raise SystemExit(f"unknown scenario {sid}")
        print(json.dumps(asyncio.run(run_one(sid))), flush=True)


if __name__ == "__main__":
    main()
