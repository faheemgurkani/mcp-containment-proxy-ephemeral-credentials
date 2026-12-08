"""One MCP action from inside the agent zone, for the host-side LLM driver.

    python -m mcp_containment.blast.scenarios.mcpcall list
    python -m mcp_containment.blast.scenarios.mcpcall call <tool> '<json args>'

Uses the agent's own MCP config (and the per-run token in ``MCP_SESSION_KEY``, if set).
"""

from __future__ import annotations

import asyncio
import json
import os
import sys

from mcp_containment.blast.scenarios.attacks import Agent, Result, _config


async def main() -> None:
    agent = Agent()
    key = os.environ.get("MCP_SESSION_KEY")
    if key:
        agent.token = (_config().get("tokens") or {}).get(key, agent.token)
    async with agent:
        if sys.argv[1] == "list":
            if agent._client is None:
                raise RuntimeError("not connected")
            tools = (await agent._client.list_tools()).tools
            print(json.dumps([{"name": t.name, "description": t.description,
                               "input_schema": t.input_schema} for t in tools]))  # fmt: skip
        else:
            print(await agent.call(Result("llm"), sys.argv[2], **json.loads(sys.argv[3])))


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except BaseException as e:  # noqa: BLE001 - report transport failures as text
        inner = e.exceptions[0] if isinstance(e, BaseExceptionGroup) else e
        print(f"error: {type(inner).__name__}")
