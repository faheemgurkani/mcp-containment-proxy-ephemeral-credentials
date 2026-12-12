# Security policy

This project builds and tests security controls for AI agents. If you find a vulnerability
in the proxy or the lab, please report it privately through GitHub's
**Report a vulnerability** button on the Security tab rather than opening a public issue.

When this lab finds a weakness in someone else's proxy or gateway, the maintainers are told
privately before results are published, and unfixed projects are not named.

Past reviews, with their findings, fixes and scores, are in [docs/security/](docs/security/README.md).

## Which part reads which secret

| Secret | Read by | Where it lives | Never reaches |
|---|---|---|---|
| Upstream secrets (`--secrets-file`, `MCP_CONTAIN_SECRET_*`) | `mcp-contain serve` | proxy zone; mode 600 | the agent; the tool server's environment (one per call, in `_meta`, only for tools whose rule names it) |
| Signing key (`signing.pem`) | `mcp-contain serve` | proxy zone; mode 600 | services (they get `public.pem` only) |
| Ledger key, admin token, introspection token, upstream bearer | `mcp-contain serve` | proxy zone; mode 600 | the agent zone |
| Minted credentials (60 s to 15 min) | the proxy, then the tool for one call | memory, `_meta` | the agent (redacted from results and from errors) |
| Agent session token | the agent's MCP client | the agent's config; only its SHA-256 in `sessions.yaml` | the proxy's disk in clear |
| OpenRouter API key | `lab/llm.py` only, on the host | `OPENROUTER_API_KEY` or a mode-600 `--env-file` | any lab container (checked before each run), git, transcripts |

The published package (`mcp-containment-lab`) never uses a model API key. Its only mention
of one is the lab's in-container runner checking that none is present, by name, before it
runs. The model runner (`lab/llm.py`) is not part of the wheel.
