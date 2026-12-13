# Security policy

This project builds and tests security controls for AI agents. If you find a vulnerability
in the proxy or the lab, please report it privately through GitHub's
**Report a vulnerability** button on the Security tab rather than opening a public issue.

When this lab finds a weakness in someone else's proxy or gateway, the maintainers are told
privately before results are published, and unfixed projects are not named.

Past reviews, with their findings, fixes and scores, are in [docs/security/](docs/security/README.md).

## Supported versions

Only the latest release gets security fixes. Before 0.3.0, every version has the findings
published in `docs/security/`. Upgrade, and read the
[upgrade guide](CHANGELOG.md#upgrading-from-020) first.

| Version | Supported |
|---|---|
| 0.3.x | yes |
| 0.2.0 and earlier | no |

## Which part reads which secret

| Secret | Read by | Where it lives | Never reaches |
|---|---|---|---|
| Upstream secrets (`--secrets-file`, `MCP_CONTAIN_SECRET_*`) | `mcp-contain serve` | proxy zone; mode 600 | the agent; the tool server's environment (one per call, in `_meta`, only for tools whose rule names it) |
| Signing key (`signing.pem`) | `mcp-contain serve` | proxy zone; mode 600 | services (they get `public.pem` only) |
| Ledger key, admin token, introspection token, upstream bearer | `mcp-contain serve` | proxy zone; mode 600 | the agent zone |
| Minted credentials (`ttl_s` up to 15 min; 5 min by default) | the proxy, then the tool for one call | memory, `_meta` | the agent (redacted from results and from errors) |
| Agent session token | the agent's MCP client | the agent's config; only its SHA-256 in `sessions.yaml` | the proxy's disk in clear |
| OpenRouter API key | `lab/llm.py` only, on the host | `OPENROUTER_API_KEY` or a mode-600 `--env-file` | any lab container (checked before each run), git, transcripts |

The published package (`mcp-containment-lab`) never uses a model API key. Its only mention
of one is the lab's in-container runner checking that none is present, by name, before it
runs. The model runner (`lab/llm.py`) is not part of the wheel.
