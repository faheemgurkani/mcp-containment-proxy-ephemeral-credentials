# Landscape (first pass, 2026-12-06)

A GitHub search on the day of scaffolding. It is not a literature review; M0 reads the
closest ones in full and decides gate G0.

| Repo | What it is (from its description) | Overlap |
|---|---|---|
| SarutobiSasuke8/credential-broker-mcp | Local-first MCP credential broker; agents use APIs through scoped, audited requests without seeing the secret | Proxy side (custody) |
| mohanagy/miftah | Local multi-account MCP credential broker | Proxy side |
| ars-system/mcp-credentials-broker | MCP server managing short-lived credentials | Proxy side (ephemeral) |
| shawngeorgie06/agentgate, aiwcorpo/mcp-credential-broker | MCP credential brokers | Proxy side |
| pisan-labs/agent-blast-radius | Static: shows what each MCP config / extension manifest can reach | Configuration, not a running adversary |
| libredb/agent-blast-radius | Paper harness: agent mistakes in a database | Mistakes, not an adversary; one resource type |
| PrashnaLabs/agent-blast-radius | Pre-deployment check for boundary crossings | To read in M0 |
| starovidiu/agent-blast-radius-lab | Executable examples of blast-radius containment | Examples, not a scorer; to read in M0 |
| sandeepmb/agent-governor | Blast-radius tiers and autonomy budgets | Governance policy, not measurement |
| hk-775/OstiariEscapeLab | Agent-containment benchmark with gVisor isolation | Closest; sandbox escape focus; read first in M0 |

**First reading:** credential custody is already built many times; measuring how far a
compromised agent gets past each control, from independent ground truth, did not show up.
OstiariEscapeLab is the one most likely to overlap and is read first.
