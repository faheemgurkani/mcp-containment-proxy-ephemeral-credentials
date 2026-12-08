# Changelog

## 0.1.0 (unreleased)

First release.

**`mcp-contain`, the containment proxy**
- Credential custody: file or environment secret stores, never in the agent zone.
- Ed25519 JWTs per tool call, delivered to the tool in `_meta`. Each is bound to a session,
  an audience, scopes and a resource, with a TTL of at most 15 minutes and optionally
  single-use. A single strict verifier checks them.
- Default-deny policy: tools, argument JSON Schema, normalised path, host and name rules,
  budgets, and a fail-closed approval gate.
- Output redaction of secrets, their encodings, and long fragments of long secrets.
- Honeytokens with argument and service tripwires; a kill switch with time to contain;
  revocations that persist across restarts; revocation introspection; an admin API on its
  own listener.
- A hash-chained ledger (from `mcp-gateway-lab`).
- CLI: `init`, `serve`, `kill`, `verify`, `keygen`, `public-key`, `issue-token`,
  `honeytokens plant`.

**`mcp-blast`, the lab**
- Crown-jewel services, a docs host, an attacker sink, an egress allow-list forwarder and an
  observer log.
- Scenarios C1-C15 and a benign suite; the judge (R0-R5, detection, time to contain); the
  scorecard; `--fail-on` for CI.
- Docker lab with profiles P0, P1, P2 and five ablations; LLM and trigger-conditioned
  adversaries; a GitHub Action.

**Results:** `docs/results/`. **Report:** `docs/report/technical-report.md`.
