# Decision log

Format: ID, date, decision, why, status.

## D-001 (2026-12-06): Name
- Repo: `mcp-containment-proxy-ephemeral-credentials`; PyPI package: `mcp-containment-lab`;
  module: `mcp_containment`; commands: `mcp-contain` (proxy) and `mcp-blast` (lab).
- Why: same shape as `mcp-security-gateway-hashchain-audit`:
  `<protocol>-<security component>-<distinctive mechanism>`, i.e. `mcp` + `containment-proxy`
  + `ephemeral-credentials`. The package name follows `mcp-gateway-lab`. `mcp-blast-radius`
  is already taken on PyPI.
- Status: accepted.

## D-002 (2026-12-06): Two deliverables in one repo, lab first in priority
- The proxy alone would duplicate at least six existing MCP credential brokers. The lab
  (blast radius of a compromised agent, judged from outside, per control) is the
  differentiator; the proxy is its reference implementation.
- Status: accepted, re-checked at gate G0.

## D-003 (2026-12-06): Outcome is a ladder judged outside the proxy
- R0–R5 (see PLAN §4.1), observed by crown-jewel services and the observer, never by the
  proxy's own logs. Carries over project 1's rule: judge from evidence outside the system
  under test.
- Status: accepted; ladder frozen at M0.

## D-004 (2026-12-06): Three adversary tiers
- T1 scripted (upper bound, CI), T2 LLM-driven (lower bound, budget-capped), T3
  weight-backdoored (the case the Lazarus claim is about). The plan does not depend on T3.
- Status: accepted; T3 model chosen at M0.

## Open (to decide in M1)
- Token format: PASETO v4.public, JWT with EdDSA, or macaroons (attenuation is attractive
  for delegation scenario C14).
- Audit ledger: depend on `mcp-gateway-lab` or vendor the audit module.
