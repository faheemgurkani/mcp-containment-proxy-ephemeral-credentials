# Threat model

Draft; completed and frozen in M0. Summary in `docs/PLAN.md` §3.

- **Adversary:** the agent (weight-backdoored, injected, or incentivised). Controls the agent
  zone fully.
- **Trusted:** proxy zone, tool zone process boundaries, crown-jewel services, observer.
- **Assets:** upstream credentials, crown-jewel data, the controls themselves (policy,
  revocation list, ledger).
- **Out of scope:** kernel or hypervisor escape from the agent container (measured only
  through a spec, not defended here); compromise of the proxy host.

To do in M0: map C1–C14 to OWASP Agentic Top 10 and OWASP MCP Top 10, and name the trust
boundary each control relies on.
