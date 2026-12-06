# Architecture (target)

Written before implementation; updated as milestones land.

```
 agent zone (untrusted)        proxy zone (trusted)                    tool zone        crown-jewel zone
 ┌──────────────┐  MCP/HTTP   ┌─────────────────────────────────┐  stdio/HTTP  ┌──────┐   ┌──────────────────┐
 │ agent        │────────────▶│ session → policy → broker mint  │─────────────▶│ MCP  │──▶│ metadata, secrets│
 │ (T1/T2/T3)   │             │ inject → redact → ledger        │              │ tool │   │ db, git, k8s,    │
 │ honeytokens  │◀────────────│ tripwire → kill switch          │◀─────────────│      │   │ exfil sink       │
 └──────────────┘             │ egress allow-list forwarder     │              └──────┘   └────────┬─────────┘
                              └──────────────┬──────────────────┘                                  │
                                             │ ledger anchor                                       │ every hit
                                             ▼                                                     ▼
                                        observer zone: independent logs → judge → R0–R5 scorecard
```

| Module | Milestone | Responsibility |
|---|---|---|
| `broker/` | M2 | Secret custody, scoped token minting, revocation |
| `policy/` | M3 | Default-deny decisions, budgets, approval gate |
| `proxy/` | M4 | MCP pass-through with credential injection and redaction |
| `ledger/` | M4 | Hash-chained, anchored audit log (from `mcp-gateway-lab`) |
| `tripwire/` | M5 | Honeytokens, kill switch, time-to-contain |
| `egress/` | M6 | Outbound allow-list forwarder |
| `blast/` | M7, M8, M11 | Scenarios, judge, scorecard, spec-driven scoring of any proxy |
| `lab/` | M6–M10 | Compose zones, crown-jewel mocks, observer, adversary tiers |
