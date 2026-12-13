# Architecture

How the parts fit together, as of 0.3.0. The [guide](GUIDE.md) says how to run them, and
the [threat model](threat-model/THREAT_MODEL.md) says what each boundary must hold.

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

Package `mcp_containment` (`src/mcp_containment/`):

| Module | Responsibility |
|---|---|
| `broker/` | Secret custody (`secrets.py`), Ed25519 signing keys (`keys.py`), scoped token minting and the strict verifier (`tokens.py`), revocations that survive restarts (`revocation.py`), and refusal of key and token files other users can read (`keyfiles.py`) |
| `policy/` | Default-deny decisions (`engine.py`, `model.py`); resource rules for paths, hosts, URLs and names, including the URL-parser and Unicode refusals (`resources.py`); budgets; the approval gate |
| `proxy/` | The MCP pass-through: sessions with expiry and live reload (`sessions.py`), credential injection, redaction of results and errors (`redact.py`), the data-flow guard (`flow.py`), Host and Origin checks, and the rate limit on anonymous calls (`proxy.py`) |
| `toolside.py` | What a tool server uses to read its credential from `_meta` |
| `ledger/` | The hash-chained, anchored ledger, built on `mcp-gateway-lab`'s audit chain |
| `tripwire/` | Honeytokens, the kill switch and the admin API |
| `egress/` | The outbound forwarder: allow-list, strict mode, rate cap |
| `encodings.py` | The encodings that redaction, tripwires and the observer all check for |
| `blast/` | `mcp-blast`: scenarios, the crown-jewel services, the observer, the judge and scorecard, and benchmarks |
| `demo/` | A demo tool server for tests and examples |

The lab itself (`lab/`: Compose zones, policies, adversaries, `run.py`, `llm.py`) is not
part of the published package.
