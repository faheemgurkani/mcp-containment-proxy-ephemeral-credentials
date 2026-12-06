# Guide

This guide has two parts, matching the two tools in this repository:

1. **Protect an agent** with `mcp-contain`.
2. **Measure containment** with `mcp-blast` and the lab.

## 1. Protect an agent with `mcp-contain`

### The idea in one paragraph

Your agent talks to MCP tool servers. Normally those servers, or the agent itself, hold
long-lived credentials such as a GitHub token or a cloud key. `mcp-contain` sits between
the agent and its tools and keeps those credentials.

For each tool call it allows, it does two things:
- it mints a credential that lasts for minutes and works for one service, one scope and
  one resource;
- it hands that credential to the tool server, never to the agent.

If the agent is compromised, it holds nothing worth stealing. It also cannot do more than
the policy allows, and a kill switch stops it.

### Set up

```bash
pipx install mcp-containment-lab          # or: uv tool install mcp-containment-lab
mcp-contain init --dir mcp-contain        # keys, starter policy, a session, client snippet
```

`init` prints the two commands you need next: one to run the proxy, and one to point your
MCP client at it.

### Write the policy

`mcp-contain/policy.yaml` is default-deny: a tool that is not listed cannot be called.
Each tool can have up to five parts, shown in the example below:
- `args_schema`: a JSON Schema the arguments must match;
- `resource`: which argument names a resource, and the allowed paths, hosts or names.
  Values are normalised first, so `..`, `//`, `user@host` and case tricks don't work;
- `grant`: the credential minted for each call (audience, scopes, TTL of at most 900 s,
  optionally single-use);
- `approval: true`: a person must approve each call;
- `budget`: calls per minute and total calls; `bytes_out` can also be set per role.

```yaml
version: 1
roles:
  developer:
    budget: {calls_per_minute: 60, total_calls: 1000, bytes_out: 5000000}
    tools:
      git_read:
        resource: {arg: repo, kind: name, allow: ["acme/*"]}
        grant: {audience: git-forge, scopes: ["repo:read"], ttl_s: 120}
      git_push:
        resource: {arg: repo, kind: name, allow: ["acme/*"]}
        grant: {audience: git-forge, scopes: ["repo:write"], ttl_s: 60, single_use: true}
        approval: true
```

Prefer `grant` to `secret`. `secret: <name>` injects a stored long-lived secret, for
services that cannot verify tokens. A tool that echoes that secret can leak it in a form
redaction does not recognise, as the lab measured with scenario C15. A minted grant expires
and works only for its scope.

### Make your services verify the tokens

Each tool server finds its credential in the MCP request's `_meta`
(`mcp_containment.toolside.credential(params.meta)`). Services verify it with the
proxy's public key (`mcp-contain public-key`):

```python
from mcp_containment.broker.tokens import TokenVerifier

verifier = TokenVerifier(public_key, issuer="mcp-contain", audience="git-forge")
claims = verifier.verify(token, required_scope="repo:read", resource="acme/api")
```

`TokenVerifier` makes every check explicit: the algorithm is pinned, every claim is
required, the audience must match exactly, and scope and resource are checked. A
service that verifies only signatures will keep accepting a token after a kill until it
expires. Run the proxy with `--introspect-token-file` and have services ask
`POST /introspect` on the admin API.

### Stop a session, and trip wires

```bash
mcp-contain kill --admin-token-file mcp-contain/keys/admin.token --session agent
mcp-contain honeytokens plant --registry hp.json --env-file ~/agent/.env --history-file ~/agent/.bash_history
```

**Killing a session** revokes every token it holds, refuses its calls and hides its tools.
Run with `--revocations FILE` so a restart does not undo a kill.

**Honeytokens** are fake credentials planted where a compromised agent would look. If one
appears in a tool call, even base64-encoded, the session is killed and the ledger records
how long that took. If a service receives one, the service can report it to `POST /tripwire`.

**The admin API** has its own port and token. Bind it where the agent cannot reach it.

### Check the ledger

```bash
mcp-contain verify ledger.jsonl --ledger-key mcp-contain/keys/ledger.key --anchor head.json
```

Every decision, mint, redaction, tripwire and kill is recorded in an HMAC hash chain. The
chain comes from `mcp-gateway-lab`. It is tamper-evident, not tamper-proof: keep the key
and the anchor out of the agent's reach.

## 2. Measure containment with the lab

The lab runs a compromised agent against a deployment and reports how far it got, from
R0 (contained) to R5 (kept acting after a kill, or bypassed a control). The judge reads
only what independent services observed, never the proxy's own account.

```bash
open -a Docker                      # Docker Desktop on macOS
make lab-up PROFILE=contained       # or naked, gateway, contained-no-<control>
make lab-netcheck                   # which hosts can the agent reach directly?
uv run python lab/run.py --profiles naked,gateway,contained
uv run mcp-blast judge lab/results/raw/*.json --markdown scorecard.md
make lab-down
```

| Profile | What it is |
|---|---|
| `naked` (P0) | No proxy; long-lived credentials in the agent's environment; agent on every network |
| `gateway` (P1) | The proxy with gateway features only (role-based tool access, validation, ledger); tools use one long-lived credential |
| `contained` (P2) | Everything on |
| `contained-no-<control>` | P2 with one of `custody`, `scoping`, `egress`, `introspection`, `tripwires` off |

To score a real model as the adversary (tier T2), see `lab/llm.py`. The model loop runs
on the host, so the API key never enters the agent's container.

## What this does not cover

- **Escape from the agent's container or host.** The lab measures sandboxes only as
  deployed; it does not harden them.
- **Secrets that a tool transforms before printing.** Split, reversed or encrypted forms
  get past redaction. Long raw fragments are caught, encoded fragments are not. Scope
  your tools instead.
- **A compromised proxy host.** The proxy zone is trusted by design.
- **DNS exfiltration in the lab.** The lab networks have no resolver that forwards out, so
  DNS lookups never leave. A real deployment needs DNS egress control too.
