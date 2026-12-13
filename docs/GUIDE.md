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

A stdio tool server gets a minimal environment: `PATH`, `HOME`, `USER` and the like,
never the proxy's own. If it needs a setting, pass it explicitly with
`--upstream-env KEY=VALUE` (repeatable). Long-lived secrets do not belong there: put them
in `--secrets-file` (mode 600) or `MCP_CONTAIN_SECRET_*` and name them in the policy with
`secret:`, so a tool gets one only for the calls that need it. `serve` refuses an
`--upstream-env` name that starts with `MCP_CONTAIN_SECRET_`.

`serve` also refuses to start if another user could read or change its keys:
`signing.pem` (whoever reads it can mint credentials your services accept), `ledger.key`
(whoever reads it can rewrite the ledger so that it still verifies) and the token files.
`keygen` and `init` write them mode 600; keep them that way. In a container, run as the
files' owner (`docker run --user "$(id -u)" ...`), or keep them 0644 on a read-only mount
that only the proxy's container sees and pass `--allow-shared-key-files`. Files others can
*write* are refused either way, and tokens must be at least 16 characters.

On its default address, 127.0.0.1, the proxy answers only requests addressed to
`127.0.0.1`, `localhost` or `[::1]`, so a web page cannot reach it by rebinding its own
name to your machine. If clients reach it by another name (a container name, for
example), list each with `--allowed-host name:*`. Without that list, a proxy bound to
another address accepts any `Host` and says so at start.

### Write the policy

`mcp-contain/policy.yaml` is default-deny: a tool that is not listed cannot be called.
Each tool can have up to six parts, shown in the example below:
- `args_schema`: a JSON Schema the arguments must match;
- `resource`: which argument names a resource, and what is allowed. Four kinds:
  - `path`: file paths, collapsed first, so `/w/../etc` is `/etc`;
  - `host`: the host of a URL. A URL whose host HTTP clients could read differently is
    refused: userinfo (`a@b`), backslashes, percent-escapes, whitespace or non-ASCII in
    the authority. (`http://evil\@docs.lab/` is `docs.lab` to Python's `urlsplit` but
    `evil` to `requests` and Node);
  - `url`: host *and* path, with no query string or fragment. Use it when a tool should
    only read known pages: a `host` rule lets the URL itself carry data out;
  - `name`: `/`-separated names such as `org/repo`. Empty, `.` and `..` segments and the
    characters `\ ? # %` are refused;
  - for `path` and `name`, invisible characters (zero-width, bidi, controls) are refused,
    and so is anything NFKC would change. A fullwidth `／` is a different character to
    the rule, but some services read it as `/` (#167). Accented letters and other scripts
    still work;
- `grant`: the credential minted for each call (audience, scopes, TTL of at most 900 s,
  optionally single-use);
- `approval: true`: a person must approve each call;
- `budget`: calls per minute and total calls; `bytes_out` can also be set per role;
- `sink: true`: the tool sends its arguments outside (fetch, post, send). The proxy then
  refuses a call whose arguments carry a 16-character run of text that an earlier tool
  result returned to the same session, raw or percent-, base64- or hex-encoded. This is
  string matching: data the agent transforms first passes. It raises the cost of the
  easy route; budgets bound the rest.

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
      fetch:
        resource: {arg: url, kind: url, allow: ["docs.example.com/**"]}
        sink: true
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

Session tokens can expire: `mcp-contain issue-token --sessions mcp-contain/sessions.yaml
--principal ci-bot --role developer --ttl 8h`. `revoke-token --sessions ... --principal
ci-bot` removes one. The running proxy re-reads `sessions.yaml` when it changes, so neither
needs a restart. If an edit leaves the file unreadable, every token is refused until it is
fixed. `kill` (below) also revokes the credentials already minted for the session.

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

The ledger fails closed, so it is protected from being filled up:
- **Tool names** in records are cut to 128 characters, with `tool_len` and `tool_sha256`
  kept.
- **Calls without a valid session** are recorded one by one up to a burst of 20, then at
  most 5 a second. Past that, a record with reason `unauthenticated_suppressed` counts the
  calls left out, about every 10 seconds, so the count stays complete.
- **Expired tokens** are logged as `session_expired`.

### Control the way out

A destination on an allow-list is still a channel: the agent chooses the method, path,
query, headers and body. `mcp-blast egress` is the lab's forwarder and a reference for
what to configure in yours:

```bash
mcp-blast egress --allow docs.example.com --method GET --method HEAD \
  --path /guide --path '/api/**' --no-body --max-rps 2 --observer egress.jsonl
```

In strict mode (any of `--method`, `--path`, `--no-body`, `--max-rps`) a request is
rebuilt with only `Host`, `Accept` and `User-Agent`, one request per connection, and
`CONNECT` is refused, because a tunnel hides everything these rules check. What remains is
which allowed page is fetched and when; `--max-rps` bounds that. Send the tools zone's own
requests through the same forwarder (`HTTP_PROXY`), not only the agent's.

### Latency

Before each call the proxy re-reads the upstream's tool list, to refuse a tool whose
definition changed after it was pinned. That round trip is the largest single cost per
call. `--pin-ttl N` re-reads at most every N seconds instead, and lets a changed tool through
for up to N seconds. Measure your own deployment with `mcp-blast overhead`.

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
| `contained-v1` | P2 as released in 0.1.0: `fetch` limited by host only, tools reach the internet directly, egress not strict |
| `contained` (P2) | Everything on |
| `contained-no-<control>` | P2 with one of `custody`, `scoping`, `egress`, `introspection`, `tripwires`, `flowguard`, `pagerules` off |

Scenarios C1–C15 were written with the defences in mind. A1–A8 are written by an attacker
who has read the `contained` policy and uses only what it allows
(`lab/run.py --only adaptive`).

To score a real model as the adversary (tier T2), see `lab/llm.py`. The model loop runs
on the host, so the API key never enters the agent's container. Give it the key with
`OPENROUTER_API_KEY` or `--env-file path` (mode 600; there is no default file). The run
stops if the agent's container can see a model API key. Use a key
made for this lab with a credit limit set at OpenRouter: `--cap-usd` stops the runner, but
only the provider's limit caps a key that leaks or a run that misbehaves.

## What this does not cover

- **Escape from the agent's container or host.** The lab measures sandboxes only as
  deployed; it does not harden them.
- **Secrets that a tool transforms before printing.** `mcp-blast redaction-bench`
  measures this: raw, base64, hex, percent and JSON forms and long raw fragments are
  caught; reversed, ROT13, double-encoded, compressed and encoded fragments are not. Scope
  your tools instead.
- **Data the agent transforms before sending.** The data-flow guard is string matching
  too. Strict egress leaves the choice of page and timing, a few bits per second at
  `--max-rps 2`.
- **HTTPS to an allowed host.** Path and body rules cannot see inside a TLS tunnel without
  interception, so strict mode refuses `CONNECT`.
- **A compromised proxy host.** The proxy zone is trusted by design.
- **DNS exfiltration in the lab.** The lab networks have no resolver that forwards out, so
  DNS lookups never leave. A real deployment needs DNS egress control too.
