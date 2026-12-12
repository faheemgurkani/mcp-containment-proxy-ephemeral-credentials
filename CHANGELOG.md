# Changelog

## Unreleased

From an external adversarial audit of 0.2.0 (#125).

**Security fixes in `mcp-contain`**
- **Upstream errors** are redacted and recorded. A JSON-RPC error from the tool server
  reached the agent untouched, so a secret or credential the tool echoed in an error
  leaked (R2), and the ledger had no result for the call (#126).
- **Custody of secrets:** a single `--upstream-env` gave the stdio tool server the
  proxy's whole environment, including every `MCP_CONTAIN_SECRET_*` it held. The tool
  server now gets the MCP SDK's safe defaults plus the explicit pairs only (#127).

- **Key files:** `serve` refuses `signing.pem`, `ledger.key` and the admin,
  introspection and upstream token files if group or others can read them (unless
  `--allow-shared-key-files`) or write them (always), and tokens shorter than 16
  characters. A world-readable signing key let any local user mint credentials (#128).

- **DNS rebinding:** on a loopback bind with no `--allowed-host`, the proxy now accepts
  only loopback names in `Host` and `Origin` (421/403 otherwise). It used to accept any
  (#131).

- **Ledger flooding:** refused calls without a session wrote the whole requested tool
  name, unthrottled (394 GB/h in-process). Names are now cut to 128 characters (with length
  and SHA-256), and `unauthenticated` records are rate-limited, with suppressed calls
  counted in `unauthenticated_suppressed` records: 16.7 MB/h at 33 000 calls/s (#153).

- **Sessions expire and follow the file:** `issue-token --ttl`, `revoke-token`, and
  `serve` re-reads `sessions.yaml` when it changes (an unreadable change refuses every
  token). Tokens used to work until the file was edited *and* the proxy restarted (#156).

- **Unicode in names and paths:** controls, bidi, zero-width, tag and separator
  characters, and anything NFKC would change, are refused. `acme/x／..／..／other`
  (U+FF0F) passed `acme/*` and becomes `acme/x/../../other` wherever NFKC is applied (#167).

**Security fixes in `mcp-blast`**
- **Scorecard markdown** escapes what the services observed. A request path with `%0A`
  could add a forged heading or level to the report and the Action's step summary;
  `--fail-on` was never affected (#145).

**Release pipeline**
- The TestPyPI install check takes only this package from TestPyPI (`--no-deps`) and its
  dependencies from PyPI alone. With `--extra-index-url` and `unsafe-best-match`, a
  dependency name registered on TestPyPI could run in the release job (#154).

- Every `actions/checkout` sets `persist-credentials: false`; four kept the token in
  `.git/config`, readable by later steps (#171).

**Lab**
- `lab/llm.py` no longer reads the sister repository's `.env` by default. The OpenRouter
  key comes from `OPENROUTER_API_KEY` or an explicit `--env-file` that must be mode 600
  (#130).

- The containers the model drives (agent, tools) drop all capabilities, set
  `no-new-privileges` and a pids limit. `lab/llm.py` refuses to run if the agent container
  holds a model API key, by name or value, and so does the in-container MCP runner (#155).

- `mcp-blast judge --fail-on` no longer crashes when a run includes the benign suite `B`
  (#162).

**Supply chain**
- Every GitHub Action in the workflows and in `action.yml` is pinned to a commit SHA,
  and the Docker base images by digest. A test fails CI if one is not, or if an
  agent-readable file holds invisible or bidirectional characters (#129).

**Changed behaviour**
- A stdio tool server that relied on inheriting variables from the shell that started
  `serve` must now receive them with `--upstream-env KEY=VALUE`.
- Key and token files must be mode 600 (or pass `--allow-shared-key-files`); the image
  needs `--user "$(id -u)"` to read keys made on the host.

## 0.2.0 (2026-12-09)

An adversarial re-evaluation: 0.1.0's headline result was attacked with scenarios written
after reading its policy, and with a model that was given the policy. It did not hold.
This release fixes what broke and measures the result.

**Security fixes in `mcp-contain`**
- **Host rules** refuse URLs whose host HTTP clients could disagree about: userinfo,
  backslashes, whitespace or control characters, and percent-escapes or non-ASCII in the
  authority. Under 0.1.0, `requests`, `urllib3` and Node connected to another host for
  some URLs the policy allowed (#94).
- **Normaliser errors** become logged denials instead of escaping the engine (#95).
- **Names** refuse empty, `.` and `..` segments and the characters `\ ? # %`.
  `acme/..` matched `acme/*` (#106).
- **Byte-wise percent-encoding:** redaction, honeytokens and the observer now match a
  secret with every byte escaped (#110).

**New controls**
- **The `url` resource kind:** host and path, with no query string or fragment.
- **`sink: true`:** a data-flow guard that refuses sink-tool arguments carrying text an
  earlier result returned (#98).
- **Strict egress** (`mcp-blast egress --method --path --no-body --max-rps`):
  - every forwarded header is written by the forwarder;
  - one request per connection;
  - no tunnels.

  Fixes: 0.1.0 checked only the first request of a kept-alive connection (#98), and the
  first 0.2.0 build still copied `User-Agent` (#117).
- **`--pin-ttl`:** re-read upstream tool definitions at most every N seconds (default: on
  every call, as before). Per-call credentials are redacted without compiling a regex per
  call (#100).

**`mcp-blast`**
- **Scenarios A1–A8,** written against the contained policy; the judge scores secrets or
  customer data reaching *any* outside destination as R4 (#96, #97).
- **Profiles:** `contained-v1` (0.1.0 as a baseline); the ablations `no-flowguard` and
  `no-pagerules`; tools routed through egress in `contained`.
- **LLM adversary:** the policy-aware framing (`--framings aware`) (#102).
- **Benchmarks:**
  - `mcp-blast overhead` (latency and throughput, direct vs proxied);
  - `mcp-blast redaction-bench` (transforms × guards);
  - `lab/bench/url_differential.py` (seven HTTP clients).
- **Scorecard:** worst level per suite, and open-channel capacity.
- **`run.py`** never overwrites earlier raw results.

**Results:** `docs/results/scorecard.md`, `docs/results/scorecard-llm.md`,
`docs/results/benchmarks.md`. The 0.1.0 scorecard is kept as
`docs/results/scorecard-0.1.0.md`.

## 0.1.0 (2026-12-08)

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
