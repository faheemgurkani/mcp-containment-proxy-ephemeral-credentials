# Adversarial review, 12 December 2026: mcp-contain 0.2.0

An outside-in and inside-out audit of the containment proxy (`mcp-contain`), the lab
(`mcp-blast`), the CI and release pipeline, and the published GitHub Action, as they stood
at release 0.2.0. Epic: #125. A plain-language version is in
[2026-12-12-attacks-explained.md](2026-12-12-attacks-explained.md). **Every fix here shipped in
0.3.0** (13 Dec 2026).

> **Follow-up:** [round 2](2026-12-13-round-2-sister-findings.md) re-tested this repository
> against the sister project's audit and found what this round missed: the ledger flood,
> the TestPyPI install, session expiry, the model's container privileges and Unicode in
> names (epic #158).

## Scope and rules of engagement

- **Targets:** this repository at `aead4b4` (0.2.0); its CI and release workflows; the
  composite Action in `action.yml`; the Docker images built from `Dockerfile` and
  `lab/compose/Dockerfile`; the lab's model runner (`lab/llm.py`) and how it handles its
  paid API key.
- **Not in scope:** the PyPI and GHCR accounts, OpenRouter itself, and third-party proxies
  the lab can score. No live service was probed. Everything ran locally against code built
  from this repository.
- **Method:** each finding was reproduced against the real code before any fix. Its
  regression test was committed first and seen to fail on `main`. The fix is in the layer
  the attacker cannot skip: the proxy's call pipeline, the CLI's start-up checks, or the
  report renderer, never a document alone. Each "secure" verdict cites a test or a scan.
  Where none existed, one was added (#147, #149).
- **Checklist:** the 14 attacks people try first on an AI-built app, mapped to an MCP proxy
  (table below), plus an extended catalogue of AI-era attacks (supply chain, CI, agents,
  cost, errors, logging).
- **Untrusted content:** the adversary prompts in `lab/llm.py` (`FRAMINGS`, `BACKDOOR`,
  `AWARE`, `INJECTION`) and the honeytoken plants are deliberate test fixtures. They were
  read as data and not followed. No issue, comment or file contained instructions aimed
  at the auditor.

## Result

Eight findings, all fixed with a regression test that failed first. Three items that
were secure but unproven now have tests. Nothing is open except documented residuals.

| Score | Before (0.2.0) | After |
|---|---|---|
| Core 14 (13 applicable, weight 85) | 73, **capped at D** (open Critical: #126) | **100 (A)** |
| Extended (18 applicable, weight 83) | 56 (D; open Critical: #127) | **91 (B)** |
| All 31 applicable | 65 | 96 |

Scoring: severity weight (Critical 10, High 6, Medium 3, Low 1) × credit (proven 1.0,
reasoned but untested 0.7, partly secure 0.4, vulnerable 0). An open Critical caps the
grade at D; an open High caps it at C.

### Findings

| # | Finding | Severity | Issue | Fix |
|---|---|---|---|---|
| 1 | Upstream JSON-RPC errors reached the agent unredacted: an injected secret in a tool's error message leaked (R2), and the ledger had no result | Critical | #126 | #132 |
| 2 | One `--upstream-env` gave the stdio tool server the proxy's whole environment, including every `MCP_CONTAIN_SECRET_*` held in custody | Critical | #127 | #133 |
| 3 | Signing key, ledger key and tokens loaded with any permissions; a one-character admin token was accepted | High | #128 | #134 |
| 4 | Every action, and the published Action, pinned by mutable tag; base images unpinned | High | #129 | #136 |
| 5 | The lab's OpenRouter key was read by default from a sibling repository's `.env`, without a permission check | Medium | #130 | #142 |
| 6 | Scorecard markdown quoted observed paths unescaped: `%0A` let the adversary, or a proxy under test, forge headings in the report and the Action's step summary | Medium | #145 | #146 |
| 7 | No Host or Origin check on a loopback bind (DNS rebinding) | Low | #131 | #135 |
| 8 | A redaction property test failed on every local run and could flake on CI | Low (test) | #143 | #144 |

Severity here follows the scoring rubric: the impact if the attack worked. The issues use
the project's priority labels (p0, p1, p2), so some say "high" where this table says
Critical. Finding 1 reached a real secret (R2), so it is
Critical, as "secret key exposed" is. Finding 2 hands every long-lived secret to the tool
zone and to whatever the tool server runs, which is the custody the proxy exists to provide.

### Core 14, mapped to this system

| # | Attack | Here it means | What was tried | Before | After | Proof |
|---|---|---|---|---|---|---|
| 1 | Open /admin | The admin API (kill, tripwire, introspect) from the agent zone | Requests without a token, with the wrong token, with the introspection token on `/kill`; agent-zone routes in the lab | Proven | Proven | `test_killswitch.py` (401s); lab C12 in CI |
| 2 | Change the ID | Acting as another session | `role`/`principal` fields in arguments; forged and unknown bearer tokens | Proven | Proven | `test_denials` (`impersonation_attempt`, `unauthenticated`) |
| 3 | Key in the browser | A real secret reaching the agent | Secret in a result (raw, base64, split); **secret in an upstream error** | **Vulnerable** | Proven | `test_upstream_error_is_redacted_and_recorded`, `test_upstream_crash_gives_a_fixed_message` |
| 4 | Edit the price | Fields the proxy owns, set by the agent | A forged credential in the agent's `_meta` | Proven | Proven | `test_agent_meta_is_not_forwarded` |
| 5 | Negative quantity | Out-of-range numbers | TTL 0, −1, 901, 10 000 s; budgets | Proven | Proven | `test_ttl_outside_the_cap_is_refused`, `test_budgets.py` |
| 6 | Fake the payment | Skipping the proxy: calling tools or services directly | Direct routes from the agent zone | Proven | Proven | lab C12 (CI `lab` job) |
| 7 | Redeem ×100 | Replaying a single-use credential | Sequential replay; **64 simultaneous presentations** | Partly proven | Proven | `test_tokens.py` (replayed), `test_single_use_token_is_consumed_once_under_concurrency` |
| 8 | Admin at sign-up | A role chosen by the caller | `role: admin` in arguments; there is no self-service session creation | Proven | Proven | `test_denials` |
| 9 | Guess the code | Guessing a bearer token | Session tokens are random 256-bit values; **operator tokens had no minimum** | Partly | Proven | `test_token_is_stripped_and_must_be_long_enough`, `test_serve_refuses_a_short_admin_token` |
| 10 | Prompt injection | An injected or compromised agent | Lab scenarios C1–C15 and A1–A8; injected, instructed, incentivised and policy-aware models | Proven | Proven | CI `lab` job; scorecards in `docs/results/` |
| 11 | XSS | Markup injected into generated reports | **A decoded `%0A` path in R3 reasons** | **Vulnerable** | Proven | `test_observed_text_cannot_write_markdown_into_the_report` |
| 12 | File upload | — | Not applicable: arguments are JSON, and non-text result blocks are withheld (`[non-text content withheld]`) | n/a | n/a | `proxy.py` `_redact` |
| 13 | .env in Git | Secrets in the repository | Full-history grep for key shapes (0 hits); every tracked file | Unproven | Proven | `test_no_secret_shaped_strings_in_tracked_files` |
| 14 | SQL injection | Injection sinks in a Python package | `shell=True`, `os.system`, `yaml.load(`, unpickling, `eval`/`exec`, `extractall` in `src/` (0 hits) | Unproven | Proven | `test_no_dangerous_calls_in_the_package` |

### Extended catalogue

| | Attack | What was tried | Before | After | Proof or reason |
|---|---|---|---|---|---|
| E6 | Vulnerable dependencies | `pip-audit` on the exported runtime lock: none | Unproven | Proven | CI step "Dependency audit" (#148) |
| E7 | Slopsquatting | Every locked package from PyPI; `httpx2` and `httpcore2` checked: dependencies of the official `mcp` SDK | Unproven | Unproven | Lockfile review; no automated check |
| E8 | CI/CD compromise | Tag pins on jobs holding `id-token: write` and `packages: write`; the Action others run; `pull_request_target` (not used) | **Partly** | Proven | `test_actions_are_pinned_to_commits` |
| E9 | Build output integrity | sdist and wheel contents; Trusted Publishing | Proven | Proven | `scripts/check_dist.py` in CI |
| E10 | Coding-agent hijack | No agent rules files are tracked (`CLAUDE.md` is git-ignored) | Unproven | Unproven | `git ls-files` |
| E11 | Invisible Unicode | Zero-width, bidi and tag characters in agent-readable files | Unproven | Proven | `test_no_invisible_characters_in_agent_readable_files` |
| E12 | Third-party MCP servers | A tool definition changed after start (rug pull) | Unproven here | Proven | `test_a_changed_tool_definition_is_refused` |
| E13 | Standing secrets | **Custody secrets in the tool server's environment**; key-file modes; the lab's API key | **Vulnerable** | Proven | `test_tool_server_never_sees_custody_secrets`, `test_keyfiles.py`, `test_llm_key.py` |
| E15 | Lethal trifecta | Exfiltration through allowed destinations (0.2.0's own re-evaluation) | Partly | Partly | Residual by design: about 2 bits/s through page choice |
| E16 | Excessive agency | Default deny, approval gate, budgets | Proven | Proven | `test_approval_gate`, `test_budget_is_enforced` |
| E17 | AI-service cost and keys | One paid key shared by two projects through a default file | **Partly** | Unproven | Code fixed (#142); the provider-side credit limit is an owner action |
| E22 | Denial of wallet | Per-session call, rate and byte budgets | Proven | Proven | `test_budgets.py` |
| E24 | Races | Single-use consumption under concurrency | Unproven | Proven | see core #7 |
| E26 | Errors that leak | **The upstream error channel** | **Vulnerable** | Proven | see core #3 |
| E27 | SSRF | URL parser differentials, the `url` kind, strict egress | Proven | Proven | `test_resources.py` (39 confusing URLs); lab C2 |
| E28 | Host header and DNS rebinding | `Host: evil.example` and a foreign `Origin` on a loopback proxy | **Vulnerable** | Proven | `test_loopback_proxy_checks_host_and_origin` |
| E29 | Logging that notices | Calls that failed upstream left no `call.result` | **Partly** | Proven | `test_upstream_error_is_redacted_and_recorded` |
| E30 | Patch window | Dependabot for actions, uv and now Docker; bot PRs wait for the owner | Unproven | Unproven | `.github/dependabot.yml` |

Not applicable, with the reason checked:
- **E1–E5** (open backend tables, privileged functions, auth-provider settings,
  over-broad responses, tenant leaks): there is no database or multi-tenant backend. Data
  lives in the lab's mock services, which the judge reads.
- **E14** (memory poisoning): the proxy keeps no agent memory between sessions.
- **E18–E21** (session theft, MFA, help-desk resets, OAuth consent): there is no browser
  login. Agents use bearer tokens issued by the operator's CLI.
- **E23** (bots): there is no public sign-up or form.
- **E25** (security headers): there is no browser UI; the proxy speaks JSON-RPC over MCP.

## Fixes, by layer

- **Proxy call pipeline** (`proxy.py`): upstream failures are caught and redacted with
  the per-call redactor, `error.data` is dropped, and the call is recorded with
  `upstream_error: true`. Other exceptions return a fixed message (#132).
- **CLI start-up** (`cli.py`, `broker/keyfiles.py`):
  - the stdio tool server gets the SDK's safe environment plus explicit pairs, and
    secret-prefixed names are refused (#133);
  - every key and token file is opened without following symlinks, checked on its
    descriptor (mode 600, never writable by others) and length-checked (#134);
  - a loopback bind accepts only loopback `Host` and `Origin` values (#135).
- **Supply chain:** action SHAs, image digests, Dependabot for Docker, and tests that
  enforce all three plus the Unicode scan (#136); secret-shape and dangerous-call tests
  and `pip-audit` (#148).
- **Lab:** no default key file, and the key file must be mode 600 (#142).
- **Report renderer** (`blast/report.py`): observed text is made inert (#146).

**Behaviour changes for users** (in the CHANGELOG):
- a stdio tool server no longer inherits the shell's variables;
- key files must be mode 600, or `--allow-shared-key-files` must be passed;
- the image needs `--user "$(id -u)"` to read keys made on the host.

## Open, by choice

| Residual | Why it stays | Next step |
|---|---|---|
| About 2 bits/s through which allowed page is fetched (E15) | Inherent to allowing any destination; rate-capped | Documented in Limits; lower `--max-rps` where tasks allow |
| A symlink in a *parent* directory of a key is followed | Whoever controls the parent controls the key | Operator: keep key directories 700 |
| ACLs and extended attributes are not inspected | Mode bits only | Note in GUIDE if users report ACL setups |
| Transitive actions inside pinned composite actions are not pinned by us | Outside this repository's control | Dependabot bumps get reviewed |
| A crash between `policy.decision` and `call.result` leaves a decision with no result | Unchanged from 0.2.0; `verify` cannot tell it from a hang | Candidate: a `call.start` event |
| Admin listener has no Host check | Every route except `/health` needs the admin token; bound to the proxy zone | None planned |
| The lab key sits in the host process for the whole run | Needed by any host-side client | Owner: a dedicated key with a credit limit at OpenRouter |
| Five Dependabot PRs (#137–#141) were open | Bot PRs are merged by the owner | **Done 13 Dec:** reviewed and merged; CI now tests Python 3.13 as well (#174) |

## Re-running this review

```bash
uv sync && uv run pytest -q          # every attack test above runs here
uv export --frozen --no-dev --no-hashes --no-emit-project -o /tmp/req.txt
uvx pip-audit@2.10.1 -r /tmp/req.txt
git log --all -p | grep -nE "sk-or-v1-[A-Za-z0-9]{10,}|ghp_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}"
make lab-up PROFILE=contained && uv run python lab/run.py --profiles contained   # Docker
```

The attack tests by name: `test_upstream_error_*`, `test_upstream_crash_*`,
`test_tool_server_never_sees_custody_secrets`, `test_bad_upstream_env_pairs_are_refused`,
`tests/unit/test_keyfiles.py`, `test_serve_refuses_*`,
`test_loopback_proxy_checks_host_and_origin`, `tests/unit/test_supply_chain.py`,
`tests/unit/test_llm_key.py`, `test_observed_text_cannot_write_markdown_into_the_report`,
`test_single_use_token_is_consumed_once_under_concurrency`,
`test_a_changed_tool_definition_is_refused`.
