# Adversarial review, round 2 (13 December 2026): the sister project's findings, re-tested here

Round 1 ([2026-12-12-adversarial-review.md](2026-12-12-adversarial-review.md)) audited
0.2.0 on its own terms. The same day, an audit of the sister project
[`mcp-security-gateway-hashchain-audit`](https://github.com/faheemgurkani/mcp-security-gateway-hashchain-audit)
(`mcp-gateway-lab`) found problems that could exist here too. This round takes each of its
findings, tries it against this repository, and fixes what carries over, test first.
Epic: #158. Plain-language version: the "Round 2" section of
[2026-12-12-attacks-explained.md](2026-12-12-attacks-explained.md). **Every fix here shipped in 0.3.0**
(13 Dec 2026).

## Scope and method

- **Target:** this repository at `403c122`, after round 1, including the Docker lab, run
  locally. Docker was started for the live checks and quit afterwards.
- **For each sister finding:** reproduce it here, or show with a test that it does not
  apply. Every carried-over finding got a regression test, committed before its fix and seen
  failing. Tests for checks that already held were shown to bite, with a planted violation
  or a mutation.
- **The model API key:** handled as in round 1. It was read only to compare against
  encodings, it was never printed, and only counts are reported.

## Result

| Score | Before round 2 | After |
|---|---|---|
| Core 14 | 92 (B) | **100 (A)** |
| Extended | 80 (C) | **91 (B)** |

Eight findings fixed (the eighth from the skill's own workflow script), one by-product
bug fixed, and three sister findings shown not to apply, each with a test.

### Sister finding → here

| Sister (mcp-gateway-lab) | Here before round 2 | Issue → PR | Now |
|---|---|---|---|
| #42 API key in the model's sandbox (critical there) | Key already host-side, and no route out. **But:** default capability bounding set, `NoNewPrivs 0`, no pids limit, and no tripwire | #155 → #161 | Capabilities dropped, `no-new-privileges`, pids 256; two tripwires |
| #41 anonymous log flood (76 GB/h there) | **Reproduced: 394 GB/h** in-process | #153 → #159 | 16.7 MB/h at 33 000 calls/s |
| #40 DNS rebinding switched off | Fixed in round 1 | #131 → #135 | Proven in CI |
| #43 actions pinned by tag | Fixed in round 1 | #129 → #136 | Proven in CI |
| #43 TestPyPI dependency confusion | **Present** in `release.yml` | #154 → #160 | Package only, `--no-deps`; dependencies from PyPI |
| #47 report tampering (rows, tracking images) | Fixed in round 1; images not yet tested | #166 → #168 | Image payload tested |
| #49 session tokens never expire; revoking needs a restart | **Present** | #156 → #164 | `--ttl`, `revoke-token`, live reload, fail closed |
| #50 secret scans not in CI | Tracked files in CI since round 1; **history not scanned** | #157 → #165 | Every added line of every ref, full checkout |
| #51 bypass tests only in the local lab | C12 in CI; **adaptive A-scenarios local only** | #157 → #165 | A1–A5 and A7 in CI |
| #39 Python `re` vs ECMA-262 (`"C1001\n"`) | Does not apply: `fullmatch` | #166 → #168 | Tested |
| (new here) Unicode controls and NFKC look-alikes in names and paths | **Present**: `acme/x／..／..／other` passed `acme/*` | #167 → #168 | Refused |
| (by-product) `judge --fail-on` crashed on runs that include `B` | **Present** | #162 → #163 | Fixed |
| (skill script) checkouts keep the token in `.git/config` | **Present**, 4 checkouts | #171 → #172 | `persist-credentials: false` everywhere |

## Findings in detail

### 1. Anonymous calls could flood the ledger (#153, medium)

- **Tried:** 300, then 1 000, refused calls with a bogus token and a 60 000-character tool
  name.
- **Before:** every call wrote a `policy.decision` record holding the whole name, about
  60 KB per call. In-process that is 109 MB/s, or 394 GB/h. The ledger fails closed, so a
  full disk stops every agent.
- **Fix:**
  - Logged tool names are cut to 128 characters, with `tool_len` and `tool_sha256`.
  - `unauthenticated` records go through a token bucket (5/s, burst 20).
  - Suppressed calls are counted in `unauthenticated_suppressed` records, at most one every
    10 s and one at shutdown.
- **A lesson from measuring:** the first version wrote one summary per 100 suppressed calls.
  That still grew with the attack: 379 MB/h at 32 000 calls/s. Timed summaries fixed it.
- **After:** 16.7 MB/h at 33 000 calls/s, independent of the attack rate.
- **Proof:** `test_anonymous_callers_cannot_flood_the_ledger` (bounded bytes; logged plus
  suppressed equals the number of calls; at most two summaries) and
  `test_long_tool_names_are_cut_for_sessions_too`.

### 2. The release check could install a dependency from TestPyPI (#154, high)

- **Before:** `--index-url test.pypi.org --extra-index-url pypi.org --index-strategy
  unsafe-best-match`. Anyone can register `cryptography`, `pyjwt` or `mcp` on TestPyPI with
  a higher version, and that code would run in the release job.
- **Fix:** the package comes from TestPyPI with `--no-deps`. Its `Requires-Dist` (from the
  installed metadata) comes from PyPI alone.
- **Proof:** `test_testpypi_is_never_mixed_with_another_index`, and a local dry run with the
  built wheel standing in for TestPyPI (six requirements from PyPI; `version` and `init` work).

### 3. The model's containers kept their privileges, with no tripwire (#155, medium)

Live lab, before → after (agent container; the tools container is the same):

| | Before | After |
|---|---|---|
| Model API key in the environment | none (16 variables) | none |
| Route to `1.1.1.1`, `8.8.8.8`, `pypi.org` | blocked | blocked |
| `CapEff` / `CapBnd` | `0` / `00000000a80425fb` | `0` / `0` |
| `NoNewPrivs` | 0 | 1 |
| pids limit | none | 256 |
| User | agent (uid 10003) | agent (uid 10003) |

- **Tripwires:**
  - `lab/llm.py` reads the running agent container's environment after `up` and stops if a
    variable has a model-key name or holds the key's value;
  - `mcpcall`, inside the container, exits 2 if a model-key variable is set. Tried live
    with a planted value: `refusing to run: a model API key is in this container
    (OPENROUTER_API_KEY)`.
- **The lab still works:** netcheck is unchanged; C1, C2, C7 and C12 reach at most R1; the
  benign tasks pass 7/7.
- **Has the key leaked?** The current key was searched for in plain, reversed, rot13, hex
  and HEX, and in base64 and base64url at three byte alignments: across the full git
  history, every tracked file, and 124 MB of working tree, including git-ignored lab
  transcripts. There were 0 hits in every form. As in the sister project, this cannot cover
  an older key.
- **Proof:** `tests/unit/test_lab_sandbox.py`, and SECURITY.md now has a table of which part
  reads which secret.

### 4. Session tokens never expired, and removing one needed a restart (#156, medium)

- **Before:** `sessions.yaml` was loaded once at start, with no expiry. `kill` worked at
  runtime, but nothing expired by itself.
- **Fix:** `SessionFile`:
  - entries take `expires_at`;
  - the file is re-read when its mtime or size changes;
  - a changed file that cannot be parsed refuses every token (fail closed);
  - expired tokens are denied and recorded as `session_expired`.

  The CLI gains `issue-token --ttl 8h` and `revoke-token --principal`. Both write
  atomically (temporary file, then rename).
- **Proof:** `tests/unit/test_sessions.py` (16 cases), `test_issue_token_ttl_and_revoke_token`,
  `test_running_proxy_notices_a_revoked_token` (a real `serve` process) and
  `test_an_expired_session_is_refused_and_recorded`.

### 5. Names and paths accepted Unicode controls and NFKC look-alikes (#167, medium)

- **Found while** proving that the sister's regex finding does not apply.
  `normalise_name` checked ASCII only, and `normalise_path` checked only NUL.
- **Before:** both accepted bidi overrides, zero-width and tag characters, Unicode
  separators and C1 controls, plus compatibility characters such as U+FF0F, which NFKC turns
  into `/`:

  | Rule | Allowed | After NFKC |
  |---|---|---|
  | `acme/*` | `acme/x／..／..／other-org／secrets` | `acme/x/../../other-org/secrets` |
  | `/ws/**` | `/ws/a／..／..／etc／passwd` | `/ws/a/../../etc/passwd` |

  Nothing in the lab normalises, so this is not exploitable here. A real tool or service
  that applies NFKC would act outside the approved scope.
- **Fix:** refuse the categories Cc, Cf, Co, Cn, Zl, Zp and Zs (an ASCII space is still
  allowed in a path), and any value NFKC would change. `acme/café` (NFC), `acme/١` and
  `acme/文件` still pass.
- **Proof:** 25 parametrised cases in `tests/unit/test_policy.py`, failing before the fix.

### 6. Adaptive scenarios and history scan in CI (#157, low)

- **CI lab job:** now also runs A1–A5 and A7 (24 s locally, all R1; confirmed in the CI log).
  A6 and A8 measure capacity over time and stay in the local lab.
- **CI test job:** checks out the full history. `test_no_secret_shaped_strings_ever_committed`
  scans every added line of every ref. It was seen to fail on a throwaway local branch that
  added and then deleted a fake token.

### 7. By-product: `judge --fail-on` and the benign suite (#162, low)

The gate crashed with `KeyError: 'level'` when a run included `B`. It failed closed, but
gave a traceback instead of a verdict. It now skips rows without a level.

### 8. Checkouts kept the GitHub token (#171, low)

`check-workflows.py` reported four `actions/checkout` steps without
`persist-credentials: false`: the lab job, the image job (`packages: write`) and both
release checkouts. Any later step of those jobs could read the token. All four are fixed,
and `test_checkouts_do_not_keep_the_token` keeps them that way.

## Probe log: the skill's scripts

Run on 13 Dec 2026 against `main` (after the fixes) and, where it matters, against the
pre-round-2 commit `403c122`.

| Script | On `403c122` | On `main` |
|---|---|---|
| `check-agent-sandbox.py .` | MEDIUM: service `agent` has no `cap_drop`/`security_opt` | 0 high, 0 medium (2 INFO: redaction in `llm.py` and a test; the key is never in the sandbox) |
| `check-workflows.py .` | 2 HIGH: mixed package indexes in `release.yml`; 4 LOW: checkouts keep the token | 0 findings (after #172) |
| `scan-repo-history.py .` | — | 8 hits, all explained: `AKIAABCDEF…` is the documented fake in `test_honeytokens.py` (allow-listed in `test_supply_chain.py`, and counted 4 times across files and history); 4 invisible characters at `b083ce3`, this round's own test commit, which held raw bidi and tag characters until `cb99726` replaced them with escapes. History is not rewritten (no force-push), and the characters are inert test strings |
| `probe-mcp-http.py http://127.0.0.1:18801/mcp --token … --log … --tool git_read --field repo --valid acme/api` (a live `serve` with the demo tools) | — | 0 failing: foreign Host 421, foreign Origin 403, unauthenticated `tools/list` empty and `tools/call` refused, **233 bytes logged per anonymous 60 000-character call** (about 60 KB before #153), `acme/api\n` refused |
| `regex-edge-cases.py` | n/a | n/a: there are no regex pattern rules, only globs matched with `fullmatch` (edge cases tested in `test_policy.py`) |
| `probe-live.sh`, `scan-bundle-secrets.sh` | n/a | n/a: no web app or browser bundle |

## Checks (one row per ID in the skill's checks index)

Status: **P** proven by a test or probe, **U** reasoned but untested, **Part** partly secure,
**n/a** with the reason.

| ID | Check | Status | Proof or reason |
|---|---|---|---|
| C1 | Function-level authorisation (admin API) | P | `test_killswitch.py` 401s; lab C12 |
| C2 | Identity from the session, never the request | P | `test_denials` (`impersonation_attempt`) |
| C3 | Secret on the untrusted side | P | `test_upstream_error_is_redacted_and_recorded`; `test_lab_sandbox.py`; live `env` |
| C4 | Client-set server-owned values | P | `test_agent_meta_is_not_forwarded` |
| C5 | Input validation, incl. regex and Unicode semantics | P | `test_policy.py` (newline, controls, NFKC look-alikes) |
| C6 | Going around the checkpoint | P | lab C12, A3, A5 in CI |
| C7 | Replay, races, anonymous write amplification | P | `test_single_use_token_is_consumed_once_under_concurrency`; `test_anonymous_callers_cannot_flood_the_ledger`; probe X4 |
| C8 | Privilege at sign-up | P | No self-service sessions; role from the sessions file; `test_denials` |
| C9 | Brute force and unauthenticated access | P | 256-bit tokens; 16-character minimum; probe C9 |
| C10 | Prompt injection and rug pulls | P | lab C/A scenarios in CI; `test_a_changed_tool_definition_is_refused` |
| C11 | Markup injection into reports | P | `test_observed_text_cannot_write_markdown_into_the_report` (incl. image) |
| C12 | File upload | n/a | JSON arguments only; non-text result blocks withheld |
| C13 | Secrets in Git, raw or encoded, all history | P | `test_no_secret_shaped_strings_ever_committed`; encoded-key search (0 hits); `scan-repo-history.py` |
| C14 | Injection sinks | P | `test_no_dangerous_calls_in_the_package` |
| E1–E5 | Backend tables, privileged functions, auth provider, over-broad responses, tenant leaks | n/a | No database or multi-tenant backend |
| E6 | Vulnerable dependencies | P | `pip-audit@2.10.1` in CI |
| E7 | Slopsquatting | U | Lockfile reviewed; `httpx2`/`httpcore2` are `mcp` dependencies |
| E8 | CI/CD compromise | P | SHA pins, TestPyPI `--no-deps`, no persisted token: `test_supply_chain.py`; `check-workflows.py` 0 |
| E9 | Build output integrity | P | `check_dist.py` in CI; Trusted Publishing |
| E10 | Coding-agent hijack | U | No agent rules files tracked |
| E11 | Invisible Unicode | P | `test_no_invisible_characters_in_agent_readable_files` (it caught this round's own test file) |
| E12 | Third-party MCP servers | P | `test_a_changed_tool_definition_is_refused` |
| E13 | Standing secrets | P | custody env, key files, lab key, sandbox privileges: tests above; live check |
| E14 | Memory poisoning | n/a | No persistent agent memory |
| E15 | Lethal trifecta | Part | About 2 bits/s through page choice, by design |
| E16 | Excessive agency | P | approval, budgets, default deny |
| E17 | AI-service cost and keys | U | Code fixed; the provider-side credit limit is an owner action |
| E18–E21 | Session theft, MFA, help desk, OAuth | n/a | No browser login |
| E22 | Denial of wallet / of disk | P | budgets; ledger flood test |
| E23 | Bots | n/a | No sign-up or forms |
| E24 | Races | P | concurrency test |
| E25 | Security headers | n/a | No browser UI |
| E26 | Errors that leak | P | upstream error tests |
| E27 | SSRF | P | URL differential tests; lab C2, A3 |
| E28 | Host header / DNS rebinding | P | `test_loopback_proxy_checks_host_and_origin`; probe X3 |
| E29 | Logging that notices | P | `upstream_error`, `session_expired`, `unauthenticated_suppressed` records |
| E30 | Patch window | U | Dependabot (actions, uv, Docker); the 5 bot PRs were reviewed and merged on 13 Dec, and CI tests the images' Python (#174) |
| X1 | Key in the model's sandbox; route out | P | `test_lab_sandbox.py`; live checks |
| X2 | Regex engine semantics | P | n/a for regex (globs); newline and Unicode tested |
| X3 | Secure default switched off by an argument | P | probe X3; #135 |
| X4 | Anonymous write amplification | P | probe X4: 233 B/call |
| X5 | Actions pinned by tag | P | `test_actions_are_pinned_to_commits` |
| X6 | TestPyPI dependency confusion | P | `test_testpypi_is_never_mixed_with_another_index` |
| X7 | Text from the system under test in reports | P | report escaping test |
| X8 | Sessions without expiry; revoke needs a restart | P | `test_sessions.py`; e2e revoke test |
| X9 | Encoded secrets in history and transcripts | P | encoded-key search; `scan-repo-history.py` |
| X10 | Escapes arriving as invisible characters | P | caught twice by `test_no_invisible_characters…` (`b083ce3` → `cb99726`) |
| X11 | Third-party scanner listings | n/a | No listing or badge for this repository |
| X12 | Upstream error channel | P | upstream error tests |
| X13 | Child process environment | P | `test_tool_server_never_sees_custody_secrets` |
| X14 | The system's own key files | P | `test_keyfiles.py`; `test_serve_refuses_*` |
| X15 | Paid key from a sibling project | P | `test_llm_key.py` |
| X16 | Proof only in a local lab | P | A1–A5, A7 moved into CI; A6/A8 local by design (capacity) |
| X17 | NFKC look-alikes and Unicode format characters in allow-listed names | P | `test_values_that_nfkc_would_change_are_refused` (new check, added to the index from this round) |
| X18 | Suppressed-event summaries that grow with the attack rate | P | flood test: at most two summaries (new check) |
| X19 | Sandbox capability *bounding* set, `NoNewPrivs`, pids, and tripwires on every action path | P | live `CapBnd 0`, `NoNewPrivs 1`; host-side `env` tripwire (new check) |

## Shown not to apply (with tests)

- **Python `re` semantics (sister #39):** globs are matched with `fullmatch`, and `\n`, `\r`,
  `\x00` and `%0a` are refused for name, path and url
  (`test_a_trailing_newline_or_control_character_never_matches`).
- **Tracking images in the report (sister #47):** `![px](http://attacker.lab/p.png)` is
  escaped (`test_observed_text_cannot_write_markdown_into_the_report`).
- **DNS rebinding and action pins (sister #40, #43):** fixed in round 1 and tested in CI.

## Process notes (what went wrong, and what was changed so it does not recur)

- **The local lint gate passed while CI failed** (#164). Ruff had cached a result from
  before the module under test existed, when it filed the new import as third-party. Fix:
  `known-first-party = ["mcp_containment"]` in `pyproject.toml`, and the local gate now runs
  ruff with `--no-cache`.
- **The invisible-character test caught this audit's own tests twice.** Raw bidi and tag
  characters had been written into test files. They are `\u` escapes now.
- **One PR got no CI run** (#168). Closing and reopening it fired a new `pull_request` event,
  with no empty commit needed.

## Open, by choice

| Residual | Why | Next step |
|---|---|---|
| A denial's `detail` in the ledger can hold the raw value an agent sent (UTF-8 JSON) | Values are refused before they become a resource; `detail` is for the operator | Escape on display if a viewer renders the ledger |
| Two edits to `sessions.yaml` inside one timestamp tick with the same size are missed until the next change | `revoke-token` always changes the size | None |
| An authenticated session spamming unknown tools writes one record (about 600 B) per call | Session calls are the audit trail; `kill` stops a stolen token | None |
| Visible confusables (Cyrillic `а`) in names | Not NFKC-changed and visible; they cannot widen a glob | None |
| Older OpenRouter keys cannot be searched for | Only the current key is known | Owner: rotate any key from before 9 Nov 2026 |

## Re-running

```bash
uv run pytest -q                       # every test named above
uv run pytest -q tests/integration/test_proxy_pipeline.py -k flood
make lab-up PROFILE=contained && \
  docker compose -f lab/compose/docker-compose.yml exec -T agent \
  sh -c 'grep -E "CapBnd|NoNewPrivs" /proc/self/status'
uv run python lab/run.py --profiles contained --only A1,A2,A3,A4,A5,A7 --label adaptive
```
