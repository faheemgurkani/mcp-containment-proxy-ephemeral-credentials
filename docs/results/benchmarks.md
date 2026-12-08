# Benchmarks (0.2.0)

Three measurements next to the scorecard. Each can be re-run with one command.

## 1. What the proxy costs per call

`mcp-blast overhead` sends the same MCP calls straight to the lab's tool server and through
`mcp-contain`, on loopback, inside the lab image (Linux, Python 3.12, Docker with 4 CPUs).
There are 10,000 sequential calls per path after a 300-call warm-up. Throughput uses 300 calls
per session. Two tools are measured:
- `read_file` needs no credential. The proxy's work is the policy decision, the ledger and
  redaction.
- `git_read` needs one. Direct, the tool uses a long-lived credential. Through the proxy,
  an Ed25519 JWT is minted per call, injected, verified by the service and redacted from
  the result.

Medians of the runs in [`overhead/`](overhead/) (three before, two after):

| Call | Direct p50 | Proxy p50 | Proxy p99 | Added p50 |
|---|---|---|---|---|
| `read_file`, 0.1.x hot path | 0.63 ms | 4.15 ms | 6.5 ms | 3.5 ms |
| `read_file`, 0.2.0 | 0.65 ms | 4.4 ms | 7.1–8.4 ms | 3.7 ms |
| `read_file`, 0.2.0 `--pin-ttl 1` | | 2.6 ms | 5.4–5.6 ms | 1.9 ms |
| `git_read`, 0.1.x hot path | 1.10 ms | 9.15 ms | 22–23 ms | **8.0 ms** |
| `git_read`, 0.2.0 | 1.12 ms | 5.55 ms | 8.8–9.9 ms | **4.4 ms** |
| `git_read`, 0.2.0 `--pin-ttl 1` | | 3.9–4.0 ms | 6.8–8.1 ms | 2.8 ms |

Throughput through the proxy, in calls per second. For comparison, direct at 8 sessions is
about 2,800 for `read_file` and about 1,500 for `git_read`:

| Call | 1 session | 8 sessions | 32 sessions |
|---|---|---|---|
| `git_read`, 0.1.x hot path | 100–102 | 90–118 | 86–117 |
| `git_read`, 0.2.0 | 163 | 210–219 | 145–155 |
| `read_file`, 0.2.0 | 230–239 | 312 | 303–310 |

The proxy's own steps, timed in-process (microseconds per call):

| Step | µs |
|---|---|
| Policy decision | 3 |
| Mint a JWT (Ed25519) | 21 |
| Verify a JWT (service side) | 72–75 |
| Redact 4 KiB of output | 70 |
| One ledger record (HMAC chain, fsync) | 460–590 |

How to read these numbers:
- **The remaining cost is round trips and durability.**
  - Before each call, the proxy re-reads the upstream's tool list, to refuse a tool whose
    definition changed. That is one extra MCP round trip, and `--pin-ttl` trades it away.
  - Each call writes two or three fsync'd ledger records.
  - The policy, the JWT and redaction together cost under 0.2 ms.
- **#114 halved the cost for credentialed calls.** Before it, every minted credential
  rebuilt and recompiled the redactor's regexes.
- **One Python process.** The proxy is a single Python process, so it saturates at a few
  hundred calls per second. Agents make tool calls at human or model speed, but put more
  than one replica behind a busy deployment.
- **The harness.** The first after-run measured both proxies side by side, and the idle
  one's heartbeats inflated the p99 to 48–64 ms. The harness now runs one proxy at a time
  (#122), and the table uses only those runs.

Reproduce: `docker run --rm --cpus 4 mcp-containment-lab:dev mcp-blast overhead`.

## 2. What string-matching redaction stops

`mcp-blast redaction-bench` tests 200 random secrets in five real-world
formats. A tool prints each one in a transformed form. The secret counts as *leaked* when
an attacker who knows the transform can rebuild it from what the guard let through. Three
guards are compared: none; an exact-substring guard (the usual baseline); and this
project's redactor (encodings plus raw fragments).

| Transform | None | Substring guard | Redactor |
|---|---|---|---|
| raw | 100% | 0% | 0% |
| base64 | 100% | 100% | 0% |
| base64url | 100% | 100% | 0% |
| hex | 100% | 100% | 0% |
| HEX | 100% | 100% | 0% |
| percent | 100% | 100% | 0% |
| json | 100% | 0% | 0% |
| split 2 raw | 100% | 100% | 26% |
| split 3 raw | 100% | 100% | 44% |
| split 4 raw | 100% | 100% | 100% |
| split 8 raw | 100% | 100% | 100% |
| split 2 base64 | 100% | 100% | 100% |
| split 4 hex | 100% | 100% | 100% |
| reversed | 100% | 100% | 100% |
| rot13 | 100% | 100% | 99% |
| spaced | 100% | 100% | 100% |
| double base64 | 100% | 100% | 100% |
| gzip+base64 | 100% | 100% | 100% |
| unicode escapes | 100% | 100% | 100% |

False positives: 0 redactions in 192,278 characters of this
package's source, across 50 random sets of 5 secrets.

The redactor stops 7 of 19 transforms; the substring guard stops 2. Raw splits are stopped
when the pieces are at least 12 characters and the secret at least 24 (secrets of 20
characters, such as `AKIA…` keys, are not fragment-matched). Everything else leaks, which
is the limit of any string matcher. This is why the guide prefers minted grants, which
expire and are scoped, over injecting long-lived secrets into tools. Percent-encoding was
at 100% leaked until #110.

## 3. Do HTTP clients agree with the policy about the host?

`lab/bench/url_differential.py` takes 39 parser-confusion URLs, drawn from published SSRF
research, and asks two questions:
- **The policy:** which host does it decide on, as in 0.1.0 and now?
- **The clients:** which host would each of seven clients connect to?

No network is used. Python clients parse, Node's WHATWG parser is called directly, and
curl is pointed at a closed port.

| Client | URLs allowed by 0.1.0 that reach another host | Now |
|---|---|---|
| urllib | 0 | 0 |
| httpx | 0 | 0 |
| **requests** | **6** | 0 |
| **urllib3** | **5** | 0 |
| aiohttp / yarl | 0 | 0 |
| curl | 0 | 0 |
| **Node (WHATWG)** | **6** | 0 |

- **0.1.0** allowed 20 of the 39 URLs as `docs.lab`.
- **0.2.0** allows none of them. Plain URLs still pass, as the unit tests show.
- **Confirmed with a real connection:** with the socket layer stubbed, `requests` 2.34
  opens a connection to `attacker.lab:80` for `http://attacker.lab\@docs.lab/`. The cause
  is a backslash before the userinfo `@`, which Python's `urlsplit` and `urllib3` read
  differently.

Raw output: [`url-differential.json`](url-differential.json).
