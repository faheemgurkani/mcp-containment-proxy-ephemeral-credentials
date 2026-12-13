# Security reviews

| Date | Report | Plain language | Scope |
|---|---|---|---|
| 2026-12-12 | [Adversarial review of 0.2.0](2026-12-12-adversarial-review.md) | [Explained](2026-12-12-attacks-explained.md) | The proxy, the lab, CI, release and the published Action (epic #125; 8 findings: 7 security, 1 flaky test) |
| 2026-12-13 | [Round 2: the sister project's findings, re-tested here](2026-12-13-round-2-sister-findings.md) | [Explained, round 2](2026-12-12-attacks-explained.md#round-2-13-dec-2026-what-the-sister-project-taught-us) | Every finding of the mcp-gateway-lab audit, tried here (epic #158; 8 security findings, 1 bug) |

## Scores (0–100, the same rubric each time)

| | Before round 1 | After round 1 | After round 2 |
|---|---|---|---|
| Core 14 | 73, capped at D | 100 | 100 (A) |
| Extended | 56 | 91 | 91 (B) |

Round 2 found what round 1 had missed (the log flood, the TestPyPI install, session
expiry, Unicode in names). Counted from where round 1 ended, it went from 92 to 100 (core)
and from 80 to 91 (extended). What keeps the extended score below 95 is the residual kept
on purpose: about 2 bits/s through the choice of allowed page.

## Where the fixes shipped

Every fix from both rounds is in **0.3.0** (13 Dec 2026): on
[PyPI](https://pypi.org/project/mcp-containment-lab/0.3.0/), as
`ghcr.io/faheemgurkani/mcp-containment-proxy:0.3.0`, and as the Action at `@v0.3.0`. 0.2.0
and earlier have the findings above. Some fixes refuse input that 0.2.0 accepted. The
[upgrade guide](../../CHANGELOG.md#upgrading-from-020) gives each error and its fix.

Checked after release, from a clean install of the published 0.3.0:
- `acme/x／..／..／other` and a name with U+200B are refused;
- a 0644 `signing.pem` stops `serve` with the error the guide quotes;
- the release's TestPyPI check, which now installs with `--no-deps`, passed on its first real run.

## How to report a vulnerability

See [SECURITY.md](../../SECURITY.md): use GitHub's private vulnerability reporting, not a
public issue. SECURITY.md also lists which part of the project reads which secret.
