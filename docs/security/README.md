# Security reviews

| Date | Report | Plain language | Scope |
|---|---|---|---|
| 2026-12-12 | [Adversarial review of 0.2.0](2026-12-12-adversarial-review.md) | [Explained](2026-12-12-attacks-explained.md) | The proxy, the lab, CI, release and the published Action (epic #125; 8 findings) |
| 2026-12-13 | [Round 2: the sister project's findings, re-tested here](2026-12-13-round-2-sister-findings.md) | [Explained, round 2](2026-12-12-attacks-explained.md#round-2-13-dec-2026-what-the-sister-project-taught-us) | Every finding of the mcp-gateway-lab audit, tried here (epic #158; 7 findings and 1 bug) |

## Scores (0–100, the same rubric each time)

| | Before round 1 | After round 1 | After round 2 |
|---|---|---|---|
| Core 14 | 73, capped at D | 100 | 100 (A) |
| Extended | 56 | 91 | 91 (B) |

Round 2 found what round 1 had missed (the log flood, the TestPyPI install, session
expiry, Unicode in names). Counted from where round 1 ended, it went from 92 to 100 (core)
and from 80 to 91 (extended). What keeps the extended score below 95 is the residual kept
on purpose: about 2 bits/s through the choice of allowed page.

## How to report a vulnerability

See [SECURITY.md](../../SECURITY.md): use GitHub's private vulnerability reporting, not a
public issue. SECURITY.md also lists which part of the project reads which secret.
