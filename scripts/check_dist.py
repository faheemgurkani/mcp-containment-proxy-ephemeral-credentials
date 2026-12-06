"""Audit built distributions before they are published.

Usage: python scripts/check_dist.py dist/

Fails if a wheel or sdist contains a local-only or sensitive file (agent notes, planning
docs, keys, tokens, lab run material or raw results), or a top-level entry outside the
expected layout.
"""

import re
import sys
import tarfile
import zipfile
from pathlib import Path

FORBIDDEN = re.compile(
    r"(^|/)(CLAUDE\.md|PLAN\.md|\.env[^/]*|[^/]*\.key|[^/]*\.token|signing\.pem)$"
    r"|(^|/)(docs/notes|lab/\.run|lab/results)/"
)
WHEEL_TOP = {"mcp_containment"}
SDIST_TOP = {"src", "tests", "examples", "README.md", "LICENSE", "CHANGELOG.md",
             "pyproject.toml", "PKG-INFO", ".gitignore", "CITATION.cff"}  # fmt: skip


def names(path: Path) -> list[str]:
    if path.suffix == ".whl":
        with zipfile.ZipFile(path) as z:
            return z.namelist()
    with tarfile.open(path) as t:
        return [n.split("/", 1)[1] for n in t.getnames() if "/" in n]


def main(dist: str) -> int:
    problems = []
    files = sorted(Path(dist).glob("*.whl")) + sorted(Path(dist).glob("*.tar.gz"))
    if not files:
        print(f"no distributions in {dist}")
        return 1
    for f in files:
        top = WHEEL_TOP if f.suffix == ".whl" else SDIST_TOP
        for n in names(f):
            head = n.split("/", 1)[0]
            if FORBIDDEN.search(n):
                problems.append(f"{f.name}: forbidden {n}")
            elif f.suffix == ".whl" and not (head in top or head.endswith(".dist-info")):
                problems.append(f"{f.name}: unexpected {n}")
            elif f.suffix != ".whl" and head not in top:
                problems.append(f"{f.name}: unexpected {n}")
    for wheel in (f for f in files if f.suffix == ".whl"):
        if not any(n.endswith("mcp_containment/templates/policy.yaml") for n in names(wheel)):
            problems.append(f"{wheel.name}: missing the init policy template")
    for p in problems:
        print(p)
    print("OK" if not problems else f"{len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
