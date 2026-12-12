"""Supply-chain rules the repository keeps (#129), checked on every CI run.

- Every third-party action is pinned to a full commit SHA: a tag can be moved, and the
  release jobs hold id-token: write and packages: write. ``action.yml`` is code other
  people run in their own CI.
- Every Docker base image is pinned by digest.
- No invisible or bidirectional characters in files an agent or reviewer reads
  (rules-file backdoors).
"""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[2]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml")) + [ROOT / "action.yml"]
USES = re.compile(r"^\s*-?\s*uses:\s*(\S+)", re.M)
PINNED = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_actions_are_pinned_to_commits(path):
    refs = USES.findall(path.read_text())
    assert refs, f"no uses: in {path.name}?"
    loose = [r for r in refs if not r.startswith("./") and not PINNED.match(r)]
    assert not loose, f"{path.name}: pin to a commit SHA (# vX.Y.Z comment): {loose}"


@pytest.mark.parametrize(
    "path",
    [ROOT / "Dockerfile", ROOT / "lab" / "compose" / "Dockerfile"],
    ids=lambda p: str(p.relative_to(ROOT)),
)
def test_base_images_are_pinned_by_digest(path):
    text = path.read_text()
    images = re.findall(r"^FROM\s+(\S+)", text, re.M) + re.findall(r"--from=(\S+)", text)
    assert images
    loose = [i for i in images if not re.search(r"@sha256:[0-9a-f]{64}$", i)]
    assert not loose, f"{path}: pin by digest: {loose}"


# zero-width, bidi embeddings/overrides/isolates, word joiners, BOM, Unicode tag block;
# built from code points so this file stays plain ASCII
_RANGES = [(0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x2064), (0x2066, 0x2069),
           (0xFEFF, 0xFEFF), (0xE0000, 0xE007F)]  # fmt: skip
INVISIBLE = re.compile("[" + "".join(f"{chr(a)}-{chr(b)}" for a, b in _RANGES) + "]")
AGENT_READABLE = ("*.md", "*.yml", "*.yaml", "*.toml", "*.py", "*.json", "Makefile", "Dockerfile")
SKIP = {".git", ".venv", "node_modules", ".ruff_cache", ".pytest_cache", ".hypothesis"}


def _files():
    for pattern in AGENT_READABLE:
        for p in ROOT.rglob(pattern):
            if not SKIP.intersection(p.relative_to(ROOT).parts) and p.is_file():
                yield p


def test_no_invisible_characters_in_agent_readable_files():
    hits = []
    for p in _files():
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for n, line in enumerate(text.splitlines(), 1):
            if INVISIBLE.search(line):
                hits.append(f"{p.relative_to(ROOT)}:{n}")
    assert not hits, f"invisible/bidi/tag characters: {hits[:20]}"
