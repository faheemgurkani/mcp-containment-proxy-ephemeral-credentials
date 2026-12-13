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


# Secret-shaped strings in tracked files (#147). Shapes, not real values: a test that
# needs a fake uses one listed here, so a real key never hides among the fakes.
SECRET_SHAPES = re.compile(
    r"sk-or-v1-[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}"
    r"|AKIA[0-9A-Z]{16}|sk_live_[0-9a-zA-Z]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
)
KNOWN_FAKES = {"AKIAABCDEFGHIJKLMNOP"}  # tests/unit/test_honeytokens.py: a non-canary


def _tracked():
    import subprocess

    out = subprocess.run(  # noqa: S603
        ["git", "ls-files", "-z"],  # noqa: S607 - git from PATH, as in CI
        cwd=ROOT,
        capture_output=True,
        check=True,
    ).stdout.decode()
    return [ROOT / p for p in out.split("\0") if p]


def test_no_secret_shaped_strings_in_tracked_files():
    hits = []
    for p in _tracked():
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for m in SECRET_SHAPES.finditer(text):
            if m.group() not in KNOWN_FAKES:
                hits.append(f"{p.relative_to(ROOT)}: {m.group()[:12]}...")
    assert not hits, hits


DANGEROUS = re.compile(
    r"shell\s*=\s*True|os\.system\(|os\.popen\(|yaml\.load\(|yaml\.unsafe_load"
    r"|pickle\.loads?\(|marshal\.loads?\(|\beval\(|\bexec\(|\.extractall\("
)


def test_no_dangerous_calls_in_the_package():
    """#147, core #14 for a Python package: no shell strings, unsafe YAML, unpickling,
    eval/exec or archive extraction anywhere in src/."""
    hits = [
        f"{p.relative_to(ROOT)}:{n}: {line.strip()[:80]}"
        for p in sorted((ROOT / "src").rglob("*.py"))
        for n, line in enumerate(p.read_text().splitlines(), 1)
        if DANGEROUS.search(line)
    ]
    assert not hits, hits


def test_testpypi_is_never_mixed_with_another_index():
    """#154: an install that lists TestPyPI next to PyPI (``--extra-index-url`` with
    ``unsafe-best-match``) lets anyone who registers a dependency's name on TestPyPI run
    code in the release job. Take only this package from TestPyPI, with --no-deps."""
    for path in WORKFLOWS:
        text = path.read_text()
        for cmd in text.replace("\\\n", " ").splitlines():  # one shell command per line
            if "test.pypi.org" not in cmd or "install" not in cmd:
                continue
            assert "--extra-index-url" not in cmd, f"{path.name}: {cmd.strip()[:120]}"
            assert "unsafe-best-match" not in cmd, f"{path.name}: {cmd.strip()[:120]}"
            assert "--no-deps" in cmd, f"{path.name}: TestPyPI install needs --no-deps"


def _history_is_complete() -> bool:
    import subprocess

    out = subprocess.run(  # noqa: S603
        ["git", "rev-parse", "--is-shallow-repository"],  # noqa: S607
        cwd=ROOT, capture_output=True, text=True,
    )  # fmt: skip
    return out.returncode == 0 and out.stdout.strip() == "false"


@pytest.mark.skipif(not _history_is_complete(), reason="shallow clone: no history to scan")
def test_no_secret_shaped_strings_ever_committed():
    """#157: the tracked-file scan sees only today's tree. A key committed and deleted
    later is still in the history; scan every line ever added. CI checks out in full."""
    import subprocess

    log = subprocess.run(  # noqa: S603
        ["git", "log", "--all", "-p", "--no-color", "--unified=0", "--format=commit %H"],  # noqa: S607
        cwd=ROOT, capture_output=True, text=True, errors="replace", check=True,
    ).stdout  # fmt: skip
    hits, commit = [], "?"
    for line in log.splitlines():
        if line.startswith("commit "):
            commit = line[7:19]
        elif line.startswith("+") and not line.startswith("+++"):
            hits += [f"{commit}: {m.group()[:12]}..." for m in SECRET_SHAPES.finditer(line)
                     if m.group() not in KNOWN_FAKES]  # fmt: skip
    assert not hits, hits


def test_checkouts_do_not_keep_the_token():
    """#171: actions/checkout writes GITHUB_TOKEN into .git/config unless told not to, and
    every later step of the job (the lab, a docker build of the tree) can read it."""
    for path in WORKFLOWS:
        lines = path.read_text().splitlines()
        for i, line in enumerate(lines):
            if "uses: actions/checkout@" not in line:
                continue
            block = "\n".join(lines[i + 1 : i + 5])
            assert "persist-credentials: false" in block, f"{path.name}:{i + 1}"


def test_ci_tests_every_python_the_images_run():
    """#173: the images moved to 3.13 (#138, #139) while CI tested only 3.12, so a 3.13-only
    regression would first appear in the published image."""
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    tested = set(re.findall(r"python(?:-version:|\s+--python)\s*\"?(3\.\d+)", ci))
    for dockerfile in [ROOT / "Dockerfile", ROOT / "lab" / "compose" / "Dockerfile"]:
        for minor in re.findall(r"^FROM\s+python:(3\.\d+)", dockerfile.read_text(), re.M):
            assert minor in tested, (
                f"{dockerfile.relative_to(ROOT)} runs {minor}; ci.yml tests {tested}"
            )
