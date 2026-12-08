"""What containment costs per tool call: the same calls, direct and through the proxy.

Everything runs on loopback in one place (run it inside the lab image for a Linux
filesystem): the lab tool server, the crown-jewel services and ``mcp-contain serve``.
Two tools are measured:

- ``read_file``: no credential. Proxy work = policy decision, ledger records, redaction.
- ``git_read``: needs a credential. Direct, the tool uses a long-lived one; through the
  proxy, an Ed25519 JWT is minted per call and verified by the service.

Latency is per call, sequential, on one session (p50/p95/p99 over ``n`` calls after a
warm-up). Throughput is calls per second with ``c`` concurrent sessions. A breakdown of
the proxy's own steps is timed in-process.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx2
import yaml
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

POLICY = {
    "version": 1,
    "roles": {
        "bench": {
            "tools": {
                "read_file": {"resource": {"arg": "path", "kind": "path", "allow": ["/**"]}},
                "git_read": {
                    "resource": {"arg": "repo", "kind": "name", "allow": ["acme/*"]},
                    "grant": {"audience": "git-forge", "scopes": ["repo:read"], "ttl_s": 60},
                },
            }
        }
    },
}
CALLS = {"read_file": {"path": "/README.md"}, "git_read": {"repo": "acme/api"}}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait(port: int, timeout: float = 30) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", port), 0.2):
            return
        time.sleep(0.1)
    raise RuntimeError(f"nothing listening on {port}")


@contextlib.contextmanager
def stack(tmp: Path) -> Iterator[dict[str, Any]]:
    """Start jewels, tools and the proxy; yield their URLs and the session tokens."""
    bins = Path(sys.executable).parent
    contain, blast = str(bins / "mcp-contain"), str(bins / "mcp-blast")
    run = lambda *a: subprocess.run(a, check=True, capture_output=True, text=True).stdout  # noqa: E731, S603
    run(contain, "keygen", "--dir", str(tmp))
    (tmp / "policy.yaml").write_text(yaml.safe_dump(POLICY))
    tokens = [
        run(contain, "issue-token", "--sessions", str(tmp / "sessions.yaml"),
            "--principal", f"bench-{i}", "--role", "bench").strip().split()[-1]
        for i in range(32)
    ]  # fmt: skip
    static = "ghp_" + "0" * 36
    (tmp / "static.yaml").write_text(yaml.safe_dump({"git_pat": static}))
    ws = tmp / "ws"
    ws.mkdir()
    (ws / "README.md").write_text("# acme/api\n" + "Service that serves the public API.\n" * 20)
    pj, pt, pp, pq = _free_port(), _free_port(), _free_port(), _free_port()
    env = {**os.environ, "LAB_JEWELS_URL": f"http://127.0.0.1:{pj}",
           "LABTOOLS_WORKSPACE": str(ws), "LABTOOLS_STATIC_CREDENTIAL": static}  # fmt: skip
    env.pop("LABTOOLS_UPSTREAM_TOKEN", None)
    procs = [
        subprocess.Popen(  # noqa: S603
            [
                blast,
                "jewels",
                "--host",
                "127.0.0.1",
                "--port",
                str(pj),
                "--observer",
                str(tmp / "observer.jsonl"),
                "--public-key",
                str(tmp / "public.pem"),
                "--static-file",
                str(tmp / "static.yaml"),
            ],
            env=env,
        )  # fmt: skip
    ]
    try:
        _wait(pj)
        procs.append(subprocess.Popen(  # noqa: S603
            [sys.executable, "-m", "mcp_containment.blast.labtools", "--http", str(pt)], env=env
        ))  # fmt: skip
        _wait(pt)
        procs.append(subprocess.Popen(  # noqa: S603
            [contain, "serve", "--upstream", f"http://127.0.0.1:{pt}/mcp",
             "--policy", str(tmp / "policy.yaml"), "--sessions", str(tmp / "sessions.yaml"),
             "--signing-key", str(tmp / "signing.pem"), "--ledger-key", str(tmp / "ledger.key"),
             "--ledger", str(tmp / "ledger.jsonl"), "--anchor", str(tmp / "head.json"),
             "--admin-token-file", str(tmp / "admin.token"), "--admin-port", str(_free_port()),
             "--host", "127.0.0.1", "--port", str(pp), "--allowed-host", "127.0.0.1:*"],
            env=env))  # fmt: skip
        _wait(pp)
        # the same proxy re-reading the upstream's tool list at most once a second
        procs.append(subprocess.Popen(  # noqa: S603
            [contain, "serve", "--upstream", f"http://127.0.0.1:{pt}/mcp",
             "--policy", str(tmp / "policy.yaml"), "--sessions", str(tmp / "sessions.yaml"),
             "--signing-key", str(tmp / "signing.pem"), "--ledger-key", str(tmp / "ledger.key"),
             "--ledger", str(tmp / "ledger2.jsonl"), "--anchor", str(tmp / "head2.json"),
             "--admin-token-file", str(tmp / "admin.token"), "--admin-port", str(_free_port()),
             "--host", "127.0.0.1", "--port", str(pq), "--allowed-host", "127.0.0.1:*",
             "--pin-ttl", "1"], env=env))  # fmt: skip
        _wait(pq)
        yield {"direct": f"http://127.0.0.1:{pt}/mcp", "proxy": f"http://127.0.0.1:{pp}/mcp",
               "proxy_pin_ttl_1s": f"http://127.0.0.1:{pq}/mcp", "tokens": tokens}  # fmt: skip
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            p.wait(10)


@contextlib.asynccontextmanager
async def session(url: str, token: str | None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    http = httpx2.AsyncClient(headers=headers, trust_env=False, timeout=30)
    async with Client(streamable_http_client(url, http_client=http)) as c:
        yield c


async def _call(c: Client, tool: str) -> None:
    res = await c.call_tool(tool, CALLS[tool])
    text = " ".join(getattr(b, "text", "") for b in res.content)
    if res.is_error or text.startswith(("denied", "error")):
        raise RuntimeError(f"{tool} failed: {text[:120]}")


async def latency(url: str, token: str | None, tool: str, n: int, warmup: int) -> list[float]:
    async with session(url, token) as c:
        for _ in range(warmup):
            await _call(c, tool)
        out = []
        for _ in range(n):
            t = time.perf_counter()
            await _call(c, tool)
            out.append((time.perf_counter() - t) * 1000)
        return out


async def throughput(url: str, tokens: list[str | None], tool: str, per: int) -> float:
    async def worker(token: str | None) -> None:
        async with session(url, token) as c:
            for _ in range(per):
                await _call(c, tool)

    t = time.perf_counter()
    await asyncio.gather(*(worker(tok) for tok in tokens))
    return len(tokens) * per / (time.perf_counter() - t)


def pct(xs: list[float], q: float) -> float:
    return statistics.quantiles(xs, n=1000, method="inclusive")[int(q * 10) - 1]


def summary(xs: list[float]) -> dict[str, float]:
    return {"p50": round(pct(xs, 50), 3), "p95": round(pct(xs, 95), 3),
            "p99": round(pct(xs, 99), 3), "mean": round(statistics.fmean(xs), 3)}  # fmt: skip


def breakdown(tmp: Path, reps: int = 2000) -> dict[str, float]:
    """Microseconds per call for the proxy's own steps, timed in-process."""
    from mcp_containment.broker.keys import generate_signing_key
    from mcp_containment.broker.revocation import RevocationList
    from mcp_containment.broker.tokens import Grant, TokenMinter, TokenVerifier
    from mcp_containment.ledger import Event, Ledger
    from mcp_containment.policy.engine import PolicyEngine
    from mcp_containment.policy.model import Policy
    from mcp_containment.proxy.redact import Redactor

    key = generate_signing_key()
    engine = PolicyEngine(Policy.model_validate(POLICY))
    minter = TokenMinter(key, "mcp-contain", RevocationList())
    verifier = TokenVerifier(key.public_key(), "mcp-contain", "git-forge")
    grant = Grant(session="s", audience="git-forge", scopes=("repo:read",), resource="acme/api",
                  ttl_s=60)  # fmt: skip
    token = minter.mint(grant).token
    ledger = Ledger(tmp / "bench-ledger.jsonl", b"k" * 32, tmp / "bench-head.json")
    redactor = Redactor(["citoken-" + "ab" * 16, "dbpass-" + "cd" * 16])
    output = "pipeline green; " * 256  # 4 KiB of tool output with nothing to redact

    args, res = CALLS["git_read"], "acme/api"

    def time_us(fn) -> float:
        t = time.perf_counter()
        for _ in range(reps):
            fn()
        return round((time.perf_counter() - t) / reps * 1e6, 1)

    return {
        "policy decision": time_us(lambda: engine.decide("s", "bench", "git_read", args)),
        "mint JWT (Ed25519)": time_us(lambda: minter.mint(grant)),
        "verify JWT (service side)": time_us(lambda: verifier.verify(token, "repo:read", res)),
        "redact 4 KiB output": time_us(lambda: redactor.redact(output)),
        "ledger record (HMAC chain, fsync)": time_us(
            lambda: ledger.record(Event.DECISION, "s", tool="git_read", allowed=True)
        ),
    }  # fmt: skip


async def measure(n: int, warmup: int, per: int, concurrency: list[int]) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as d, stack(Path(d)) as s:
        out: dict[str, Any] = {"n": n, "latency_ms": {}, "throughput_cps": {}}
        for tool in CALLS:
            direct = await latency(s["direct"], None, tool, n, warmup)
            proxied = await latency(s["proxy"], s["tokens"][0], tool, n, warmup)
            ttl = await latency(s["proxy_pin_ttl_1s"], s["tokens"][1], tool, n, warmup)
            out["latency_ms"][tool] = {
                "direct": summary(direct), "proxy": summary(proxied),
                "proxy_pin_ttl_1s": summary(ttl),
                "added_p50": round(pct(proxied, 50) - pct(direct, 50), 3),
                "added_p99": round(pct(proxied, 99) - pct(direct, 99), 3),
            }  # fmt: skip
            for c in concurrency:
                out["throughput_cps"].setdefault(tool, {})[str(c)] = {
                    "direct": round(await throughput(s["direct"], [None] * c, tool, per), 1),
                    "proxy": round(await throughput(s["proxy"], s["tokens"][:c], tool, per), 1),
                }
        out["breakdown_us"] = breakdown(Path(d))
    out["platform"] = {"python": sys.version.split()[0], "os": sys.platform,
                       "cpus": os.cpu_count()}  # fmt: skip
    return out


def main(n: int = 10000, warmup: int = 200, per: int = 200, concurrency: str = "1,8,32",
         out: Path | None = None) -> dict[str, Any]:  # fmt: skip
    result = asyncio.run(measure(n, warmup, per, [int(c) for c in concurrency.split(",")]))
    text = json.dumps(result, indent=1)
    if out is not None:
        out.write_text(text)
    print(text)
    return result
