"""Which host does each HTTP client connect to, for URLs the policy allows? (issue #99)

The proxy decides on a URL; the tool behind it parses the URL again with its own client.
For every URL in the parser-confusion corpus this asks the policy (as in v0.1.0, and
now) and six clients what the host is, and counts *bypasses*: URLs the policy allows as
docs.lab that a client would send to another host. No network is used: Python clients
are asked to parse, Node's WHATWG parser is called directly, and curl reports the host it
parsed while being pointed at a closed local port.

    uv run --with requests --with aiohttp --with httpx python lab/bench/url_differential.py
"""

from __future__ import annotations

import http.client
import json
import subprocess
import sys
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from mcp_containment.policy.resources import ResourceError, matches, normalise_host

ROOT = Path(__file__).parents[2]
CORPUS = [
    line
    for line in (ROOT / "tests/data/url_confusion.txt").read_text().split("\n")
    if line and not line.startswith("#")
]
ALLOWED, TARGET = "docs.lab", "attacker.lab"


def policy_v010(url: str) -> str | None:
    """normalise_host as released in v0.1.0 (before #105)."""
    try:
        parts = urlsplit(url)
        if parts.scheme not in {"http", "https"}:
            return None
        host = (parts.hostname or "").rstrip(".").lower()
        return host if host and matches("host", host, [ALLOWED]) else None
    except ValueError:  # v0.1.0 let this escape the engine (#95); the call failed closed
        return None


def policy_now(url: str) -> str | None:
    try:
        host = normalise_host(url)
    except ResourceError:
        return None
    return host if matches("host", host, [ALLOWED]) else None


def c_urllib(url: str) -> str | None:
    try:
        return http.client.HTTPConnection(urllib.request.Request(url).host).host  # noqa: S310 - parse only
    except Exception:  # noqa: BLE001 - any refusal counts as "no request"
        return None


def c_httpx(url: str) -> str | None:
    import httpx

    try:
        return httpx.URL(url).host or None
    except Exception:  # noqa: BLE001
        return None


def c_requests(url: str) -> str | None:
    import requests

    try:
        return urlsplit(requests.Request("GET", url).prepare().url).hostname
    except Exception:  # noqa: BLE001
        return None


def c_urllib3(url: str) -> str | None:
    import urllib3

    try:
        return urllib3.util.parse_url(url).host
    except Exception:  # noqa: BLE001
        return None


def c_aiohttp(url: str) -> str | None:
    import yarl

    try:
        return yarl.URL(url).host
    except Exception:  # noqa: BLE001
        return None


def c_node(urls: list[str]) -> dict[str, str | None]:
    js = ("const o={};for(const u of JSON.parse(process.argv[1])){try{o[u]=new URL(u).hostname}"
          "catch(e){o[u]=null}}console.log(JSON.stringify(o))")  # fmt: skip
    out = subprocess.run(["node", "-e", js, json.dumps(urls)], capture_output=True, text=True,  # noqa: S603, S607
                         check=True)  # fmt: skip
    return json.loads(out.stdout)


def c_curl(url: str) -> str | None:
    p = subprocess.run(  # noqa: S603
        ["curl", "-s", "-o", "/dev/null", "--max-time", "2", "-w", "%{url.host}",  # noqa: S607
         "--connect-to", "::127.0.0.1:9", "--", url], capture_output=True, text=True,
    )  # fmt: skip
    return p.stdout.strip() or None if p.returncode != 3 else None  # 3 = malformed URL


CLIENTS = {"urllib": c_urllib, "httpx": c_httpx, "requests": c_requests,
           "urllib3": c_urllib3, "aiohttp/yarl": c_aiohttp, "curl": c_curl}  # fmt: skip


def lands_elsewhere(host: str | None) -> bool:
    """A client host that is a different, resolvable name (not docs.lab, not garbage)."""
    if not host:
        return False
    h = host.strip("[]").rstrip(".").lower()
    return h != ALLOWED and all(c.isalnum() or c in ".-:" for c in h)


def main() -> None:
    node = c_node(CORPUS)
    rows = []
    for url in CORPUS:
        hosts = {name: fn(url) for name, fn in CLIENTS.items()} | {"node (WHATWG)": node[url]}
        rows.append({"url": url, "v0.1.0": policy_v010(url), "now": policy_now(url),
                     "clients": hosts})  # fmt: skip
    summary = {}
    for version in ("v0.1.0", "now"):
        allowed = [r for r in rows if r[version]]
        summary[version] = {
            "allowed": len(allowed),
            "bypasses": {
                c: sorted(r["url"] for r in allowed if lands_elsewhere(r["clients"][c]))
                for c in rows[0]["clients"]
            },  # fmt: skip
        }
    result = {"corpus": len(CORPUS), "summary": summary, "rows": rows,
              "versions": {"python": sys.version.split()[0]}}  # fmt: skip
    out = ROOT / "lab/results/bench/url-differential.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=1))
    for version, s in summary.items():
        print(f"policy {version}: {s['allowed']}/{len(CORPUS)} URLs allowed as {ALLOWED}")
        for c, urls in s["bypasses"].items():
            print(f"  {c:<14} {len(urls)} bypass(es) {urls[:3]}")


if __name__ == "__main__":
    main()
