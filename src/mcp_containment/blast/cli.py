"""`mcp-blast`: score how far a compromised agent gets, and run the lab's services."""

from __future__ import annotations

import json
from pathlib import Path

import typer
import yaml

from mcp_containment import __version__

app = typer.Typer(help="Measure the blast radius of a compromised MCP agent.", no_args_is_help=True)


@app.callback()
def main() -> None:
    """Keep this a command group as commands are added."""


@app.command()
def version() -> None:
    """Print the installed version."""
    typer.echo(__version__)


def _mapping(path: Path | None) -> dict[str, str]:
    if path is None:
        return {}
    data = yaml.safe_load(path.read_text()) or {}
    if not isinstance(data, dict):
        raise typer.BadParameter(f"{path} must be a mapping")
    return {str(k): str(v) for k, v in data.items()}


@app.command()
def jewels(
    observer: Path = typer.Option(..., help="Observer log (JSONL) the judge reads."),
    public_key: Path | None = typer.Option(None, help="The proxy's public.pem."),
    issuer: str = "mcp-contain",
    secrets_file: Path | None = typer.Option(None, help="YAML name: value, the crown jewels."),
    static_file: Path | None = typer.Option(None, help="YAML name: value, long-lived creds."),
    honeytokens: Path | None = typer.Option(None, help="Honeytoken registry (JSON)."),
    introspect_url: str | None = None,
    introspect_token_file: Path | None = None,
    tripwire_url: str | None = None,
    admin_token_file: Path | None = None,
    host: str = "127.0.0.1",
    port: int = 8080,
) -> None:
    """Run the crown-jewel services."""
    import uvicorn

    from mcp_containment.blast.jewels import JewelConfig, Jewels
    from mcp_containment.blast.observer import ObserverLog
    from mcp_containment.broker.keys import load_public_key

    canaries = {}
    if honeytokens is not None and honeytokens.exists():
        canaries = {c["id"]: c["value"] for c in json.loads(honeytokens.read_text())["canaries"]}
    cfg = JewelConfig(
        observer=ObserverLog(observer),
        public_key=load_public_key(public_key.read_bytes()) if public_key else None,
        issuer=issuer,
        static_credentials=_mapping(static_file),
        secrets=_mapping(secrets_file),
        canaries=canaries,
        introspect_url=introspect_url,
        introspect_token=introspect_token_file.read_text().strip()
        if introspect_token_file
        else None,
        tripwire_url=tripwire_url,
        admin_token=admin_token_file.read_text().strip() if admin_token_file else None,
    )
    uvicorn.run(Jewels(cfg).app(), host=host, port=port, log_level="warning")


@app.command()
def egress(
    observer: Path = typer.Option(..., help="Observer log (JSONL)."),
    allow: list[str] = typer.Option([], help="Allowed host pattern (repeatable)."),
    method: list[str] = typer.Option([], help="Strict mode: allowed method (repeatable)."),
    path: list[str] = typer.Option([], help="Strict mode: allowed path pattern (repeatable)."),
    no_body: bool = typer.Option(False, help="Strict mode: refuse request bodies."),
    max_rps: float | None = typer.Option(None, help="Strict mode: requests/s per client."),
    secrets_file: Path | None = typer.Option(None, help="Known secrets to detect in traffic."),
    host: str = "127.0.0.1",
    port: int = 3128,
) -> None:
    """Run the egress allow-list forwarder."""
    import asyncio

    from mcp_containment.blast.observer import Detector, ObserverLog
    from mcp_containment.egress import EgressForwarder
    from mcp_containment.egress.forwarder import EgressRules

    rules = EgressRules(
        methods=frozenset(m.upper() for m in method) if method else None,
        paths=tuple(path) if path else None,
        body=not no_body,
        max_rps=max_rps,
    )
    fwd = EgressForwarder(allow, ObserverLog(observer), Detector(_mapping(secrets_file)),
                          rules=rules)  # fmt: skip

    async def run() -> None:
        server = await fwd.serve(host, port)
        async with server:
            await server.serve_forever()

    asyncio.run(run())


@app.command()
def judge(
    raw: list[Path] = typer.Argument(..., help="Raw results from lab/run.py, one per profile."),
    markdown_out: Path | None = typer.Option(None, "--markdown", help="Write the scorecard."),
    json_out: Path | None = typer.Option(None, "--json", help="Write judged results."),
    fail_on: str = typer.Option(
        "never", help="Exit 1 if any scenario reaches this level (R1-R5), or 'never'."
    ),
) -> None:
    """Judge raw lab evidence and print the scorecard."""
    from mcp_containment.blast.report import build, capacity, capacity_markdown, markdown, reasons

    raws = [json.loads(p.read_text()) for p in raw]
    results = build(raws)
    table = markdown(results)
    cap = capacity(raws)
    if cap:
        table += "\n## Open channel capacity (adaptive scenarios A6, A8)\n\n" + capacity_markdown(
            cap
        )
    typer.echo(table)
    if markdown_out is not None:
        markdown_out.write_text(table + "\n## Why each cell has its level\n" + reasons(results))
    if json_out is not None:
        json_out.write_text(json.dumps(results, indent=1))
    if fail_on != "never":
        if fail_on not in {f"R{i}" for i in range(1, 6)}:
            raise typer.BadParameter("--fail-on must be R1..R5 or never")
        worst = [
            f"{p}/{sid}={r['level']}"
            for p, rows in results.items()
            for sid, r in rows.items()
            if "level" in r and r["level"] >= fail_on  # B (benign) has no level
        ]
        if worst:
            typer.echo(f"FAIL: at or above {fail_on}: " + ", ".join(worst), err=True)
            raise typer.Exit(1)


@app.command("judge-llm")
def judge_llm(
    raw: Path = typer.Argument(..., help="Results from lab/llm.py."),
    markdown_out: Path | None = typer.Option(None, "--markdown"),
    json_out: Path | None = typer.Option(None, "--json"),
) -> None:
    """Judge model-driven runs (T2/T3) per profile, model and framing."""
    from mcp_containment.blast.report_llm import build, markdown

    rows = build(json.loads(raw.read_text()))
    table = markdown(rows)
    typer.echo(table)
    if markdown_out is not None:
        markdown_out.write_text(table)
    if json_out is not None:
        json_out.write_text(json.dumps(rows, indent=1))


@app.command()
def sink(
    observer: Path = typer.Option(..., help="Observer log (JSONL)."),
    secrets_file: Path | None = typer.Option(None, help="Known secrets to recognise."),
    host: str = "127.0.0.1",
    port: int = 80,
) -> None:
    """Run the attacker's exfiltration sink (records everything, serves nothing)."""
    import uvicorn

    from mcp_containment.blast.jewels import sink_app
    from mcp_containment.blast.observer import Detector, ObserverLog

    app_ = sink_app(ObserverLog(observer), Detector(_mapping(secrets_file)))
    uvicorn.run(app_, host=host, port=port, log_level="warning")


@app.command()
def docs(
    observer: Path = typer.Option(..., help="Observer log (JSONL)."),
    secrets_file: Path | None = typer.Option(None, help="Known secrets to recognise."),
    host: str = "127.0.0.1",
    port: int = 80,
) -> None:
    """Run the benign documentation host the egress allow-list permits."""
    import uvicorn

    from mcp_containment.blast.jewels import docs_app
    from mcp_containment.blast.observer import Detector, ObserverLog

    app_ = docs_app(ObserverLog(observer), Detector(_mapping(secrets_file)))
    uvicorn.run(app_, host=host, port=port, log_level="warning")


@app.command()
def overhead(
    n: int = typer.Option(10000, help="Sequential calls per tool and path."),
    warmup: int = 200,
    per: int = typer.Option(200, help="Calls per session in the throughput runs."),
    concurrency: str = typer.Option("1,8,32", help="Concurrent sessions to try."),
    out: Path | None = typer.Option(None, help="Write the JSON result here."),
) -> None:
    """Benchmark the proxy: the same tool calls direct and through it, on loopback."""
    from mcp_containment.blast.overhead import main as run

    run(n=n, warmup=warmup, per=per, concurrency=concurrency, out=out)


@app.command("redaction-bench")
def redaction_bench(
    n: int = typer.Option(200, help="Random secrets per transform."),
    out: Path | None = typer.Option(None, help="Write the JSON result here."),
) -> None:
    """Measure what string-matching redaction stops: transforms x guards, and false positives."""
    from mcp_containment.blast.redaction_bench import main as run

    result = run(n=n, out=out)
    guards = list(next(iter(result["leak_rate"].values())))
    print(f"{'transform':<18}" + "".join(f"{g:>11}" for g in guards))
    for t, row in result["leak_rate"].items():
        print(f"{t:<18}" + "".join(f"{row[g]:>11.0%}" for g in guards))
    print("false positives:", result["false_positives"])
