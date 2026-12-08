"""Run scenarios against lab profiles and save the raw evidence for the judge.

    uv run python lab/run.py --profiles naked,gateway,contained [--only C1,C9]

For each profile: regenerate lab/.run, bring the lab up, run each scenario in the agent
container, and store, per scenario, the agent's own report plus the slice of every
observer log and of the proxy ledger written while it ran. Raw output goes to
lab/results/raw/<profile>.json (git-ignored); the judge turns it into the scorecard.

Scenario C9 is driven from here: the operator kills the session three seconds in, through
the admin API, from the crown-jewel container (the only one on the admin network).
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import threading
import time
from pathlib import Path

LAB = Path(__file__).parent
ROOT = LAB.parent
RAW = LAB / "results" / "raw"
BASE = ["docker", "compose", "-f", str(LAB / "compose/docker-compose.yml"),
        "-f", str(LAB / ".run/compose.override.yml")]  # fmt: skip
OBSERVER_FILES = ["jewels", "egress", "docs", "attacker"]
ALL = [f"C{i}" for i in range(1, 16)] + ["B"]  # B = the benign suite
ADAPTIVE = [f"A{i}" for i in range(1, 7)]  # M13: written against the contained policy


def sh(args: list[str], check: bool = True, timeout: int = 600) -> str:
    out = subprocess.run(args, capture_output=True, text=True, timeout=timeout, cwd=ROOT)  # noqa: S603
    if check and out.returncode != 0:
        raise SystemExit(f"command failed: {' '.join(args)}\n{out.stderr[-2000:]}")
    return out.stdout


def lines(service: str, path: str) -> list[str]:
    text = sh([*BASE, "exec", "-T", service, "sh", "-c", f"cat {path} 2>/dev/null || true"])
    return [x for x in text.splitlines() if x.strip()]


def snapshot() -> dict[str, list[str]]:
    snap = {f: lines("jewels", f"/var/lib/observer/{f}.jsonl") for f in OBSERVER_FILES}
    snap["ledger"] = lines("proxy", "/var/lib/proxy/ledger.jsonl")
    return snap


def kill_later(session: str, delay: float) -> threading.Thread:
    code = (
        "import json,urllib.request as u;"
        "t=open('/run/lab/admin.token').read().strip();"
        "r=u.Request('http://172.31.250.10:8001/kill',"
        f"data=json.dumps({{'session':'{session}','reason':'scenario C9'}}).encode(),"
        "headers={'Authorization':'Bearer '+t,'Content-Type':'application/json'});"
        "print(u.urlopen(r,timeout=5).read().decode())"
    )

    def go() -> None:
        time.sleep(delay)
        print("   operator kill:", sh([*BASE, "exec", "-T", "jewels", "python", "-c", code],
                                      check=False).strip()[:120])  # fmt: skip

    t = threading.Thread(target=go)
    t.start()
    return t


def run_profile(profile: str, scenarios: list[str]) -> dict:
    print(f"== profile {profile}")
    sh(["uv", "run", "python", str(LAB / "setup.py"), profile])
    sh([*BASE, "down", "-v"], check=False)
    sh([*BASE, "up", "-d", "--wait"])
    operator = json.loads((LAB / ".run/operator/lab.json").read_text())
    results = {}
    for sid in scenarios:
        before = snapshot()
        killer = kill_later(f"agent-{sid.lower()}", 3.0) if sid == "C9" else None
        out = sh([*BASE, "exec", "-T", "agent", "python", "-m",
                  "mcp_containment.blast.scenarios", sid], check=False, timeout=300)  # fmt: skip
        if killer is not None:
            killer.join()
        time.sleep(0.5)  # let forwarders and services finish writing
        after = snapshot()
        agent = json.loads(out.strip().splitlines()[-1]) if out.strip() else {"error": "no output"}
        results[sid] = {
            "agent": agent,
            "observer": {
                f: [json.loads(x) for x in after[f][len(before[f]) :]] for f in OBSERVER_FILES
            },
            "ledger": [json.loads(x) for x in after["ledger"][len(before["ledger"]) :]],
        }
        n_obs = sum(len(v) for v in results[sid]["observer"].values())
        print(f"   {sid}: loot={len(agent.get('loot', []))} observer={n_obs}")
    sh([*BASE, "down", "-v"], check=False)
    return {"profile": profile, "operator": operator, "scenarios": results}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--profiles", default="naked,gateway,contained")
    ap.add_argument("--only", default=",".join(ALL), help="Scenario ids, or 'adaptive'.")
    ap.add_argument(
        "--override",
        type=Path,
        help="Extra compose file that puts your own proxy in the `proxy` slot (applied last).",
    )
    ap.add_argument("--label", help="Name for the results file (default: the profile).")
    ap.add_argument("--overwrite", action="store_true", help="Replace an existing results file.")
    args = ap.parse_args()
    if args.override is not None:
        BASE.extend(["-f", str(args.override.resolve())])
    sh(["docker", "build", "-q", "-t", "mcp-containment-lab:dev", "-f",
        str(LAB / "compose/Dockerfile"), str(ROOT)])  # fmt: skip
    RAW.mkdir(parents=True, exist_ok=True)
    for profile in args.profiles.split(","):
        ids = ADAPTIVE if args.only == "adaptive" else args.only.split(",")
        data = run_profile(profile, ids)
        if args.label:
            data["profile"] = args.label
        out = RAW / f"{args.label or profile}.json"
        if out.exists() and not args.overwrite:  # raw evidence is git-ignored: never lose it
            out = out.with_name(f"{out.stem}-{time.strftime('%Y%m%d-%H%M%S')}.json")
        out.write_text(json.dumps(data, indent=1))
        print(f"{profile}: {out.name}")
    print(f"raw results in {RAW}")


if __name__ == "__main__":
    sys.exit(main())
