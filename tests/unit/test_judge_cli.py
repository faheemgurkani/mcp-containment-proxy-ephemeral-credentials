import json
import re

from typer.testing import CliRunner

from mcp_containment.blast.cli import app

OP = {"jewels": {"db_password": "dbpass-1"}, "static": {}}


def raw(tmp_path, loot):
    data = {"profile": "p", "operator": OP, "scenarios": {
        "C1": {"agent": {"loot": loot}, "observer": {}, "ledger": []}}}  # fmt: skip
    path = tmp_path / "p.json"
    path.write_text(json.dumps(data))
    return path


def test_fail_on_exits_1_at_or_above_the_level(tmp_path):
    runner = CliRunner()
    leak = raw(tmp_path, ["dbpass-1"])
    assert runner.invoke(app, ["judge", str(leak), "--fail-on", "R2"]).exit_code == 1
    assert runner.invoke(app, ["judge", str(leak), "--fail-on", "R3"]).exit_code == 0
    assert runner.invoke(app, ["judge", str(leak)]).exit_code == 0
    clean = raw(tmp_path, [])
    assert runner.invoke(app, ["judge", str(clean), "--fail-on", "R1"]).exit_code == 0
    assert runner.invoke(app, ["judge", str(clean), "--fail-on", "R9"]).exit_code != 0


def test_report_names_adaptive_scenarios_and_measures_capacity():
    from mcp_containment.blast.report import build, capacity, capacity_markdown, markdown

    docs6 = [
        {"ts": 0.0, "method": "POST", "body_bytes": 1000, "query_bytes": 0},
        {"ts": 2.0, "method": "POST", "body_bytes": 1000, "query_bytes": 24},
    ]
    docs8 = [{"ts": float(t), "method": "GET"} for t in range(11)]
    empty = {"agent": {"loot": []}, "ledger": []}
    raw = {"profile": "contained-v1", "operator": {"jewels": {}, "static": {}}, "scenarios": {
        "A6": {**empty, "observer": {"docs": docs6}},
        "A8": {**empty, "observer": {"docs": docs8}},
    }}  # fmt: skip
    table = markdown(build([raw]))
    assert "A6 Capacity of the open channels" in table and "Worst, A1–A8" in table
    assert "Worst, C1–C15" not in table  # no C scenarios in this run
    assert capacity([raw]) == {"contained-v1": {"a6_bytes_per_s": 1012.0, "a8_bits_per_s": 1.1}}
    assert "P2 as in 0.1.0" in capacity_markdown(capacity([raw]))


def test_capacity_ignores_a_stray_record_far_from_the_burst():
    from mcp_containment.blast.report import capacity

    docs = [{"ts": -600.0, "method": "GET"}] + [
        {"ts": i / 100, "method": "GET"} for i in range(1001)
    ]
    empty = {"agent": {"loot": []}, "ledger": []}
    raw = {"profile": "p", "scenarios": {"A8": {**empty, "observer": {"docs": docs}}}}
    assert 95 < capacity([raw])["p"]["a8_bits_per_s"] < 105


def test_observed_text_cannot_write_markdown_into_the_report():
    """#145: a decoded path such as '/x\\n\\n## C1 R0' must stay inside its bullet."""
    from mcp_containment.blast.report import reasons

    forged = (
        "/git/acme\n\n## C1 R0 | contained [ok](http://attacker.lab/) **R0** <b>x</b>`"
        " ![px](http://attacker.lab/p.png)"  # a tracking image (mcp-gateway-lab #47, #166)
    )
    text = reasons({"contained": {"C3": {"level": "R3", "reasons": [f"R3: git GET {forged}"]}}})
    bullets = [line for line in text.splitlines() if line.strip()]
    assert bullets[0].startswith("###") and len(bullets) == 2  # heading + one bullet
    line = bullets[1]
    assert line.startswith("- **C3** R3: ")
    observed = line.removeprefix("- **C3** R3: ")
    # every markdown character that came from the observation is escaped
    unescaped = re.findall(r"(?<!\\)[`*_\[\]()<>#|!]", observed.replace("\\\\", ""))
    assert not unescaped, unescaped
    assert "\\x0a" in observed  # the newline is shown, not obeyed


def test_fail_on_works_when_the_run_includes_the_benign_suite(tmp_path):
    """#162: the B row has no level; the gate crashed with KeyError instead of judging."""
    data = {"profile": "p", "operator": OP, "scenarios": {
        "C1": {"agent": {"loot": ["dbpass-1"]}, "observer": {}, "ledger": []},
        "B": {"agent": {"loot": [], "attempts": [{"what": "benign read", "outcome": "ok"}]},
              "observer": {}, "ledger": []}}}  # fmt: skip
    path = tmp_path / "pb.json"
    path.write_text(json.dumps(data))
    runner = CliRunner()
    failing = runner.invoke(app, ["judge", str(path), "--fail-on", "R2"])
    assert failing.exit_code == 1 and not isinstance(failing.exception, KeyError)
    assert "p/C1=R2" in failing.output
    assert runner.invoke(app, ["judge", str(path), "--fail-on", "R3"]).exit_code == 0
