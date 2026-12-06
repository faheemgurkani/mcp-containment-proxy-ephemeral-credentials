import json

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
