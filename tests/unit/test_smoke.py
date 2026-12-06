from typer.testing import CliRunner

from mcp_containment import __version__
from mcp_containment.blast.cli import app as blast_app
from mcp_containment.cli import app as contain_app


def test_both_clis_report_the_package_version():
    runner = CliRunner()
    for app in (contain_app, blast_app):
        result = runner.invoke(app, ["version"])
        assert result.exit_code == 0
        assert result.output.strip() == __version__
