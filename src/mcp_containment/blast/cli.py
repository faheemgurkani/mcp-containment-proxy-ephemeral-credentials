"""`mcp-blast`: score how far a compromised agent gets. Commands arrive with M7-M11."""

import typer

from mcp_containment import __version__

app = typer.Typer(help="Measure the blast radius of a compromised MCP agent.", no_args_is_help=True)


@app.callback()
def main() -> None:
    """Keep this a command group as commands are added."""


@app.command()
def version() -> None:
    """Print the installed version."""
    typer.echo(__version__)
