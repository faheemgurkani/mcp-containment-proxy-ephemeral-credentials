"""`mcp-contain`: the containment proxy command line. Commands arrive with M2-M5."""

import typer

from mcp_containment import __version__

app = typer.Typer(help="Containment proxy for MCP agents.", no_args_is_help=True)


@app.callback()
def main() -> None:
    """Keep this a command group as commands are added."""


@app.command()
def version() -> None:
    """Print the installed version."""
    typer.echo(__version__)
