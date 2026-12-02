"""Click CLI: serve, check, setup, version and global --version/--config."""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

import click

from .__about__ import __author__, __email__, __license__, __title__, __version__
from .config import AppConfig, ConfigError, load_config
from .setup_tools import check_tools, setup_guidance

VERSION_TEXT = f"{__title__} {__version__}\nAuthor: {__author__} <{__email__}>\nLicense: {__license__}"


def _config(ctx: click.Context) -> AppConfig:
    try:
        return load_config(ctx.obj.get("config"))
    except (ConfigError, OSError) as exc:
        raise click.ClickException(str(exc)) from exc


@click.group()
@click.version_option(__version__, message=VERSION_TEXT)
@click.option("--config", "config_path", type=click.Path(path_type=Path, dir_okay=False),
              help="Select config.yaml; relative tool paths resolve beside this file.")
@click.pass_context
def main(ctx: click.Context, config_path: Path | None) -> None:
    """WinArch-MCP: Windows binary inspection and architecture analysis."""
    ctx.ensure_object(dict)
    ctx.obj["config"] = config_path


@main.command()
@click.option("--transport", type=click.Choice(["stdio", "sse"]), default="stdio", show_default=True)
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8765, type=click.IntRange(1, 65535), show_default=True)
@click.pass_context
def serve(ctx: click.Context, transport: str, host: str, port: int) -> None:
    """Start the MCP server; stdio reserves stdout for JSON-RPC only."""
    logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    config = _config(ctx)
    from .server import run_server
    try:
        run_server(transport=transport, host=host, port=port, config=config)
    except (ValueError, RuntimeError, OSError) as exc:
        raise click.ClickException(str(exc)) from exc


@main.command()
@click.pass_context
def check(ctx: click.Context) -> None:
    """Print installed dependency/tool paths and unprobed bridge configuration as JSON."""
    click.echo(json.dumps(check_tools(_config(ctx)), indent=2, ensure_ascii=False))


@main.command()
@click.option("--tool", type=str, help="Show installation guidance for one tool (e.g. ilspycmd).")
@click.pass_context
def setup(ctx: click.Context, tool: str | None) -> None:
    """Create directories and print official installation sources and commands."""
    config = _config(ctx)
    try:
        click.echo(json.dumps(setup_guidance(config, tool), indent=2, ensure_ascii=False))
    except (ValueError, OSError) as exc:
        raise click.ClickException(str(exc)) from exc


@main.command()
def version() -> None:
    """Print the same metadata as --version without requiring config.yaml."""
    click.echo(VERSION_TEXT)


if __name__ == "__main__":
    main()
