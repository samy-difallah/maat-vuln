"""Command line: ``maat rank``, ``explain``, ``snapshot``, ``formats``.

The CLI stays synchronous and calls the library's sync facades; it is
the only part of Maat that writes to the terminal. Each command lives in
its own module; this one assembles them into the ``maat`` app.
"""

import sys
from importlib.metadata import version
from pathlib import Path
from typing import Annotated

import typer
from typer.core import TyperArgument, TyperGroup

from maat_vuln.cli.config import load_config
from maat_vuln.cli.explain import explain
from maat_vuln.cli.formats import formats
from maat_vuln.cli.rank import rank
from maat_vuln.cli.snapshot import (
    snapshot_fetch,
    snapshot_list,
    snapshot_prune,
    snapshot_rm,
    snapshot_show,
)
from maat_vuln.snapshot import SNAPSHOTS_DIR, default_root

# Typer lists groups after every command.
COMMAND_ORDER = ("rank", "explain", "snapshot", "formats")


class PlainArgument(TyperArgument):
    """An argument shown by its name alone.

    Typer adds braces, a type and ``[required]``, in ways that change
    between its versions; the usage line already says what is required.
    """

    def get_usage_pieces(self, ctx: typer.Context) -> list[str]:
        """Name the argument, in brackets when it is optional."""
        return [self.metavar if self.required else f"[{self.metavar}]"]

    def get_help_record(self, ctx: typer.Context) -> tuple[str, str]:
        """Give the argument's name and description."""
        return self.metavar, self.help


class PlainGroup(TyperGroup):
    """The app's commands, in help order, shown without Typer's additions."""

    def __init__(self, **settings: object) -> None:
        """Adapt the arguments and summaries of the whole command tree."""
        super().__init__(**settings)
        commands = [self]
        # Grows while it is read, to reach the commands of the groups.
        for command in commands:
            commands.extend(getattr(command, "commands", {}).values())
            # Click cuts a long summary with "..."; short help wraps.
            summary = command.help.partition("\n\n")[0]
            command.short_help = " ".join(summary.split())
            for param in command.params:
                if isinstance(param, TyperArgument):
                    # Typer has no setting for the class of an argument.
                    param.__class__ = PlainArgument

    def list_commands(self, ctx: typer.Context) -> list[str]:
        """List the commands in the order of the help."""
        return sorted(super().list_commands(ctx), key=COMMAND_ORDER.index)


# Plain help: Rich help keeps the line breaks of the docstrings and, since
# Typer 0.29, shows <bool> next to every flag. Click caps plain help at 80
# columns; without the cap, only a narrow terminal breaks lines.
app = typer.Typer(
    cls=PlainGroup,
    no_args_is_help=True,
    add_completion=False,
    rich_markup_mode=None,
    context_settings={"max_content_width": sys.maxsize},
)
snapshot_app = typer.Typer(no_args_is_help=True, rich_markup_mode=None)
app.add_typer(
    snapshot_app,
    name="snapshot",
    help="Fetch, list, show or delete feed snapshots.",
)
app.command()(rank)
app.command()(explain)
app.command()(formats)
snapshot_app.command("fetch")(snapshot_fetch)
snapshot_app.command("list")(snapshot_list)
snapshot_app.command("show")(snapshot_show)
snapshot_app.command("prune")(snapshot_prune)
snapshot_app.command("rm")(snapshot_rm)


def print_version(value: bool) -> None:
    """Print ``maat-vuln <version>`` and exit, when ``--version`` is given.

    Args:
        value: Whether ``--version`` was given.

    Raises:
        typer.Exit: Always when ``value`` is true, to skip the command.
    """
    if value:
        typer.echo(f"maat-vuln {version('maat-vuln')}")
        raise typer.Exit


@app.callback()
def main(
    ctx: typer.Context,
    _version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            callback=print_version,
            is_eager=True,
            help="Print the version and exit.",
        ),
    ] = False,
    cache_dir: Annotated[
        Path | None,
        typer.Option(
            metavar="DIR",
            envvar="MAAT_CACHE_DIR",
            file_okay=False,
            help="Cache directory, the user cache if none.",
        ),
    ] = None,
    _config: Annotated[
        Path | None,
        typer.Option(
            "--config",
            metavar="FILE",
            exists=True,
            dir_okay=False,
            # Eager, so that its defaults apply to the options above.
            is_eager=True,
            callback=load_config,
            help="Config file, ./maat.toml if none.",
        ),
    ] = None,
) -> None:
    """Maat: exploitation-driven vulnerability prioritization."""
    # The commands read the snapshot directory from the context object.
    ctx.obj = (
        default_root() if cache_dir is None else cache_dir / SNAPSHOTS_DIR
    )
