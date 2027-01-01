"""Pieces shared by the commands: options, error handling and display."""

import json
import logging
import os
import re
from collections.abc import Callable, Iterator
from contextlib import contextmanager, nullcontext
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Annotated, TextIO

import typer
from pydantic import JsonValue, ValidationError
from rich.console import Console
from rich.text import Text

from maat_vuln.engine import fetch_snapshot
from maat_vuln.feeds import FetchError
from maat_vuln.models import PRIORITIES, Priority, VexStatement
from maat_vuln.snapshot import (
    Snapshot,
    SnapshotError,
    latest_snapshot,
    load_snapshot,
)
from maat_vuln.vex import load_vex

EXIT_ERROR = 1
VALUE_ERROR_PREFIX = "Value error, "
DISPLAY_TIMESTAMP = "%Y-%m-%dT%H:%M:%SZ"
GREY = "bright_black"
ERROR_STYLE = "bold red"
PRIORITY_STYLES = {
    "CRITICAL": "bold red",
    "HIGH": "dark_orange",
    "MEDIUM": "yellow",
    "LOW": "cyan",
}
UNSCORED = "unscored"
FETCH_STATUS = "Fetching the KEV and EPSS feeds…"
# Hours past which reusing the latest snapshot warns, unless --max-age;
# stale_after in maat.toml replaces it, through ctx.meta under this key.
STALE_AFTER = 24
STALE_AFTER_KEY = "maat_vuln.stale_after"
HOUR = timedelta(hours=1)
# Name of Click's ParameterSource for a value typed on the command line.
COMMAND_LINE = "COMMANDLINE"
# Name Click gives the stream it opens for the '-' file argument.
STDIN_NAME = "<stdin>"
JSON_SUFFIX = ".json"
# UTF-8, skipping the byte order mark some editors and tools write first.
INPUT_ENCODING = "utf-8-sig"
# The library logs under this logger and never configures handlers.
LIBRARY_LOGGER = "maat_vuln"
# C0 and C1 controls and DEL, but for the tab and the newline.
CONTROL_CHARACTERS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
logger = logging.getLogger(__name__)

VexOption = Annotated[
    list[typer.FileText] | None,
    typer.Option(
        "--vex",
        metavar="FILE",
        help="VEX document in a supported format, '-' for stdin; repeat"
        " to combine several.",
    ),
]


class OutputFormat(StrEnum):
    """Output format of a command."""

    TABLE = "table"
    JSON = "json"


FormatOption = Annotated[
    OutputFormat,
    typer.Option(
        "--format",
        metavar="[table|json]",
        envvar="MAAT_FORMAT",
        help="Output format.",
    ),
]


class DocumentError(Exception):
    """An input document cannot be read; the message names its file."""


def printable(text: str) -> str:
    r"""Write control characters as ``\u001b``, so none drives a terminal.

    Scanned names and VEX texts are not trusted, and Rich lets escape
    sequences through. The notation is JSON's own: a JSON document stays
    valid, with the same content.
    """
    return CONTROL_CHARACTERS.sub(lambda c: f"\\u{ord(c[0]):04x}", text)


def message(error: Exception) -> str:
    """Word an error in one line, validation errors as ``field: reason``."""
    if isinstance(error, json.JSONDecodeError):
        return f"invalid JSON input: {error}"
    if isinstance(error, UnicodeDecodeError):
        return (
            f"invalid input, not {error.encoding.upper()} text:"
            f" {error.reason} at position {error.start}"
        )
    if isinstance(error, RecursionError):
        return "nested too deeply"
    if not isinstance(error, ValidationError):
        return str(error)
    # Pydantic's own text spans lines, with its error types and doc URLs.
    return "; ".join(
        ": ".join(
            part
            for part in (
                ".".join(str(loc) for loc in details["loc"]),
                details["msg"].removeprefix(VALUE_ERROR_PREFIX),
            )
            if part
        )
        for details in error.errors(include_url=False)
    )


def print_error(text: str) -> None:
    """Print an error on stderr, after ``Error:`` in red on a terminal."""
    # Soft wrap, so a path or a command copies in one piece.
    Console(stderr=True).print(
        Text.assemble(("Error:", ERROR_STYLE), f" {printable(text)}"),
        soft_wrap=True,
    )


@contextmanager
def fail_cleanly(quiet: bool = False) -> Iterator[None]:
    """Turn expected errors into a message on stderr and exit code 1.

    Args:
        quiet: Exit with code 1 without any message.
    """
    try:
        yield
    except (
        ValidationError,
        SnapshotError,
        FetchError,
        DocumentError,
    ) as error:
        if not quiet:
            print_error(message(error))
        raise typer.Exit(EXIT_ERROR) from error


class _WarningHandler(logging.Handler):
    """Print each warning of the library on stderr."""

    def emit(self, record: logging.LogRecord) -> None:
        """Print the record's message after ``Warning:``."""
        typer.echo(f"Warning: {printable(self.format(record))}", err=True)


@contextmanager
def library_warnings(quiet: bool = False) -> Iterator[None]:
    """Print the library's warnings on stderr while in the block.

    Args:
        quiet: Print nothing, not even through Python's last resort
            handler, which prints warnings no handler takes.
    """
    handler = (
        logging.NullHandler() if quiet else _WarningHandler(logging.WARNING)
    )
    library = logging.getLogger(LIBRARY_LOGGER)
    library.addHandler(handler)
    try:
        yield
    finally:
        library.removeHandler(handler)


def refuse_file_name(vuln_id: str, param_hint: str, advice: str = "") -> None:
    """Refuse a file name given as a vulnerability ID.

    The contract takes any text as an ID, so a file name would come out
    as an unscored vulnerability, without any error.

    Args:
        vuln_id: ID as the user typed it.
        param_hint: Argument the message names.
        advice: What to do instead, ending the message.

    Raises:
        typer.BadParameter: the ID is an existing file, contains a
            slash or ends in ``.json``.
    """
    if (
        "/" in vuln_id
        or vuln_id.lower().endswith(JSON_SUFFIX)
        # Path.is_file raises on a text too long for a file name.
        or os.path.isfile(vuln_id)
    ):
        raise typer.BadParameter(
            f"'{printable(vuln_id)}' is a file name, not a vulnerability"
            f" ID{advice}",
            param_hint=param_hint,
        )


def read_text(stream: TextIO) -> str:
    """Read an input as UTF-8 whatever the locale, without its BOM.

    Raises:
        DocumentError: the input is not UTF-8.
    """
    try:
        # The stream itself decodes with the locale's encoding.
        return stream.buffer.read().decode(INPUT_ENCODING)
    except UnicodeDecodeError as error:
        msg = f"{stream.name}: {message(error)}"
        raise DocumentError(msg) from error


def read_document[T](
    document: typer.FileText, load: Callable[[JsonValue], list[T]]
) -> list[T]:
    """Parse a JSON document and read what it holds with ``load``.

    Raises:
        DocumentError: the document is not UTF-8 or not JSON, holds a
            number or a nesting too large to read, or ``load`` finds it
            invalid or in no supported format.
    """
    try:
        return load(json.loads(read_text(document)))
    # ValueError covers JSONDecodeError, FormatError, ValidationError and
    # an integer of more digits than Python converts.
    except (ValueError, RecursionError) as error:
        msg = f"{document.name}: {message(error)}"
        raise DocumentError(msg) from error


def read_vex(documents: list[typer.FileText]) -> list[VexStatement]:
    """Read the statements of every --vex document, in order.

    Raises:
        typer.BadParameter: stdin given twice as --vex.
        DocumentError: a VEX document cannot be read.
    """
    if [document.name for document in documents].count(STDIN_NAME) > 1:
        raise typer.BadParameter(
            "'-' (stdin) can be given only once", param_hint="--vex"
        )
    statements: list[VexStatement] = []
    for document in documents:
        found = read_document(document, load_vex)
        logger.info("VEX statements from %s: %d", document.name, len(found))
        statements += found
    return statements


def fetch_with_status(root: Path, status: bool = True) -> Snapshot:
    """Fetch a new snapshot, under a spinner on stderr if ``status``.

    Rich shows the spinner on a terminal only, and erases it once done.

    Raises:
        FetchError: a feed could not be fetched.
        SnapshotError: the snapshot could not be written.
    """
    with (
        Console(stderr=True).status(FETCH_STATUS) if status else nullcontext()
    ):
        return fetch_snapshot(root)


def resolve_snapshot(
    ctx: typer.Context,
    snapshot_id: str | None,
    refresh: bool,
    max_age: int | None = None,
    quiet: bool = False,
    verbose: bool = False,
) -> Snapshot:
    """Load the requested snapshot, else the latest, else fetch one.

    Reusing the latest snapshot warns on stderr when it is older than
    ``stale_after`` from the config file, unless ``max_age`` is given.

    Args:
        snapshot_id: Snapshot to load, given by ``--snapshot``.
        refresh: Fetch a new snapshot, as ``--refresh`` asks.
        ctx: Context of the command, holding the snapshot directory.
        max_age: Reuse the latest snapshot only if younger than this
            many hours, as ``--max-age`` or ``MAAT_MAX_AGE`` asks.
        quiet: Leave out the stale snapshot warning and the spinner.
        verbose: Leave out the spinner, as the steps show progress.

    Raises:
        typer.BadParameter: --snapshot, --refresh and a typed
            --max-age are combined.
        SnapshotError: the snapshot is unknown or inconsistent, or the
            cache cannot be read or written.
        FetchError: a feed could not be fetched.
    """
    if snapshot_id is not None and refresh:
        raise typer.BadParameter(
            "cannot be combined with --snapshot", param_hint="'--refresh'"
        )
    # A max_age not typed gives way to --snapshot and --refresh, as
    # flags beat variables.
    if (
        max_age is not None
        and (snapshot_id is not None or refresh)
        and ctx.get_parameter_source("max_age").name == COMMAND_LINE
    ):
        raise typer.BadParameter(
            "cannot be combined with --snapshot or --refresh",
            param_hint="'--max-age'",
        )
    root = ctx.obj
    status = not (quiet or verbose)
    if snapshot_id is not None:
        logger.info("Loading snapshot %s, given by --snapshot", snapshot_id)
        return load_snapshot(snapshot_id, root)
    if refresh:
        logger.info("Fetching a new snapshot, as --refresh asks")
        return fetch_with_status(root, status)
    logger.info("Looking for the latest snapshot in %s", root)
    if (snapshot := latest_snapshot(root)) is not None:
        age = datetime.now(UTC) - snapshot.manifest.created_at
        # Any number of hours compares; a timedelta of them may overflow.
        if max_age is not None and age / HOUR >= max_age:
            logger.info(
                "The latest snapshot is %d hours old, not younger than"
                " --max-age: fetching a new one",
                age // HOUR,
            )
            return fetch_with_status(root, status)
        logger.info(
            "Using the latest snapshot %s, created %s",
            snapshot.manifest.snapshot_id,
            timestamp(snapshot.manifest.created_at),
        )
        stale = age / HOUR > ctx.meta[STALE_AFTER_KEY]
        if max_age is None and stale and not quiet:
            typer.echo(
                # A blank line first, as the report starts with one.
                f"\nWarning: the latest snapshot is {age // HOUR} hours old;"
                " use --refresh or --max-age HOURS for fresher feeds.",
                err=True,
            )
        return snapshot
    logger.info("No snapshot in the cache: fetching a new one")
    return fetch_with_status(root, status)


def priority_label(priority: Priority | None) -> str:
    """Name a priority with its P1-P4 indicator, e.g. ``CRITICAL (P1)``."""
    if priority is None:
        return UNSCORED
    return f"{priority} (P{PRIORITIES.index(priority) + 1})"


def timestamp(moment: datetime) -> str:
    """Format a moment as RFC 3339 UTC to the second, for display."""
    return f"{moment.astimezone(UTC):{DISPLAY_TIMESTAMP}}"


def print_fields(
    console: Console,
    fields: list[tuple[str, Text]],
    indent: str = "",
    width: int | None = None,
) -> None:
    """Print aligned label/value lines, one field per line.

    Values are of a single style: spans inside them are lost.
    ``width`` sets the label column, to align several blocks of fields;
    by default it fits the longest label.
    """
    width = width or max(len(label) for label, _ in fields) + 2
    for label, value in fields:
        # Soft wrap: Rich never breaks a long URL, path or hash, so the
        # terminal wraps it on screen and it still copies in one piece.
        console.print(
            Text(indent)
            + Text(label.ljust(width), "bold")
            + Text(printable(value.plain), value.style),
            soft_wrap=True,
        )
