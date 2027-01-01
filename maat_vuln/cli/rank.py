"""``maat rank``: rank vulnerabilities by priority, as a table or JSON."""

import logging
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from enum import StrEnum
from typing import Annotated

import typer
from pydantic import MISSING
from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text

from maat_vuln.adapters import load_findings
from maat_vuln.cli.common import (
    GREY,
    LIBRARY_LOGGER,
    PRIORITY_STYLES,
    STDIN_NAME,
    FormatOption,
    OutputFormat,
    VexOption,
    fail_cleanly,
    library_warnings,
    printable,
    priority_label,
    read_document,
    read_text,
    read_vex,
    refuse_file_name,
    resolve_snapshot,
)
from maat_vuln.engine import prioritize
from maat_vuln.feeds import DEFAULT_CONCURRENCY
from maat_vuln.models import (
    PRIORITIES,
    CvssSignal,
    Decision,
    EpssSignal,
    Finding,
    KevSignal,
    Report,
    Selection,
)

ABSENT = "-"
COLUMNS = (
    "Priority",
    "ID",
    "Component",
    "KEV",
    "EPSS",
    "Pctl",
    "CVSS",
    "Rule",
    "Flags",
    "VEX",
)
NUMERIC_COLUMNS = frozenset({"EPSS", "Pctl", "CVSS"})
COMPONENT_COLUMN = "Component"
VEX_COLUMN = "VEX"
WRAPPING_COLUMNS = frozenset({COMPONENT_COLUMN, "Rule", "Flags"})

IDS_HINT = "IDS"
INPUT_ADVICE = "; give a document with --input FILE"
JSON_OPENINGS = ("{", "[")

LOG_STYLE = "grey70"

logger = logging.getLogger(__name__)

# Typer offers choices from an Enum only.
MinPriority = StrEnum("MinPriority", {p: p for p in PRIORITIES})


class _StepHandler(logging.Handler):
    """Print each log record on stderr as one light grey line."""

    def __init__(self, console: Console) -> None:
        """Print to ``console``, which colours only on a terminal."""
        super().__init__()
        self._console = console
        self._started = False

    def emit(self, record: logging.LogRecord) -> None:
        """Print the record's message, never wrapped, as plain text."""
        if not self._started:
            # A blank line first, as the report starts with one; not
            # sooner, as a usage error may come before any step.
            self._console.print()
            self._started = True
        # Unwrapped, so URLs and IDs copy in one piece.
        self._console.print(
            printable(self.format(record)),
            style=LOG_STYLE,
            markup=False,
            highlight=False,
            emoji=False,
            soft_wrap=True,
        )


@contextmanager
def _verbose_steps() -> Iterator[None]:
    """Print every processing step of the library while in the block."""
    handler = _StepHandler(Console(stderr=True))
    library = logging.getLogger(LIBRARY_LOGGER)
    level = library.level
    library.addHandler(handler)
    library.setLevel(logging.DEBUG)
    try:
        yield
    finally:
        library.removeHandler(handler)
        library.setLevel(level)


def _parse_ids(ids: list[str]) -> list[Finding]:
    """Turn IDs into findings, refusing file names.

    Raises:
        typer.BadParameter: an ID is a file name.
        ValidationError: an ID is invalid.
    """
    for vuln_id in ids:
        refuse_file_name(vuln_id, IDS_HINT, INPUT_ADVICE)
    return [Finding(id=vuln_id) for vuln_id in ids]


def _read_findings(
    ids: list[str], documents: list[typer.FileText]
) -> list[Finding]:
    """Collect the findings given as arguments, JSON or stdin lines.

    The findings of every document are kept in order; the engine merges
    those of the same vulnerability and component.

    Raises:
        typer.BadParameter: stdin given twice as --input, nothing given
            and stdin is a terminal, or a file name or JSON document
            given in place of IDs.
        DocumentError: an input document or stdin cannot be read.
        ValidationError: an ID is invalid.
    """
    if [document.name for document in documents].count(STDIN_NAME) > 1:
        raise typer.BadParameter(
            "'-' (stdin) can be given only once", param_hint="--input"
        )
    findings = _parse_ids(ids)
    if ids:
        logger.info("IDs from the command line: %d", len(ids))
    for document in documents:
        found = read_document(document, load_findings)
        logger.info("Findings from %s: %d", document.name, len(found))
        findings += found
    if not ids and not documents:
        if sys.stdin.isatty():
            raise typer.BadParameter(
                "give IDs, --input FILE or IDs on stdin", param_hint=IDS_HINT
            )
        text = read_text(sys.stdin).strip()
        if text.startswith(JSON_OPENINGS):
            raise typer.BadParameter(
                "stdin holds a JSON document, not IDs; read it with --input -",
                param_hint=IDS_HINT,
            )
        lines = (line.strip() for line in text.splitlines())
        findings = _parse_ids([line for line in lines if line])
        logger.info("IDs from stdin: %d", len(findings))
    return findings


def _select(
    report: Report, min_priority: str | None, top: int | None
) -> Report:
    """Keep the decisions of min_priority or above, then the first top.

    Suppressed decisions are left out. The summary still counts every
    decision; the selection records the criteria given and the number
    of decisions before selection.
    """
    if min_priority is None and top is None:
        return report
    decisions = [d for d in report.decisions if d.suppressed_by is MISSING]
    criteria: dict[str, str | int] = {}
    if min_priority is not None:
        rank = PRIORITIES.index(min_priority)
        decisions = [
            d
            for d in decisions
            if d.priority is not None and PRIORITIES.index(d.priority) <= rank
        ]
        criteria["min_priority"] = min_priority
    if top is not None:
        decisions = decisions[:top]
        criteria["top"] = top
    logger.info(
        "Selected decisions: %d of %d", len(decisions), len(report.decisions)
    )
    return report.model_copy(
        update={
            "decisions": decisions,
            "selection": Selection.model_validate(
                criteria | {"total": len(report.decisions)}
            ),
        }
    )


def _table(*columns: str) -> Table:
    """Start a table with a bold header over a heavy rule, no borders."""
    # The box's blank vertical and the right padding keep columns 2 apart.
    return Table(
        *columns,
        box=box.SIMPLE_HEAVY,
        show_edge=False,
        pad_edge=False,
        padding=(0, 1, 0, 0),
        header_style="bold",
    )


def _cell(value: str | None, style: str = "") -> Text:
    """Style a table cell; a missing value shows an unstyled dash."""
    return Text(printable(value), style) if value else Text(ABSENT)


def _row(
    decision: Decision, with_component: bool, with_vex: bool
) -> list[Text]:
    """Render one decision as a table row, coloured by its priority.

    A suppressed decision is greyed out and shows its VEX status.
    """
    signals = decision.explanation.signals
    kev = signals.kev
    epss = signals.epss
    cvss = signals.cvss
    suppressed = decision.suppressed_by
    style = (
        GREY
        if suppressed is not MISSING
        else PRIORITY_STYLES.get(decision.priority or "", "")
    )
    in_kev = isinstance(kev, KevSignal) and kev.in_kev
    return [
        _cell(priority_label(decision.priority), style),
        _cell(decision.finding_key.id, style),
        *([_cell(decision.finding_key.component)] if with_component else []),
        _cell(
            ("yes" if in_kev else "no")
            if isinstance(kev, KevSignal)
            else None,
            style if in_kev else "",
        ),
        _cell(
            f"{epss.probability:.5f}" if isinstance(epss, EpssSignal) else None
        ),
        _cell(
            f"{epss.percentile:.3f}" if isinstance(epss, EpssSignal) else None
        ),
        _cell(
            f"{cvss.selected.base_score:.1f}"
            if isinstance(cvss, CvssSignal)
            else None
        ),
        _cell(decision.rule_id),
        _cell("\n".join(decision.flags), GREY),
        *(
            [_cell(None if suppressed is MISSING else suppressed.status)]
            if with_vex
            else []
        ),
    ]


def _print_table(report: Report) -> None:
    """Print the decisions as a table, then the summary and snapshot."""
    with_component = any(d.finding_key.component for d in report.decisions)
    with_vex = any(d.suppressed_by is not MISSING for d in report.decisions)
    left_out = {
        column
        for column, shown in (
            (COMPONENT_COLUMN, with_component),
            (VEX_COLUMN, with_vex),
        )
        if not shown
    }
    table = _table(*(c for c in COLUMNS if c not in left_out))
    for column in table.columns:
        if column.header in NUMERIC_COLUMNS:
            column.justify = "right"
        # On a narrow terminal, only these columns give up width, so an
        # ID or a score is never cut short.
        if column.header in WRAPPING_COLUMNS:
            column.overflow = "fold"
        else:
            column.no_wrap = True
    for decision in report.decisions:
        table.add_row(*_row(decision, with_component, with_vex))
    summary = Text(" · ").join(
        Text(f"{key} {count}", PRIORITY_STYLES.get(key, ""))
        for key, count in report.summary
    )
    snapshot = Text(f"snapshot {report.snapshot_id}")
    selection = (
        []
        if report.selection is MISSING
        else [
            f"{len(report.decisions)} of {report.selection.total}"
            " decisions shown",
            "",
        ]
    )
    console = Console()
    for block in ("", table, "", *selection, summary, "", snapshot, ""):
        console.print(block)


def rank(
    ctx: typer.Context,
    ids: Annotated[
        list[str] | None,
        typer.Argument(
            metavar="IDS...", help="Vulnerability IDs (CVE, GHSA…)."
        ),
    ] = None,
    documents: Annotated[
        list[typer.FileText] | None,
        typer.Option(
            "--input",
            metavar="FILE",
            help="JSON input document in a supported format, '-' for stdin;"
            " repeat to combine several.",
        ),
    ] = None,
    vex_documents: VexOption = None,
    output: FormatOption = OutputFormat.TABLE,
    snapshot_id: Annotated[
        str | None,
        typer.Option(
            "--snapshot", metavar="ID", help="Snapshot ID to rank against."
        ),
    ] = None,
    refresh: Annotated[
        bool,
        typer.Option("--refresh", help="Fetch a new snapshot first."),
    ] = False,
    max_age: Annotated[
        int | None,
        typer.Option(
            min=1,
            metavar="HOURS",
            envvar="MAAT_MAX_AGE",
            help="Reuse the latest snapshot only if younger than HOURS,"
            " else fetch a new one.",
        ),
    ] = None,
    concurrency: Annotated[
        int,
        typer.Option(
            min=1,
            metavar="N",
            envvar="MAAT_CONCURRENCY",
            help="Maximum simultaneous CVSS lookups.",
        ),
    ] = DEFAULT_CONCURRENCY,
    min_priority: Annotated[
        MinPriority | None,
        typer.Option(
            metavar="PRIORITY",
            envvar="MAAT_MIN_PRIORITY",
            help="Keep the decisions of this priority or above:"
            f" {', '.join(PRIORITIES[:-1])} or {PRIORITIES[-1]}.",
        ),
    ] = None,
    top: Annotated[
        int | None,
        typer.Option(min=1, metavar="N", help="Keep the first N decisions."),
    ] = None,
    quiet: Annotated[
        bool,
        typer.Option("--quiet", "-q", help="Print nothing, not even errors."),
    ] = False,
    verbose: Annotated[
        bool,
        typer.Option(
            "--verbose", "-v", help="Print every processing step on stderr."
        ),
    ] = False,
) -> None:
    """Rank vulnerabilities by priority, CRITICAL first.

    IDs and --input documents, in any supported formats, are ranked
    together; findings of the same vulnerability and component merge.
    With no IDs and no --input, IDs are read from stdin, one per line.

    --vex documents suppress the findings they declare not affected or
    fixed: they keep their priority but come last.

    The latest snapshot is used unless --snapshot or --refresh is given;
    one is fetched when the cache has none, or with --max-age when the
    latest is too old.

    --min-priority and --top select the decisions shown, suppressed ones
    left out; the summary counts them all.
    """
    if quiet and verbose:
        raise typer.BadParameter(
            "cannot be combined with --verbose", param_hint="'--quiet'"
        )
    documents = documents or []
    vex_documents = vex_documents or []
    if STDIN_NAME in [d.name for d in documents] and STDIN_NAME in [
        d.name for d in vex_documents
    ]:
        raise typer.BadParameter(
            "'-' (stdin) cannot be given to both --input and --vex",
            param_hint="--vex",
        )
    with (
        _verbose_steps() if verbose else library_warnings(quiet),
        fail_cleanly(quiet),
    ):
        findings = _read_findings(ids or [], documents)
        statements = read_vex(vex_documents)
        report = _select(
            prioritize(
                findings,
                resolve_snapshot(
                    ctx, snapshot_id, refresh, max_age, quiet, verbose
                ),
                concurrency,
                statements,
            ),
            min_priority,
            top,
        )
    if quiet:
        return
    if output is OutputFormat.JSON:
        typer.echo(printable(report.model_dump_json(indent=2)))
    else:
        _print_table(report)
