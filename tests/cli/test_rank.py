"""Tests for ``maat rank``."""

import codecs
import io
import json
import logging
from pathlib import Path

import pytest
from rich.text import Text
from typer.testing import CliRunner

from maat_vuln.cli import app
from maat_vuln.engine import prioritize
from maat_vuln.feeds import CVSS_LOOKUP_URL, EPSS_URL, KEV_URL
from maat_vuln.models import Report
from maat_vuln.snapshot import (
    CVSS_CACHE_NAME,
    default_root,
    latest_snapshot,
)

IN_KEV = "CVE-2026-106931"
XZ = "CVE-2024-3094"
GHSA = "GHSA-JFH8-C2JP-5V3Q"
INTERNAL = "ACME-SA-2026-001"
PURL = "pkg:deb/debian/xz-utils@5.6.0"
UNKNOWN_SNAPSHOT = "0" * 64
# Click exits with 2 on usage errors.
EXIT_USAGE = 2
NARROW = 80
# ESC and CSI, its one-character form, each starting a sequence.
ESCAPES = "\x1b\x9b"
ESCAPES_SHOWN = r"\u001b\u009b"
MAX_AGE_VARIABLE = "MAAT_MAX_AGE"
MIN_PRIORITY_VARIABLE = "MAAT_MIN_PRIORITY"
CONCURRENCY_VARIABLE = "MAAT_CONCURRENCY"

IN_KEV_DOCUMENT = json.dumps(
    {
        "schema_version": "0.1.0",
        "findings": [
            {"id": IN_KEV, "cvss": [{"version": "3.1", "base_score": 9.8}]}
        ],
    }
)


class TtyStdin(io.BytesIO):
    """Empty stdin that claims to be a terminal."""

    def isatty(self):
        """Pretend to be interactive."""
        return True


def unboxed(stderr):
    """Join a usage error that Typer boxes, wraps and may colour."""
    plain = Text.from_ansi(stderr).plain
    return " ".join(plain.replace("│", " ").split())


def ranked(result):
    """Parse a JSON report and list its (ID, priority) pairs."""
    assert result.exit_code == 0, result.output
    report = Report.model_validate_json(result.stdout)
    return [(d.finding_key.id, d.priority) for d in report.decisions]


def test_table(runner, snapshot, respx_mock, cvss_answer):
    """IDs as arguments give a table, a summary and the snapshot ID."""
    respx_mock.post(CVSS_LOOKUP_URL).respond(200, json=cvss_answer)
    result = runner.invoke(app, ["rank", GHSA, XZ])
    assert result.exit_code == 0, result.output
    # Processing steps are only shown in verbose mode.
    assert result.stderr == ""
    lines = result.stdout.splitlines()
    xz_row = next(line for line in lines if XZ in line)
    assert "HIGH (P2)" in xz_row
    assert "p2.epss_likely" in xz_row
    assert "0.90900" in xz_row
    ghsa_row = next(line for line in lines if GHSA in line)
    assert ghsa_row.startswith("unscored ")
    assert "none.unscored" in ghsa_row
    # One flag per line, under the first.
    ghsa = lines.index(ghsa_row)
    flags = [line.split()[-1] for line in lines[ghsa : ghsa + 4]]
    assert flags == [
        "cvss_missing",
        "epss_missing",
        "unresolved_id",
        "unscored",
    ]
    assert lines.index(xz_row) < ghsa
    # No finding has a component: the column is left out.
    assert "Component" not in result.stdout
    summary = lines.index(
        "CRITICAL 0 · HIGH 1 · MEDIUM 0 · LOW 0 · unscored 1 · suppressed 0"
    )
    assert lines[summary + 2] == f"snapshot {snapshot.manifest.snapshot_id}"
    assert "decisions shown" not in result.stdout
    # Blank lines frame the output and set the summary apart.
    assert lines[0] == lines[summary - 1] == lines[summary + 1] == ""
    assert lines[-1] == ""


def test_table_narrow(runner, snapshot, respx_mock, cvss_answer, monkeypatch):
    """On a narrow terminal, IDs and scores stay whole; the component folds."""
    respx_mock.post(CVSS_LOOKUP_URL).respond(200, json=cvss_answer)
    monkeypatch.setenv("COLUMNS", str(NARROW))
    document = json.dumps(
        {"findings": [{"id": XZ, "component": {"purl": PURL}}, {"id": GHSA}]}
    )
    result = runner.invoke(app, ["rank", "--input", "-"], input=document)
    assert result.exit_code == 0, result.output
    assert max(len(line) for line in result.stdout.splitlines()) <= NARROW
    for whole in (XZ, GHSA, "0.90900", "0.998", "10.0"):
        assert whole in result.stdout
    assert "…" not in result.stdout
    assert "pkg:" in result.stdout


def test_table_colours(runner, snapshot, monkeypatch):
    """A terminal shows CRITICAL in bold red, in the row and the summary."""
    monkeypatch.setenv("FORCE_COLOR", "1")
    result = runner.invoke(
        app, ["rank", "--input", "-"], input=IN_KEV_DOCUMENT
    )
    assert result.exit_code == 0, result.output
    assert f"\x1b[1;31m{IN_KEV}" in result.stdout
    assert "\x1b[1;31mCRITICAL 1\x1b[0m" in result.stdout


def test_json(runner, snapshot, respx_mock, cvss_answer):
    """--format json prints the report alone on stdout."""
    respx_mock.post(CVSS_LOOKUP_URL).respond(200, json=cvss_answer)
    result = runner.invoke(app, ["rank", "--format", "json", GHSA, XZ])
    assert ranked(result) == [(XZ, "HIGH"), (GHSA, None)]
    report = Report.model_validate_json(result.stdout)
    assert report.snapshot_id == snapshot.manifest.snapshot_id
    # Every decision is kept: there is no selection.
    assert "selection" not in json.loads(result.stdout)


def test_input_file_with_arguments(runner, snapshot, tmp_path):
    """A JSON input file and ID arguments are ranked together."""
    path = tmp_path / "findings.json"
    path.write_text(IN_KEV_DOCUMENT)
    result = runner.invoke(
        app, ["rank", "--format", "json", "--input", str(path), GHSA]
    )
    assert ranked(result) == [(IN_KEV, "CRITICAL"), (GHSA, None)]


def test_input_stdin(runner, snapshot):
    """--input - reads the JSON document from stdin."""
    result = runner.invoke(
        app,
        ["rank", "--format", "json", "--input", "-"],
        input=IN_KEV_DOCUMENT,
    )
    assert ranked(result) == [(IN_KEV, "CRITICAL")]


def test_inputs_in_several_formats(runner, snapshot, tmp_path):
    """Repeated --input documents of any format merge with ID arguments."""
    native = {
        "findings": [
            {
                "id": IN_KEV,
                "component": {"purl": PURL},
                "cvss": [{"version": "3.1", "base_score": 9.8}],
            }
        ]
    }
    trivy = {
        "SchemaVersion": 2,
        "Results": [
            {
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": IN_KEV,
                        "PkgIdentifier": {"PURL": PURL},
                    }
                ]
            }
        ],
    }
    path = tmp_path / "trivy.json"
    path.write_text(json.dumps(trivy))
    args = ["--input", str(path), "--input", "-", GHSA]
    result = runner.invoke(
        app, ["rank", "--format", "json", *args], input=json.dumps(native)
    )
    assert ranked(result) == [(IN_KEV, "CRITICAL"), (GHSA, None)]
    report = Report.model_validate_json(result.stdout)
    assert report.decisions[0].finding_key.component == PURL


def test_stdin_input_twice(runner, snapshot):
    """'-' can be given to --input only once."""
    result = runner.invoke(
        app, ["rank", "--input", "-", "--input", "-"], input=IN_KEV_DOCUMENT
    )
    assert result.exit_code == EXIT_USAGE
    assert "'-' (stdin) can be given only once" in result.stderr


def test_stdin_lines(runner, snapshot, respx_mock, cvss_answer):
    """Without IDs or --input, stdin holds one ID per line."""
    respx_mock.post(CVSS_LOOKUP_URL).respond(200, json=cvss_answer)
    result = runner.invoke(
        app,
        ["rank", "--format", "json"],
        input=f"\n{XZ}\n  \n{GHSA.lower()}\n",
    )
    assert ranked(result) == [(XZ, "HIGH"), (GHSA, None)]


@pytest.mark.parametrize(
    ("name", "is_file"),
    [("ids.txt", True), ("scans/trivy", False), ("Findings.JSON", False)],
)
@pytest.mark.parametrize("on_stdin", [False, True])
def test_file_name_as_id(
    runner, snapshot, tmp_path, monkeypatch, name, is_file, on_stdin
):
    """A file name is refused as an ID, as argument or on stdin."""
    monkeypatch.chdir(tmp_path)
    if is_file:
        (tmp_path / name).touch()
    result = runner.invoke(
        app,
        ["rank"] if on_stdin else ["rank", XZ, name],
        input=f"{XZ}\n{name}\n" if on_stdin else None,
    )
    assert result.exit_code == EXIT_USAGE
    assert (
        f"'{name}' is a file name, not a vulnerability ID; give a document"
        " with --input FILE"
    ) in unboxed(result.stderr)


@pytest.mark.parametrize("document", [IN_KEV_DOCUMENT, "\n[\n]\n"])
def test_document_as_ids(runner, snapshot, document):
    """A JSON document on stdin needs --input -, it is no list of IDs."""
    result = runner.invoke(app, ["rank"], input=document)
    assert result.exit_code == EXIT_USAGE
    assert (
        "stdin holds a JSON document, not IDs; read it with --input -"
    ) in unboxed(result.stderr)


def test_internal_id(runner, snapshot):
    """Any other text stays a valid ID, however long."""
    long_id = "A" * 300
    result = runner.invoke(
        app, ["rank", "--format", "json", INTERNAL, long_id]
    )
    assert ranked(result) == [(long_id, None), (INTERNAL, None)]


def test_nothing_to_rank(runner, snapshot, monkeypatch):
    """No IDs, no --input and a terminal stdin is a usage error."""
    monkeypatch.setattr(
        "typer.testing.make_input_stream", lambda *_: TtyStdin()
    )
    result = runner.invoke(app, ["rank"])
    assert result.exit_code == EXIT_USAGE
    assert "give IDs" in result.stderr


def test_given_snapshot(runner, snapshot):
    """--snapshot ranks against that snapshot."""
    snapshot_id = snapshot.manifest.snapshot_id
    result = runner.invoke(
        app, ["rank", "--format", "json", "--snapshot", snapshot_id, GHSA]
    )
    assert ranked(result) == [(GHSA, None)]
    assert Report.model_validate_json(result.stdout).snapshot_id == (
        snapshot_id
    )


def test_unknown_snapshot(runner, snapshot):
    """An unknown snapshot ID fails with a message, not a traceback."""
    result = runner.invoke(app, ["rank", "--snapshot", UNKNOWN_SNAPSHOT, GHSA])
    assert result.exit_code == 1
    assert f"unknown snapshot {UNKNOWN_SNAPSHOT}" in result.stderr


def test_refresh(runner, snapshot, feeds):
    """--refresh fetches a new snapshot even when one is cached."""
    result = runner.invoke(
        app, ["rank", "--format", "json", "--refresh", GHSA]
    )
    assert ranked(result) == [(GHSA, None)]
    assert all(route.called for route in feeds)
    new_id = Report.model_validate_json(result.stdout).snapshot_id
    assert new_id != snapshot.manifest.snapshot_id
    assert latest_snapshot().manifest.snapshot_id == new_id


def test_empty_cache_fetches(runner, feeds):
    """With no cached snapshot, one is fetched."""
    result = runner.invoke(app, ["rank", "--format", "json", GHSA])
    assert ranked(result) == [(GHSA, None)]
    assert latest_snapshot() is not None


def test_max_age_variable(runner, snapshot, aged, feeds):
    """MAAT_MAX_AGE sets --max-age."""
    aged(30)
    result = runner.invoke(
        app, ["rank", "--format", "json", GHSA], env={MAX_AGE_VARIABLE: "12"}
    )
    assert result.exit_code == 0, result.output
    report = Report.model_validate_json(result.stdout)
    assert report.snapshot_id != snapshot.manifest.snapshot_id


@pytest.mark.parametrize(
    ("args", "expected"), [([], 3), (["--concurrency", "5"], 5)]
)
def test_concurrency_variable(runner, snapshot, monkeypatch, args, expected):
    """MAAT_CONCURRENCY sets --concurrency, which beats it."""
    seen = []

    def spy(findings, snapshot, concurrency, vex):
        """Record the concurrency the CLI passes."""
        seen.append(concurrency)
        return prioritize(findings, snapshot, concurrency, vex)

    monkeypatch.setattr("maat_vuln.cli.rank.prioritize", spy)
    result = runner.invoke(
        app,
        ["rank", "--format", "json", *args, GHSA],
        env={CONCURRENCY_VARIABLE: "3"},
    )
    assert ranked(result) == [(GHSA, None)]
    assert seen == [expected]


@pytest.mark.parametrize("args", [["--snapshot", "{id}"], ["--refresh"]])
def test_max_age_variable_gives_way(runner, snapshot, feeds, args):
    """MAAT_MAX_AGE is ignored with --snapshot or --refresh."""
    args = [arg.format(id=snapshot.manifest.snapshot_id) for arg in args]
    result = runner.invoke(
        app,
        ["rank", "--format", "json", *args, GHSA],
        env={MAX_AGE_VARIABLE: "12"},
    )
    assert ranked(result) == [(GHSA, None)]


@pytest.mark.parametrize(
    ("args", "spinner"), [([], True), (["-q"], False), (["-v"], False)]
)
def test_fetch_spinner(runner, feeds, monkeypatch, args, spinner):
    """A terminal shows a spinner while fetching, unless quiet or verbose."""
    monkeypatch.setenv("FORCE_COLOR", "1")
    result = runner.invoke(app, ["rank", "--format", "json", *args, GHSA])
    assert result.exit_code == 0, result.output
    # The verbose step has the same words, but no ellipsis.
    assert ("Fetching the KEV and EPSS feeds…" in result.stderr) is spinner


def test_fetch_failure(runner, respx_mock, epss):
    """A feed that cannot be fetched fails with a message."""
    respx_mock.get(KEV_URL).respond(404)
    respx_mock.get(EPSS_URL).respond(200, content=epss)
    result = runner.invoke(app, ["rank", GHSA])
    assert result.exit_code == 1
    assert result.stderr.startswith("Error: ")


def test_unusable_proxy(runner, snapshot, monkeypatch):
    """A proxy setting httpx refuses fails with a message."""
    monkeypatch.setenv("ALL_PROXY", "ftp://127.0.0.1:1")
    result = runner.invoke(app, ["rank", XZ])
    assert result.exit_code == 1
    assert result.stderr.startswith("Error: unusable proxy")


def in_order(lines, prefixes):
    """Tell whether lines start with the prefixes in order, gaps allowed."""
    remaining = iter(lines)
    return all(
        any(line.startswith(prefix) for line in remaining)
        for prefix in prefixes
    )


@pytest.mark.parametrize("output", ["table", "json"])
def test_quiet(runner, snapshot, respx_mock, cvss_answer, output):
    """Quiet ranking prints nothing, in any format."""
    respx_mock.post(CVSS_LOOKUP_URL).respond(200, json=cvss_answer)
    result = runner.invoke(app, ["rank", "-q", "--format", output, XZ])
    assert result.exit_code == 0, result.output
    assert result.stdout == result.stderr == ""


def test_quiet_error(runner, snapshot):
    """Quiet ranking silences errors: only the exit code tells."""
    result = runner.invoke(
        app, ["rank", "-q", "--snapshot", UNKNOWN_SNAPSHOT, GHSA]
    )
    assert result.exit_code == 1
    assert result.stdout == result.stderr == ""


def test_quiet_usage_error(runner):
    """Quiet ranking still reports errors in the command line."""
    result = runner.invoke(
        app, ["rank", "-q", "--snapshot", UNKNOWN_SNAPSHOT, "--refresh", GHSA]
    )
    assert result.exit_code == EXIT_USAGE
    # On GitHub Actions, Typer colours option names in its messages.
    assert (
        "cannot be combined with --snapshot"
        in Text.from_ansi(result.stderr).plain
    )


def test_verbose(runner, feeds, respx_mock, cvss_answer):
    """Verbose ranking prints every step on stderr, the result on stdout."""
    respx_mock.post(CVSS_LOOKUP_URL).respond(200, json=cvss_answer)
    result = runner.invoke(
        app, ["rank", "-v", "--input", "-", XZ, GHSA], input=IN_KEV_DOCUMENT
    )
    assert result.exit_code == 0, result.output
    assert IN_KEV in result.stdout
    assert "Decisions:" not in result.stdout
    logs = result.stderr.splitlines()
    # A blank line first, as the report starts with one.
    assert logs[0] == ""
    assert "" not in logs[1:]
    assert in_order(
        logs,
        [
            "IDs from the command line: 2",
            "Detected the maat input format",
            "Findings from <stdin>: 1",
            f"Looking for the latest snapshot in {default_root()}",
            "No snapshot in the cache: fetching a new one",
            "Fetching the KEV and EPSS feeds",
            "Fetched the kev feed: ",
            "Fetched the epss feed: ",
            "Created snapshot ",
            "Findings: read 3, kept 3 ",
            "Vulnerabilities: 3, CVEs 2",
            "Reading the kev feed: ",
            "KEV: listed 1, not listed 1",
            "Reading the epss feed: ",
            "EPSS: scored 1, not scored 1",
            "CVSS: from the input 1, cached in the snapshot 0, to look up 1",
            "Looking up CVSS in Vulnerability-Lookup: CVEs 1, requests 1",
            f"POST {CVSS_LOOKUP_URL}: HTTP 200, ",
            "CVSS lookup: found 1, no CVSS 0, failed 0;",
            "Decisions: 3, CRITICAL 1, HIGH 1, MEDIUM 0, LOW 0, unscored 1",
        ],
    ), logs
    for url in (KEV_URL, EPSS_URL):
        assert any(line.startswith(f"GET {url}: HTTP 200") for line in logs)


def test_verbose_usage_error(runner):
    """A run refused before any step prints no blank line first."""
    result = runner.invoke(app, ["rank", "-v", "findings.json"])
    assert result.exit_code == EXIT_USAGE
    assert result.stderr.startswith("Usage: ")


def test_verbose_colour(runner, snapshot, monkeypatch):
    """A terminal shows the steps in grey; the handler goes with the run."""
    monkeypatch.setenv("FORCE_COLOR", "1")
    result = runner.invoke(app, ["rank", "-v", GHSA])
    assert result.exit_code == 0, result.output
    step = next(line for line in result.stderr.splitlines() if line)
    assert step.startswith("\x1b[")
    assert "IDs from the command line: 1" in step
    assert not logging.getLogger("maat_vuln").handlers


def test_quiet_and_verbose(runner):
    """Quiet and verbose modes cannot be combined."""
    result = runner.invoke(app, ["rank", "-q", "-v", GHSA])
    assert result.exit_code == EXIT_USAGE
    # On GitHub Actions, Typer colours option names in its messages.
    assert (
        "cannot be combined with --verbose"
        in Text.from_ansi(result.stderr).plain
    )


@pytest.mark.parametrize(
    ("args", "step"),
    [
        ([], "Using the latest snapshot {id}, created "),
        (["--snapshot", "{id}"], "Loading snapshot {id}, given by --snapshot"),
        (["--refresh"], "Fetching a new snapshot, as --refresh asks"),
    ],
)
def test_verbose_snapshot_choice(runner, snapshot, request, args, step):
    """Verbose ranking tells which snapshot it uses, and why."""
    if "--refresh" in args:
        request.getfixturevalue("feeds")
    snapshot_id = snapshot.manifest.snapshot_id
    args = [arg.format(id=snapshot_id) for arg in args]
    result = runner.invoke(app, ["rank", "-v", *args, GHSA])
    assert result.exit_code == 0, result.output
    assert in_order(result.stderr.splitlines(), [step.format(id=snapshot_id)])


STALE_WARNING = (
    "Warning: the latest snapshot is 30 hours old; use --refresh or"
    " --max-age HOURS for fresher feeds."
)


def test_stale_snapshot(runner, aged):
    """Reusing a snapshot over 24 hours old warns on stderr."""
    aged(30)
    result = runner.invoke(app, ["rank", "--format", "json", GHSA])
    assert ranked(result) == [(GHSA, None)]
    assert result.stderr == f"\n{STALE_WARNING}\n"


@pytest.mark.parametrize(
    ("args", "hours"),
    [
        ([], 24),
        (["-q"], 30),
        (["--snapshot", "{id}"], 30),
        (["--max-age", "48"], 30),
        (["--max-age", str(10**12)], 30),
    ],
)
def test_no_stale_warning(runner, snapshot, aged, args, hours):
    """No warning at 24 hours, in quiet mode, or for a chosen age."""
    aged(hours)
    snapshot_id = snapshot.manifest.snapshot_id
    args = [arg.format(id=snapshot_id) for arg in args]
    result = runner.invoke(app, ["rank", "--format", "json", *args, GHSA])
    assert result.exit_code == 0, result.output
    assert result.stderr == ""
    if "-q" not in args:
        report = Report.model_validate_json(result.stdout)
        assert report.snapshot_id == snapshot_id


@pytest.mark.parametrize("hours", [12, 30])
def test_max_age_fetches(runner, snapshot, aged, feeds, hours):
    """A snapshot as old as --max-age or older is replaced by a new one."""
    aged(hours)
    result = runner.invoke(
        app, ["rank", "-v", "--format", "json", "--max-age", "12", GHSA]
    )
    assert result.exit_code == 0, result.output
    report = Report.model_validate_json(result.stdout)
    assert report.snapshot_id != snapshot.manifest.snapshot_id
    assert report.snapshot_id == latest_snapshot().manifest.snapshot_id
    assert (
        f"The latest snapshot is {hours} hours old, not younger than"
        " --max-age: fetching a new one"
    ) in result.stderr.splitlines()
    assert "Warning" not in result.stderr


@pytest.mark.parametrize(
    "args",
    [
        ["--snapshot", UNKNOWN_SNAPSHOT, "--refresh"],
        ["--concurrency", "0"],
        ["--format", "xml"],
        ["--max-age", "0"],
        ["--max-age", "1", "--refresh"],
        ["--max-age", "1", "--snapshot", UNKNOWN_SNAPSHOT],
    ],
)
def test_usage_errors(runner, args):
    """Contradictory or out-of-range options are usage errors."""
    result = runner.invoke(app, ["rank", *args, GHSA])
    assert result.exit_code == EXIT_USAGE


def test_unsupported_schema_version(runner, snapshot):
    """An input document of another major version is refused."""
    result = runner.invoke(
        app,
        ["rank", "--input", "-"],
        input=json.dumps({"schema_version": "1.0.0", "findings": []}),
    )
    assert result.exit_code == 1
    assert "unsupported schema_version 1.0.0" in result.stderr


@pytest.mark.parametrize(
    ("args", "stdin", "message"),
    [
        (
            ["cve-list.txt"],
            None,
            "Error: id: malformed CVE ID CVE-LIST.TXT, expected CVE-YYYY-NNNN",
        ),
        (
            ["--input", "-"],
            json.dumps({"findings": [{"id": GHSA, "aliases": ["CVE-1"]}]}),
            "Error: <stdin>: findings.0.aliases.0: malformed CVE ID CVE-1,"
            " expected CVE-YYYY-NNNN",
        ),
        (
            ["--input", "-"],
            json.dumps({"unknown": []}),
            "Error: <stdin>: unrecognized input format,"
            " supported: cyclonedx, grype, maat, osv-scanner, trivy",
        ),
        (
            ["--input", "-"],
            "CVE-2024-0001",
            "Error: <stdin>: invalid JSON input: Expecting value:"
            " line 1 column 1 (char 0)",
        ),
    ],
)
def test_invalid_input(runner, snapshot, args, stdin, message):
    """Invalid input fails with one line naming the field and reason."""
    result = runner.invoke(app, ["rank", *args], input=stdin)
    assert result.exit_code == 1
    assert result.stderr == message + "\n"


def test_error_colour(runner, monkeypatch):
    """A terminal shows ``Error:`` in red and the message as it is."""
    monkeypatch.setenv("FORCE_COLOR", "1")
    result = runner.invoke(app, ["rank", "CVE-1"])
    assert result.exit_code == 1
    assert result.stderr == (
        "\x1b[1;31mError:\x1b[0m id: malformed CVE ID CVE-1,"
        " expected CVE-YYYY-NNNN\n"
    )


def test_invalid_input_among_several(runner, snapshot, tmp_path):
    """With several documents, the error names the one at fault."""
    valid = tmp_path / "valid.json"
    valid.write_text(IN_KEV_DOCUMENT)
    broken = tmp_path / "broken.json"
    broken.write_text("{")
    result = runner.invoke(
        app, ["rank", "--input", str(valid), "--input", str(broken)]
    )
    assert result.exit_code == 1
    assert result.stderr.startswith(f"Error: {broken}: invalid JSON input: ")


@pytest.mark.parametrize("option", ["--input", "--vex"])
@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("[" * 200_000 + "]" * 200_000, "nested too deeply"),
        ("9" * 5000, "Exceeds the limit (4300 digits)"),
    ],
    ids=["nesting", "digits"],
)
def test_input_too_large_to_parse(
    runner, snapshot, tmp_path, option, text, reason
):
    """Nesting or an integer beyond Python's limits fails cleanly."""
    document = tmp_path / "extreme.json"
    document.write_text(text)
    result = runner.invoke(app, ["rank", option, str(document), IN_KEV])
    assert result.exit_code == 1
    assert result.stderr.startswith(f"Error: {document}: {reason}")


@pytest.mark.parametrize("option", ["--input", "--vex"])
def test_input_not_utf8(runner, snapshot, tmp_path, option):
    """A document in another encoding fails with a message."""
    document = tmp_path / "utf16.json"
    document.write_text("{}", encoding="utf-16")
    result = runner.invoke(app, ["rank", GHSA, option, str(document)])
    assert result.exit_code == 1
    assert result.stderr == (
        f"Error: {document}: invalid input, not UTF-8 text: invalid start"
        " byte at position 0\n"
    )


def test_stdin_lines_not_utf8(runner, snapshot):
    """IDs on stdin in another encoding fail with a message."""
    result = runner.invoke(
        app, ["rank"], input=f"{IN_KEV}\n\xe9".encode("latin-1")
    )
    assert result.exit_code == 1
    assert result.stderr == (
        "Error: <stdin>: invalid input, not UTF-8 text: unexpected end of"
        f" data at position {len(IN_KEV) + 1}\n"
    )


def test_stdin_lines_bom(runner, snapshot, respx_mock, cvss_answer):
    """A byte order mark is not part of the first ID."""
    respx_mock.post(CVSS_LOOKUP_URL).respond(200, json=cvss_answer)
    result = runner.invoke(
        app,
        ["rank", "--format", "json"],
        input=codecs.BOM_UTF8 + XZ.encode(),
    )
    assert ranked(result) == [(XZ, "HIGH")]


def test_document_bom(runner, snapshot, tmp_path, vex_files):
    """Documents may start with a byte order mark."""
    paths = []
    for name in vex_files:
        path = tmp_path / f"bom-{Path(name).name}"
        path.write_bytes(codecs.BOM_UTF8 + Path(name).read_bytes())
        paths.append(str(path))
    findings, vex = paths
    result = runner.invoke(
        app, ["rank", "--format", "json", "--input", findings, "--vex", vex]
    )
    assert json.loads(result.stdout)["summary"]["suppressed"] == 1


def test_input_ignores_locale(snapshot):
    """A document is read as UTF-8 even when the locale says otherwise."""
    document = json.loads(IN_KEV_DOCUMENT)
    document["findings"][0]["component"] = {"name": "café"}
    result = CliRunner(charset="latin-1").invoke(
        app,
        ["rank", "--format", "json", "--input", "-"],
        input=json.dumps(document, ensure_ascii=False).encode(),
    )
    [decision] = json.loads(result.stdout)["decisions"]
    assert decision["finding_key"]["component"] == "café"


def test_unwritable_cvss_cache(runner, snapshot, respx_mock, cvss_answer):
    """CVSS lookups that cannot be cached fail with a message."""
    respx_mock.post(CVSS_LOOKUP_URL).respond(200, json=cvss_answer)
    path = snapshot.path / CVSS_CACHE_NAME
    # A dangling link reads as no cache yet, then refuses the write.
    path.symlink_to("missing/target")
    result = runner.invoke(app, ["rank", "CVE-2021-44228"])
    assert result.exit_code == 1
    assert result.stdout == ""
    assert result.stderr.startswith(f"Error: cannot write {path}: ")


def rank_three(runner, *args, env=None):
    """Rank a CRITICAL, a HIGH and an unscored finding, as JSON."""
    return runner.invoke(
        app,
        ["rank", "--format", "json", *args, "--input", "-", XZ, GHSA],
        input=IN_KEV_DOCUMENT,
        env=env,
    )


@pytest.mark.parametrize(
    ("args", "env", "kept", "selection"),
    [
        (
            ["--min-priority", "HIGH"],
            None,
            [(IN_KEV, "CRITICAL"), (XZ, "HIGH")],
            {"min_priority": "HIGH", "total": 3},
        ),
        (
            [],
            {MIN_PRIORITY_VARIABLE: "CRITICAL"},
            [(IN_KEV, "CRITICAL")],
            {"min_priority": "CRITICAL", "total": 3},
        ),
        (
            ["--top", "1"],
            None,
            [(IN_KEV, "CRITICAL")],
            {"top": 1, "total": 3},
        ),
        # Unscored decisions are left out before --top counts.
        (
            ["--min-priority", "LOW", "--top", "5"],
            None,
            [(IN_KEV, "CRITICAL"), (XZ, "HIGH")],
            {"min_priority": "LOW", "top": 5, "total": 3},
        ),
    ],
)
def test_selection(
    runner, snapshot, respx_mock, cvss_answer, args, env, kept, selection
):
    """The report keeps the selected decisions and records the selection."""
    respx_mock.post(CVSS_LOOKUP_URL).respond(200, json=cvss_answer)
    result = rank_three(runner, *args, env=env)
    assert ranked(result) == kept
    report = json.loads(result.stdout)
    assert report["selection"] == selection
    # The summary still counts every decision.
    assert report["summary"] == {
        "CRITICAL": 1,
        "HIGH": 1,
        "MEDIUM": 0,
        "LOW": 0,
        "unscored": 1,
        "suppressed": 0,
    }


def test_selection_table(runner, snapshot, respx_mock, cvss_answer):
    """The table says how many decisions it shows out of how many."""
    respx_mock.post(CVSS_LOOKUP_URL).respond(200, json=cvss_answer)
    result = runner.invoke(
        app,
        ["rank", "--top", "1", "--input", "-", XZ, GHSA],
        input=IN_KEV_DOCUMENT,
    )
    assert result.exit_code == 0, result.output
    assert IN_KEV in result.stdout
    assert XZ not in result.stdout
    lines = result.stdout.splitlines()
    shown = lines.index("1 of 3 decisions shown")
    assert lines[shown + 2] == (
        "CRITICAL 1 · HIGH 1 · MEDIUM 0 · LOW 0 · unscored 1 · suppressed 0"
    )


def test_selection_verbose(runner, snapshot, respx_mock, cvss_answer):
    """Verbose mode prints how many decisions the selection kept."""
    respx_mock.post(CVSS_LOOKUP_URL).respond(200, json=cvss_answer)
    result = rank_three(runner, "-v", "--top", "2")
    assert result.exit_code == 0, result.output
    assert "Selected decisions: 2 of 3" in result.stderr.splitlines()


VEX_FINDINGS = json.dumps(
    {
        "findings": [
            {
                "id": purl_id,
                "component": {"purl": PURL},
                "cvss": [{"version": "3.1", "base_score": 10.0}],
            }
            for purl_id in (IN_KEV, XZ)
        ]
    }
)


def openvex(*products, status="not_affected"):
    """OpenVEX document stating XZ's status in some products."""
    return json.dumps(
        {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": "https://example.com/vex/1",
            "timestamp": "2026-11-01T00:00:00Z",
            "statements": [
                {
                    "vulnerability": {"name": XZ},
                    "products": [{"@id": p} for p in products],
                    "status": status,
                    "justification": "vulnerable_code_not_present",
                }
            ],
        }
    )


@pytest.fixture
def vex_files(tmp_path):
    """Write the VEX findings and an OpenVEX document; return both paths."""
    findings = tmp_path / "findings.json"
    findings.write_text(VEX_FINDINGS)
    vex = tmp_path / "vex.json"
    vex.write_text(openvex(PURL))
    return str(findings), str(vex)


def test_vex_json(runner, snapshot, vex_files):
    """A suppressed decision keeps its priority, comes last, counts apart."""
    findings, vex = vex_files
    result = runner.invoke(
        app,
        ["rank", "--format", "json", "--input", findings, "--vex", vex],
    )
    assert ranked(result) == [(IN_KEV, "CRITICAL"), (XZ, "HIGH")]
    report = json.loads(result.stdout)
    first, last = report["decisions"]
    assert "suppressed_by" not in first
    assert last["suppressed_by"] == {
        "format": "openvex",
        "document_id": "https://example.com/vex/1",
        "document_sha256": last["suppressed_by"]["document_sha256"],
        "status": "not_affected",
        "justification": "vulnerable_code_not_present",
        "impact_statement": None,
    }
    assert report["summary"]["HIGH"] == 0
    assert report["summary"]["suppressed"] == 1


def test_vex_cyclonedx(runner, snapshot, vex_files, tmp_path):
    """A CycloneDX analysis suppresses the component a BOM-Link names."""
    findings, _ = vex_files
    vex = tmp_path / "cyclonedx.json"
    vex.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "vulnerabilities": [
                    {
                        "id": XZ,
                        "analysis": {"state": "resolved"},
                        "affects": [{"ref": f"urn:cdx:x/1#{PURL}"}],
                    }
                ],
            }
        )
    )
    result = runner.invoke(
        app,
        ["rank", "--format", "json", "--input", findings, "--vex", str(vex)],
    )
    last = json.loads(result.stdout)["decisions"][-1]
    assert last["finding_key"]["id"] == XZ
    assert last["suppressed_by"]["format"] == "cyclonedx"
    assert last["suppressed_by"]["status"] == "fixed"


def test_vex_csaf(runner, snapshot, vex_files, tmp_path):
    """A CSAF status suppresses the component a relationship names."""
    findings, _ = vex_files
    vex = tmp_path / "csaf.json"
    vex.write_text(
        json.dumps(
            {
                "document": {
                    "csaf_version": "2.0",
                    "tracking": {
                        "id": "VEX-1",
                        "current_release_date": "2024-01-01T00:00:00Z",
                    },
                },
                "product_tree": {
                    "full_product_names": [
                        {
                            "product_id": "xz",
                            "product_identification_helper": {"purl": PURL},
                        }
                    ],
                    "relationships": [
                        {
                            "product_reference": "xz",
                            "full_product_name": {"product_id": "os:xz"},
                        }
                    ],
                },
                "vulnerabilities": [
                    {
                        "cve": XZ,
                        "product_status": {"known_not_affected": ["os:xz"]},
                        "flags": [
                            {
                                "label": "component_not_present",
                                "product_ids": ["os:xz"],
                            }
                        ],
                    }
                ],
            }
        )
    )
    result = runner.invoke(
        app,
        ["rank", "--format", "json", "--input", findings, "--vex", str(vex)],
    )
    last = json.loads(result.stdout)["decisions"][-1]
    assert last["finding_key"]["id"] == XZ
    assert last["suppressed_by"]["format"] == "csaf"
    assert last["suppressed_by"]["document_id"] == "VEX-1"
    assert last["suppressed_by"]["justification"] == "component_not_present"


def test_vex_table(runner, snapshot, vex_files):
    """The VEX column shows the status of suppressed decisions."""
    findings, vex = vex_files
    result = runner.invoke(app, ["rank", "--input", findings, "--vex", vex])
    assert result.exit_code == 0, result.output
    lines = result.stdout.splitlines()
    assert lines[1].split()[-1] == "VEX"
    xz_row = next(line for line in lines if XZ in line)
    assert xz_row.split()[-1] == "not_affected"
    assert "suppressed 1" in result.stdout


@pytest.mark.parametrize("args", [[], ["-v"], ["--format", "json"]])
def test_control_characters(runner, snapshot, tmp_path, args):
    """Escape sequences in documents are shown, never sent raw."""
    finding = {"id": INTERNAL, "component": {"name": f"lib{ESCAPES}"}}
    findings = tmp_path / "findings.json"
    findings.write_text(json.dumps({"findings": [finding]}))
    vex = tmp_path / "vex.json"
    vex.write_text(openvex(f"no-purl{ESCAPES}"))
    result = runner.invoke(
        app, ["rank", "--input", str(findings), "--vex", str(vex), *args]
    )
    assert result.exit_code == 0, result.output
    assert f"lib{ESCAPES_SHOWN}" in result.stdout
    assert f"product no-purl{ESCAPES_SHOWN} has no purl" in result.stderr
    assert not set(ESCAPES) & set(result.output)
    if "json" in args:
        # The same content, as the notation is JSON's own.
        decision = json.loads(result.stdout)["decisions"][0]
        assert decision["finding_key"]["component"] == f"lib{ESCAPES}"


@pytest.mark.parametrize("vuln_id", [f"CVE-{ESCAPES}", f"{ESCAPES}/"])
def test_control_characters_in_errors(runner, snapshot, vuln_id):
    """Errors quoting an ID show its escape sequences, never send them."""
    result = runner.invoke(app, ["rank"], input=vuln_id)
    assert result.exit_code != 0
    assert ESCAPES_SHOWN in Text.from_ansi(result.stderr).plain
    assert not set(ESCAPES) & set(Text.from_ansi(result.stderr).plain)


def test_vex_stdin(runner, snapshot, vex_files):
    """--vex - reads the VEX document from stdin."""
    findings, _ = vex_files
    result = runner.invoke(
        app,
        ["rank", "--format", "json", "--input", findings, "--vex", "-"],
        input=openvex(PURL),
    )
    assert json.loads(result.stdout)["summary"]["suppressed"] == 1


def test_selection_leaves_suppressed_out(runner, snapshot, vex_files):
    """--top and --min-priority never keep a suppressed decision."""
    findings, vex = vex_files
    result = runner.invoke(
        app,
        [
            "rank",
            "--format",
            "json",
            "--input",
            findings,
            "--vex",
            vex,
            "--top",
            "5",
        ],
    )
    assert ranked(result) == [(IN_KEV, "CRITICAL")]


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--vex", "-", "--vex", "-"], "'-' (stdin) can be given only once"),
        (
            ["--input", "-", "--vex", "-"],
            "'-' (stdin) cannot be given to both --input and --vex",
        ),
    ],
)
def test_vex_stdin_twice(runner, snapshot, args, message):
    """Stdin can feed one document only."""
    result = runner.invoke(app, ["rank", IN_KEV, *args], input="{}")
    assert result.exit_code == EXIT_USAGE
    # On CI, Typer colours the option names inside the message.
    assert message in Text.from_ansi(result.stderr).plain


def test_vex_unrecognized(runner, snapshot, tmp_path):
    """A document in no VEX format is an error naming the formats."""
    path = tmp_path / "vex.json"
    path.write_text("{}")
    result = runner.invoke(app, ["rank", IN_KEV, "--vex", str(path)])
    assert result.exit_code == 1
    assert result.stderr == (
        f"Error: {path}: unrecognized VEX format,"
        " supported: csaf, cyclonedx, openvex\n"
    )


@pytest.mark.parametrize(
    ("args", "warned"), [([], True), (["-q"], False), (["-v"], True)]
)
def test_vex_warning(runner, snapshot, tmp_path, args, warned):
    """Library warnings go to stderr, unless --quiet."""
    path = tmp_path / "vex.json"
    path.write_text(openvex("https://example.com/no-purl"))
    result = runner.invoke(app, ["rank", IN_KEV, "--vex", str(path), *args])
    assert result.exit_code == 0
    warning = (
        f"OpenVEX statement on {XZ}: product https://example.com/no-purl"
        " has no purl, ignored"
    )
    assert (warning in result.stderr) is warned
    if not args:
        assert f"Warning: {warning}\n" in result.stderr
