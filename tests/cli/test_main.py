"""Tests for the ``maat`` app's global options."""

import json
import re
from importlib.metadata import version

import pytest
from rich.text import Text

from maat_vuln.cli import app
from maat_vuln.snapshot import SNAPSHOTS_DIR, latest_snapshot

GHSA = "GHSA-JFH8-C2JP-5V3Q"
# Click exits with 2 on usage errors.
EXIT_USAGE = 2
FORMAT_VARIABLE = "MAAT_FORMAT"
COMMANDS = [
    [],
    ["rank"],
    ["explain"],
    ["snapshot"],
    ["snapshot", "fetch"],
    ["snapshot", "list"],
    ["snapshot", "show"],
    ["snapshot", "prune"],
    ["snapshot", "rm"],
    ["formats"],
]


@pytest.mark.parametrize("flag", ["--version", "-V"])
def test_version(runner, flag):
    """The version option prints the package version, even before a command.

    Being eager, it exits before the command would run.
    """
    expected = f"maat-vuln {version('maat-vuln')}\n"
    for args in ([flag], [flag, "rank", "CVE-2021-44228"]):
        result = runner.invoke(app, args)
        assert result.exit_code == 0, result.output
        assert result.stdout == expected


@pytest.mark.parametrize("by_env", [False, True])
def test_cache_dir(runner, feeds, tmp_path, monkeypatch, by_env):
    """Every command keeps its snapshots in the given cache directory.

    The flag and its environment variable work alike; the user cache
    is left untouched.
    """
    cache_dir = tmp_path / "elsewhere"
    if by_env:
        monkeypatch.setenv("MAAT_CACHE_DIR", str(cache_dir))
        option = []
    else:
        option = ["--cache-dir", str(cache_dir)]
    fetched = runner.invoke(app, [*option, "snapshot", "fetch"])
    assert fetched.exit_code == 0, fetched.output
    snapshot_id = fetched.stdout.strip()
    assert (cache_dir / SNAPSHOTS_DIR / snapshot_id).is_dir()
    assert latest_snapshot() is None
    for command in (
        ["snapshot", "show"],
        ["rank", GHSA],
        ["explain", GHSA],
    ):
        result = runner.invoke(app, [*option, *command, "--format", "json"])
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout)["snapshot_id"] == snapshot_id
    # Reused, never fetched again.
    assert all(route.call_count == 1 for route in feeds)


def test_cache_dir_file(runner, tmp_path):
    """A file given as the cache directory is a usage error."""
    path = tmp_path / "file"
    path.touch()
    result = runner.invoke(app, ["--cache-dir", str(path), "snapshot", "show"])
    assert result.exit_code == EXIT_USAGE
    assert "is a file" in Text.from_ansi(result.stderr).plain


@pytest.mark.parametrize(
    "command",
    [
        ["rank", GHSA],
        ["explain", GHSA],
        ["snapshot", "show"],
        ["snapshot", "list"],
    ],
)
def test_format_variable(runner, feeds, command):
    """MAAT_FORMAT sets every command's --format, which beats it."""
    fetched = runner.invoke(app, ["snapshot", "fetch"])
    assert fetched.exit_code == 0, fetched.output
    env = {FORMAT_VARIABLE: "json"}
    result = runner.invoke(app, command, env=env)
    assert result.exit_code == 0, result.output
    json.loads(result.stdout)
    result = runner.invoke(app, [*command, "--format", "table"], env=env)
    assert result.exit_code == 0, result.output
    with pytest.raises(json.JSONDecodeError):
        json.loads(result.stdout)


@pytest.mark.parametrize("command", COMMANDS, ids=" ".join)
def test_help_is_plain(runner, command):
    """The help shows no box, and no type nor braces from Typer."""
    result = runner.invoke(app, [*command, "--help"])
    assert result.exit_code == 0, result.output
    assert not set("<>{}╭│") & set(result.output.replace("x>=", ""))


def test_help_of_a_command(runner):
    """The usage line says what is required, the lists what to give."""
    result = runner.invoke(
        app, ["snapshot", "show", "--help"], prog_name="maat"
    )
    assert result.output == (
        "Usage: maat snapshot show [OPTIONS] [ID]\n"
        "\n"
        "  Show a snapshot's manifest: its feeds, versions and hashes.\n"
        "\n"
        "Arguments:\n"
        "  ID  Snapshot ID, latest if none.\n"
        "\n"
        "Options:\n"
        "  --format [table|json]  Output format."
        "  [env var: MAAT_FORMAT; default: table]\n"
        "  --help                 Show this message and exit.\n"
    )


def test_usage_error_names_the_argument(runner):
    """A usage error is plain and names a required argument as the help."""
    result = runner.invoke(app, ["explain"], prog_name="maat")
    assert result.exit_code == EXIT_USAGE
    assert result.stderr == (
        "Usage: maat explain [OPTIONS] ID\n"
        "Try 'maat explain --help' for help.\n"
        "\n"
        "Error: Missing argument 'ID'.\n"
    )


def test_help_lists_commands_in_order(runner):
    """``snapshot`` comes before ``formats``, though Typer puts it last."""
    result = runner.invoke(app, ["--help"])
    listed = result.output.partition("Commands:\n")[2]
    assert re.findall(r"^  (\S+)", listed, re.MULTILINE) == [
        "rank",
        "explain",
        "snapshot",
        "formats",
    ]


@pytest.fixture
def help_at(monkeypatch, capsys):
    """Return a function giving a command's help at a terminal width.

    It runs the app itself: Click's runner forces a width of 80.
    """

    def show(width, *command):
        monkeypatch.setenv("COLUMNS", str(width))
        with pytest.raises(SystemExit):
            app([*command, "--help"])
        return capsys.readouterr().out

    return show


@pytest.mark.parametrize("group", [[], ["snapshot"]], ids=" ".join)
def test_help_never_cuts_a_summary(help_at, group):
    """On a narrow terminal, a command's summary wraps instead."""
    listed = help_at(60, *group).partition("Commands:\n")[2]
    assert listed
    assert "..." not in listed


def test_help_breaks_lines_only_at_the_terminal_width(help_at):
    """A wide terminal shows a paragraph of the help on one line."""
    assert (
        "  The latest snapshot is used unless --snapshot or --refresh is"
        " given; one is fetched when the cache has none, or with --max-age"
        " when the latest is too old.\n"
    ) in help_at(200, "explain")
