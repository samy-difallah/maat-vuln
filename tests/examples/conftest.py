"""Fixtures for the example tests: an isolated cache and a snapshot.

``kev.json`` and ``epss.csv`` are the real feeds of 2026-11-01, trimmed to
the CVEs of the examples.
"""

import gzip
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from maat_vuln.feeds import EPSS_FILENAME, KEV_FILENAME
from maat_vuln.snapshot import RawFeed, create_snapshot, default_root

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def cache(tmp_path, monkeypatch):
    """Point the user cache to a temporary directory, never the real one."""
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    # Wide enough for Rich never to wrap a table cell.
    monkeypatch.setenv("COLUMNS", "200")


@pytest.fixture(autouse=True)
def snapshot(cache):
    """Snapshot of the trimmed KEV and EPSS feeds in the user cache."""
    feeds = [
        ("kev", KEV_FILENAME, (FIXTURES / "kev.json").read_bytes()),
        (
            "epss",
            EPSS_FILENAME,
            gzip.compress((FIXTURES / "epss.csv").read_bytes()),
        ),
    ]
    return create_snapshot(
        [
            RawFeed(
                name=name,
                url=f"https://example.org/{filename}",
                filename=filename,
                retrieved_at=datetime(2026, 11, 1, 12, tzinfo=UTC),
                version={},
                content=content,
            )
            for name, filename, content in feeds
        ],
        root=default_root(),
    )


@pytest.fixture
def runner():
    """CLI runner keeping stdout and stderr apart."""
    return CliRunner()
