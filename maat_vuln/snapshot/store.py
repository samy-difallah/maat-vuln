"""Local store of feed snapshots, each identified by its manifest hash.

A snapshot is a directory named after its ID, holding the raw feed files
and ``manifest.json``. The manifest only lists full feed files, so the
ID never changes once the snapshot is written. CVSS lookups are appended
beside it, in ``cvss.jsonl``, outside the hash.
"""

import hashlib
import json
import logging
import re
import shutil
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

from platformdirs import user_cache_path
from pydantic import Field, ValidationError

from maat_vuln.models import (
    SHA256_PATTERN,
    CvssValue,
    OutputModel,
    SnapshotId,
    UtcDatetime,
    VulnId,
)

APP_NAME = "maat-vuln"
SNAPSHOTS_DIR = "snapshots"
MANIFEST_NAME = "manifest.json"
CVSS_CACHE_NAME = "cvss.jsonl"
TMP_PREFIX = ".tmp-"

logger = logging.getLogger(__name__)

# No separator and no leading dot: a feed file stays inside its snapshot.
FILENAME_PATTERN = r"^[A-Za-z0-9_-][A-Za-z0-9._-]*$"


class SnapshotError(Exception):
    """Snapshot missing, inconsistent or impossible to read or write."""


@contextmanager
def _file_errors(action: str) -> Iterator[None]:
    """Report the file system errors of the block as snapshot errors.

    Args:
        action: What the block does, e.g. ``read <path>``.

    Raises:
        SnapshotError: a file could not be read, written or deleted.
    """
    try:
        yield
    except OSError as error:
        raise SnapshotError(f"cannot {action}: {error.strerror}") from error


@dataclass(frozen=True)
class RawFeed:
    """Feed file as retrieved, before it is stored in a snapshot."""

    name: str
    url: str
    filename: str
    retrieved_at: datetime
    version: dict[str, str]
    content: bytes


class FeedRecord(OutputModel):
    """Manifest entry of one feed file."""

    name: str
    url: str
    filename: Annotated[str, Field(pattern=FILENAME_PATTERN)]
    retrieved_at: UtcDatetime
    sha256: Annotated[str, Field(pattern=SHA256_PATTERN)]
    version: dict[str, str]


class ManifestContent(OutputModel):
    """Hashed part of the manifest."""

    created_at: UtcDatetime
    feeds: list[FeedRecord]


class Manifest(ManifestContent):
    """Content of ``manifest.json``."""

    snapshot_id: SnapshotId


class CvssEntry(OutputModel):
    """CVSS lookup of one CVE; ``values`` is ``None`` for no result."""

    id: VulnId
    retrieved_at: UtcDatetime
    values: Annotated[list[CvssValue], Field(min_length=1)] | None


@dataclass(frozen=True)
class Snapshot:
    """Snapshot directory and its manifest."""

    path: Path
    manifest: Manifest


def default_root() -> Path:
    """Return the directory holding snapshots in the user cache."""
    return user_cache_path(APP_NAME, appauthor=False) / SNAPSHOTS_DIR


def compute_snapshot_id(content: ManifestContent) -> str:
    """Return the SHA-256 of the canonical manifest, without its ID."""
    canonical = json.dumps(
        content.model_dump(
            mode="json", include=set(ManifestContent.model_fields)
        ),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


def create_snapshot(
    feeds: list[RawFeed], root: Path | None = None
) -> Snapshot:
    """Store the feed files and their manifest as a new snapshot.

    Files are written to a temporary directory renamed once complete, so
    an interrupted write never leaves a snapshot under a valid ID.

    Raises:
        SnapshotError: feed files clash or cannot be written.
    """
    root = default_root() if root is None else root
    records = sorted(
        (
            FeedRecord(
                name=feed.name,
                url=feed.url,
                filename=feed.filename,
                retrieved_at=feed.retrieved_at,
                sha256=hashlib.sha256(feed.content).hexdigest(),
                version=feed.version,
            )
            for feed in feeds
        ),
        key=lambda record: record.name,
    )
    names = {record.name for record in records}
    filenames = {record.filename for record in records}
    if len(names) != len(records) or len(filenames) != len(records):
        raise SnapshotError("feed names and file names must be unique")
    reserved = filenames & {MANIFEST_NAME, CVSS_CACHE_NAME}
    if reserved:
        raise SnapshotError(f"a feed file cannot be named {min(reserved)}")
    content = ManifestContent(created_at=datetime.now(UTC), feeds=records)
    manifest = Manifest(
        **dict(content), snapshot_id=compute_snapshot_id(content)
    )
    target = root / manifest.snapshot_id
    with _file_errors(f"write a snapshot in {root}"):
        root.mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(prefix=TMP_PREFIX, dir=root))
        try:
            for feed in feeds:
                (tmp / feed.filename).write_bytes(feed.content)
            (tmp / MANIFEST_NAME).write_text(
                manifest.model_dump_json(indent=2) + "\n", encoding="utf-8"
            )
            # Same ID means same content: the existing snapshot is kept.
            if not target.exists():
                tmp.rename(target)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    logger.info("Created snapshot %s in %s", manifest.snapshot_id, root)
    return Snapshot(path=target, manifest=manifest)


def load_snapshot(snapshot_id: str, root: Path | None = None) -> Snapshot:
    """Load a snapshot and check its manifest still matches its ID.

    Raises:
        SnapshotError: the snapshot is unknown, unreadable or altered.
    """
    root = default_root() if root is None else root
    path = root / snapshot_id
    manifest_path = path / MANIFEST_NAME
    if not re.fullmatch(SHA256_PATTERN, snapshot_id):
        raise SnapshotError(f"unknown snapshot {snapshot_id}")
    # Not Path.is_file: since Python 3.14 it is false for a file that
    # cannot be reached, which would call its snapshot unknown.
    with _file_errors(f"read {manifest_path}"):
        try:
            content = manifest_path.read_bytes()
        except FileNotFoundError as error:
            raise SnapshotError(f"unknown snapshot {snapshot_id}") from error
    try:
        manifest = Manifest.model_validate_json(content)
    except ValidationError as error:
        raise SnapshotError(f"invalid manifest in {path}") from error
    if snapshot_id != manifest.snapshot_id or snapshot_id != (
        compute_snapshot_id(manifest)
    ):
        raise SnapshotError(f"manifest of {path} does not match its ID")
    return Snapshot(path=path, manifest=manifest)


def list_snapshots(root: Path | None = None) -> list[Snapshot]:
    """Return every snapshot of the cache, newest first.

    A damaged snapshot is skipped, so it never hides the valid ones;
    loading it by its ID still reports the damage.

    Raises:
        SnapshotError: the snapshot directory cannot be read.
    """
    root = default_root() if root is None else root
    with _file_errors(f"read {root}"):
        try:
            paths = list(root.iterdir())
        except FileNotFoundError:
            return []
    snapshots = []
    for path in paths:
        if not re.fullmatch(SHA256_PATTERN, path.name):
            continue
        try:
            snapshots.append(load_snapshot(path.name, root))
        except SnapshotError as error:
            logger.info("Skipping snapshot %s: %s", path.name, error)
            continue
    # The ID breaks ties, so the order never depends on the file system.
    return sorted(
        snapshots,
        key=lambda snapshot: (
            snapshot.manifest.created_at,
            snapshot.manifest.snapshot_id,
        ),
        reverse=True,
    )


def latest_snapshot(root: Path | None = None) -> Snapshot | None:
    """Return the most recently created snapshot, if there is one.

    Raises:
        SnapshotError: the snapshot directory cannot be read.
    """
    return next(iter(list_snapshots(root)), None)


def remove_snapshots(
    snapshot_ids: list[str], root: Path | None = None
) -> list[str]:
    """Delete the given snapshots and return their IDs, each once.

    Every ID is checked before anything is deleted, so an unknown one
    leaves the cache untouched. A damaged snapshot is still known: this
    is how it gets cleared.

    Raises:
        SnapshotError: If an ID is unknown or a snapshot cannot be
            deleted.
    """
    root = default_root() if root is None else root
    ids = list(dict.fromkeys(snapshot_ids))
    with _file_errors(f"read {root}"):
        for snapshot_id in ids:
            if not re.fullmatch(SHA256_PATTERN, snapshot_id) or not (
                (root / snapshot_id).is_dir()
            ):
                raise SnapshotError(f"unknown snapshot {snapshot_id}")
    for snapshot_id in ids:
        # Left half deleted, it is damaged but still removable.
        with _file_errors(f"delete snapshot {snapshot_id}"):
            shutil.rmtree(root / snapshot_id)
        logger.info("Deleted snapshot %s", snapshot_id)
    return ids


def prune_snapshots(keep: int, root: Path | None = None) -> list[str]:
    """Delete every snapshot but the ``keep`` newest; return their IDs.

    Damaged snapshots are neither counted nor deleted, as in
    :func:`list_snapshots`.

    Raises:
        ValueError: If ``keep`` is negative.
    """
    if keep < 0:
        raise ValueError(f"keep must be 0 or more, not {keep}")
    old = list_snapshots(root)[keep:]
    return remove_snapshots(
        [snapshot.manifest.snapshot_id for snapshot in old], root
    )


def append_cvss(snapshot: Snapshot, entries: list[CvssEntry]) -> None:
    """Append CVSS lookups to the snapshot cache, one JSON line each.

    Raises:
        SnapshotError: the cache cannot be written.
    """
    path = snapshot.path / CVSS_CACHE_NAME
    with _file_errors(f"write {path}"), path.open("a", encoding="utf-8") as f:
        f.write("".join(entry.model_dump_json() + "\n" for entry in entries))


def read_cvss(snapshot: Snapshot) -> dict[str, CvssEntry]:
    """Map each CVE looked up in the snapshot to its cached CVSS.

    The first entry of a CVE wins, so a report made against the snapshot
    keeps reproducing whatever is appended later.

    Raises:
        SnapshotError: the cache cannot be read.
    """
    path = snapshot.path / CVSS_CACHE_NAME
    with _file_errors(f"read {path}"):
        try:
            content = path.read_bytes()
        except FileNotFoundError:
            return {}
    entries: dict[str, CvssEntry] = {}
    # Lines stay bytes: one that is not UTF-8 is skipped like a cut one.
    for line in content.splitlines():
        try:
            entry = CvssEntry.model_validate_json(line)
        except ValidationError:
            # A write cut short: the CVE is simply looked up again.
            continue
        entries.setdefault(entry.id, entry)
    return entries
