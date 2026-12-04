"""VEX format protocol, discovery through entry points, auto-detection."""

import hashlib
import importlib.metadata
import json
from typing import Protocol

from pydantic import JsonValue

from maat_vuln.adapters import Detector, detect_format
from maat_vuln.models import VexStatement

ENTRY_POINT_GROUP = "maat_vuln.vex"


class VexFormat(Detector, Protocol):
    """Reads the suppressing statements of a VEX document of one format."""

    def parse(self, document: JsonValue) -> list[VexStatement]:
        """Read the ``not_affected`` and ``fixed`` statements."""
        ...


def load_formats() -> list[VexFormat]:
    """Load every registered VEX format, sorted by name."""
    # Called through its module so that tests can register fake formats.
    entry_points = importlib.metadata.entry_points(group=ENTRY_POINT_GROUP)
    return sorted(
        (entry_point.load() for entry_point in entry_points),
        key=lambda vex_format: vex_format.name,
    )


def load_vex(document: JsonValue) -> list[VexStatement]:
    """Detect the format of a parsed VEX document and read its statements.

    Only the statements that suppress a finding are kept.

    Raises:
        FormatError: no VEX format, or several, recognize the document.
        ValidationError: the document is invalid for its format.
    """
    return detect_format(document, load_formats(), "VEX").parse(document)


def document_sha256(document: JsonValue) -> str:
    """Hash a document as canonical JSON, as snapshot IDs are computed.

    Sorted keys, no whitespace, UTF-8: the hash does not depend on how
    the file was indented.
    """
    canonical = json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(canonical.encode()).hexdigest()
