"""VEX: statements that suppress findings, from documents of any format."""

from maat_vuln.vex.matching import find_suppression
from maat_vuln.vex.registry import (
    ENTRY_POINT_GROUP,
    VexFormat,
    document_sha256,
    load_formats,
    load_vex,
)

__all__ = [
    "ENTRY_POINT_GROUP",
    "VexFormat",
    "document_sha256",
    "find_suppression",
    "load_formats",
    "load_vex",
]
