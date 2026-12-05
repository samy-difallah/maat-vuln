"""Input formats: adapters turning parsed JSON documents into findings."""

from maat_vuln.adapters.registry import (
    ENTRY_POINT_GROUP,
    Adapter,
    Detector,
    FormatError,
    detect_format,
    load_adapters,
    load_findings,
)

__all__ = [
    "ENTRY_POINT_GROUP",
    "Adapter",
    "Detector",
    "FormatError",
    "detect_format",
    "load_adapters",
    "load_findings",
]
