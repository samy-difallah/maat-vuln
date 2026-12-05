"""Tests for VEX format discovery, auto-detection and hashing."""

import importlib.metadata
from types import SimpleNamespace

import pytest

from maat_vuln import load_vex
from maat_vuln.adapters import FormatError
from maat_vuln.vex import ENTRY_POINT_GROUP, document_sha256, load_formats


class FakeFormat:
    """VEX format recognizing every document, with no statement."""

    def __init__(self, name):
        """Name the fake format."""
        self.name = name

    def detect(self, document):
        """Recognize anything."""
        return True

    def parse(self, document):
        """State nothing."""
        return []


def test_builtin_formats_are_registered():
    """The package registers its formats through entry points."""
    names = [f.name for f in load_formats()]
    assert {"csaf", "cyclonedx", "openvex"} <= set(names)


def test_load_vex_openvex(openvex):
    """An OpenVEX document is detected and parsed."""
    assert [s.status for s in load_vex(openvex)] == ["fixed", "not_affected"]


def test_load_vex_cyclonedx(cyclonedx):
    """A CycloneDX document is detected and parsed."""
    assert [s.format for s in load_vex(cyclonedx)] == ["cyclonedx"] * 3


def test_load_vex_csaf(csaf):
    """A CSAF document is detected and parsed."""
    assert [s.format for s in load_vex(csaf)] == ["csaf"] * 3


def test_unrecognized_format():
    """A document no VEX format recognizes names the supported ones."""
    with pytest.raises(
        FormatError,
        match="unrecognized VEX format, supported: csaf, cyclonedx, openvex",
    ):
        load_vex({"findings": []})


def test_ambiguous_format(monkeypatch):
    """A document several VEX formats recognize names all of them."""
    fakes = [FakeFormat("zeta"), FakeFormat("alpha")]

    def entry_points(group):
        assert group == ENTRY_POINT_GROUP
        return [SimpleNamespace(load=lambda f=f: f) for f in fakes]

    monkeypatch.setattr(importlib.metadata, "entry_points", entry_points)
    with pytest.raises(FormatError, match="VEX format, matches: alpha, zeta"):
        load_vex({})


def test_document_sha256_ignores_layout():
    """Key order and whitespace do not change a document's hash."""
    assert document_sha256({"b": 1, "a": "é"}) == document_sha256(
        {"a": "é", "b": 1}
    )
    # Canonical JSON of {"a":"é"} in UTF-8.
    assert document_sha256({"a": "é"}) == (
        "b3a092a6af48807fa9482b2ee140105575daa26d5b24b3c0e60a7e2dee6683b1"
    )
