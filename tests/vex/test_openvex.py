"""Tests for the OpenVEX format."""

import logging
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from maat_vuln.vex import document_sha256, load_formats

OPENVEX = next(f for f in load_formats() if f.name == "openvex")
DOCUMENT_ID = "https://openvex.dev/docs/example/vex-9fb3463de1b57"


@pytest.mark.parametrize(
    ("document", "detected"),
    [
        ({"@context": "https://openvex.dev/ns/v0.2.0"}, True),
        ({"@context": "https://openvex.dev/ns"}, True),
        ({"@context": "https://example.com/ns"}, False),
        ({"@context": ["https://openvex.dev/ns/v0.2.0"]}, False),
        ({"bomFormat": "CycloneDX"}, False),
        ([], False),
    ],
)
def test_detect(document, detected):
    """OpenVEX is recognized by its @context."""
    assert OPENVEX.detect(document) is detected


def test_only_suppressing_statements_are_kept(openvex):
    """Statements that do not suppress (affected...) are dropped."""
    statements = OPENVEX.parse(openvex)
    assert [s.vulnerabilities[0] for s in statements] == [
        "CVE-2023-12345",
        "CVE-2021-44228",
    ]
    assert {s.document_id for s in statements} == {DOCUMENT_ID}
    assert {s.document_sha256 for s in statements} == {
        document_sha256(openvex)
    }
    assert {s.format for s in statements} == {"openvex"}


def test_statement_inherits_document_timestamp(openvex):
    """A statement without timestamp takes the document's, in UTC."""
    fixed = OPENVEX.parse(openvex)[0]
    assert fixed.status == "fixed"
    assert fixed.products == [
        "pkg:apk/wolfi/git@2.39.0-r1?arch=armv7",
        "pkg:apk/wolfi/git@2.39.0-r1?arch=x86_64",
    ]
    assert fixed.justification is None
    assert fixed.impact_statement is None
    assert fixed.timestamp == datetime(2023, 1, 9, 0, 2, 3, 647787, UTC)


def test_subcomponents_aliases_and_last_updated(openvex, caplog):
    """Subcomponents replace their product; last_updated wins."""
    with caplog.at_level(logging.WARNING):
        log4j = OPENVEX.parse(openvex)[1]
    assert log4j.vulnerabilities == ["CVE-2021-44228", "GHSA-JFH8-C2JP-5V3Q"]
    assert log4j.products == [
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
    ]
    assert log4j.status == "not_affected"
    assert log4j.justification == "vulnerable_code_not_in_execute_path"
    assert log4j.impact_statement == "JNDI lookups are disabled."
    assert log4j.timestamp == datetime(2023, 3, 1, 9, tzinfo=UTC)
    assert caplog.messages == [
        "OpenVEX statement on CVE-2021-44228: product"
        " https://example.com/components/no-purl has no purl, ignored"
    ]


def test_statement_without_purl_is_dropped(caplog):
    """A statement left with no purl suppresses nothing, with a warning."""
    document = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "statements": [
            {"vulnerability": {"name": "CVE-2024-0001"}, "status": "fixed"},
            {
                "vulnerability": {"name": "CVE-2024-0002"},
                "products": [{"identifiers": {"cpe23": "cpe:2.3:a:x:y"}}],
                "status": "fixed",
            },
        ],
    }
    with caplog.at_level(logging.WARNING):
        assert OPENVEX.parse(document) == []
    assert caplog.messages == [
        "OpenVEX statement on CVE-2024-0001 names no product, ignored",
        "OpenVEX statement on CVE-2024-0002: product without @id has no"
        " purl, ignored",
    ]


def test_invalid_document_is_rejected():
    """A statement without vulnerability name is invalid OpenVEX."""
    document = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "statements": [{"vulnerability": {}, "status": "fixed"}],
    }
    with pytest.raises(ValidationError):
        OPENVEX.parse(document)
