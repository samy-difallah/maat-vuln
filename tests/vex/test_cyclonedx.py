"""Tests for the CycloneDX VEX format."""

import logging
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from maat_vuln.vex import document_sha256, load_formats

CYCLONEDX = next(f for f in load_formats() if f.name == "cyclonedx")
SERIAL_NUMBER = "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"


@pytest.mark.parametrize(
    ("document", "detected"),
    [
        ({"bomFormat": "CycloneDX"}, True),
        ({"bomFormat": "SPDX"}, False),
        ({"@context": "https://openvex.dev/ns/v0.2.0"}, False),
        ([], False),
    ],
)
def test_detect(document, detected):
    """CycloneDX is recognized by its bomFormat."""
    assert CYCLONEDX.detect(document) is detected


def test_only_suppressing_analyses_are_kept(cyclonedx):
    """Exploitable, in_triage and missing analyses are dropped."""
    statements = CYCLONEDX.parse(cyclonedx)
    assert [(s.vulnerabilities[0], s.status) for s in statements] == [
        ("CVE-2020-25649", "not_affected"),
        ("CVE-2021-44228", "fixed"),
        ("CVE-2023-44487", "not_affected"),
    ]
    assert {s.document_id for s in statements} == {SERIAL_NUMBER}
    assert {s.document_sha256 for s in statements} == {
        document_sha256(cyclonedx)
    }
    assert {s.format for s in statements} == {"cyclonedx"}


def test_bom_link_references_and_document_timestamp(cyclonedx):
    """A BOM-Link names its purl; the BOM timestamp is the fallback."""
    jackson = CYCLONEDX.parse(cyclonedx)[0]
    assert jackson.vulnerabilities == [
        "CVE-2020-25649",
        "SNYK-JAVA-COMFASTERXMLJACKSONCORE-1048302",
    ]
    assert jackson.products == [
        "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.10.0?type=jar"
    ]
    assert jackson.justification == "code_not_reachable"
    assert jackson.impact_statement.startswith("Automated dataflow")
    assert jackson.timestamp == datetime(2024, 5, 1, 10, tzinfo=UTC)


def test_component_refs_and_last_updated(cyclonedx, caplog):
    """Refs resolve to nested components or are purls; lastUpdated wins."""
    with caplog.at_level(logging.WARNING):
        log4j = CYCLONEDX.parse(cyclonedx)[1]
    assert log4j.vulnerabilities == ["CVE-2021-44228", "GHSA-JFH8-C2JP-5V3Q"]
    assert log4j.products == [
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
        "pkg:golang/golang.org/x/net@v0.17.0#http2",
    ]
    assert log4j.justification is None
    assert log4j.impact_statement is None
    assert log4j.timestamp == datetime(2024, 2, 1, 9, tzinfo=UTC)
    assert caplog.messages == [
        "CycloneDX statement on CVE-2021-44228: ref no-purl has no purl,"
        " ignored"
    ]


def test_first_issued_and_metadata_component(cyclonedx):
    """The subject component resolves; firstIssued is the fallback."""
    statement = CYCLONEDX.parse(cyclonedx)[2]
    assert statement.products == ["pkg:oci/app@sha256%3Aabc"]
    assert statement.timestamp == datetime(2024, 3, 1, tzinfo=UTC)


def test_statement_without_purl_is_dropped(caplog):
    """An analysis left with no purl suppresses nothing, with a warning."""
    document = {
        "bomFormat": "CycloneDX",
        "vulnerabilities": [
            {"id": "CVE-2024-0001", "analysis": {"state": "resolved"}},
            {
                "id": "CVE-2024-0002",
                "analysis": {"state": "not_affected"},
                "affects": [{"ref": "urn:cdx:x/1#component-a"}],
            },
        ],
    }
    with caplog.at_level(logging.WARNING):
        assert CYCLONEDX.parse(document) == []
    assert caplog.messages == [
        "CycloneDX statement on CVE-2024-0001 names no product, ignored",
        "CycloneDX statement on CVE-2024-0002: ref urn:cdx:x/1#component-a"
        " has no purl, ignored",
    ]


def test_invalid_document_is_rejected():
    """A vulnerability without ID cannot be a statement."""
    document = {
        "bomFormat": "CycloneDX",
        "vulnerabilities": [{"analysis": {"state": "resolved"}}],
    }
    with pytest.raises(ValidationError):
        CYCLONEDX.parse(document)
