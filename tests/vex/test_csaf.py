"""Tests for the CSAF VEX format."""

import logging
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from maat_vuln.vex import document_sha256, load_formats

CSAF = next(f for f in load_formats() if f.name == "csaf")
RELEASE_DATE = datetime(2024, 5, 1, 10, tzinfo=UTC)


@pytest.mark.parametrize(
    ("document", "detected"),
    [
        ({"document": {"csaf_version": "2.0"}}, True),
        ({"document": {"csaf_version": "2.1"}}, False),
        ({"document": "2.0"}, False),
        ({"bomFormat": "CycloneDX"}, False),
        ([], False),
    ],
)
def test_detect(document, detected):
    """CSAF 2.0 is recognized by its csaf_version, 2.1 is not."""
    assert CSAF.detect(document) is detected


def test_only_suppressing_statuses_are_kept(csaf):
    """Known affected and under investigation products are dropped."""
    statements = CSAF.parse(csaf)
    assert [(s.products[0], s.status) for s in statements] == [
        ("pkg:rpm/redhat/nghttp2@1.33.0-5.el8_8.3?arch=src", "fixed"),
        ("pkg:golang/golang.org/x/net@v0.17.0", "not_affected"),
        ("pkg:golang/google.golang.org/grpc@v1.58.3", "fixed"),
    ]
    assert {s.document_id for s in statements} == {"EXAMPLE-VEX-2023-44487"}
    assert {s.document_sha256 for s in statements} == {document_sha256(csaf)}
    assert {s.format for s in statements} == {"csaf"}
    assert {s.timestamp for s in statements} == {RELEASE_DATE}


def test_relationship_takes_its_component_purl(csaf):
    """A relationship without purl resolves through product_reference."""
    nghttp2 = CSAF.parse(csaf)[0]
    assert nghttp2.vulnerabilities == ["CVE-2023-44487", "GHSA-QPPJ-FM5R-HXR3"]
    assert nghttp2.justification is None
    assert nghttp2.impact_statement is None


def test_relationship_to_a_later_relationship(csaf):
    """A chain of relationships resolves whatever their order."""
    relationships = csaf["product_tree"]["relationships"]
    component = relationships[0]["full_product_name"]["product_id"]
    for reference, product_id in [(component, "inner"), ("inner", "outer")]:
        relationships.insert(
            0,
            {
                "product_reference": reference,
                "full_product_name": {"product_id": product_id},
            },
        )
    status = csaf["vulnerabilities"][0]["product_status"]
    status["fixed"] = ["outer", "inner", component]
    assert [s.products for s in CSAF.parse(csaf)[:3]] == [
        ["pkg:rpm/redhat/nghttp2@1.33.0-5.el8_8.3?arch=src"]
    ] * 3


def test_circular_relationships_have_no_purl(csaf, caplog):
    """Relationships that reference each other are ignored, warned."""
    csaf["product_tree"]["relationships"] = [
        {
            "product_reference": reference,
            "full_product_name": {"product_id": product_id},
        }
        for reference, product_id in [("b", "a"), ("a", "b"), ("c", "c")]
    ]
    status = csaf["vulnerabilities"][0]["product_status"]
    status["fixed"] = ["a", "b", "c"]
    with caplog.at_level(logging.WARNING):
        statements = CSAF.parse(csaf)
    assert "fixed" not in {
        s.status for s in statements if "CVE-2023-44487" in s.vulnerabilities
    }
    assert [m for m in caplog.messages if "vendored" not in m][:3] == [
        f"CSAF statement on CVE-2023-44487: product {product_id} has no"
        " purl, ignored"
        for product_id in "abc"
    ]


def test_flag_by_group_and_impact_threat(csaf):
    """The flag names the product by group; only impact threats count."""
    x_net = CSAF.parse(csaf)[1]
    assert x_net.justification == "vulnerable_code_not_in_execute_path"
    assert x_net.impact_statement == "The HTTP/2 server is never started."


def test_ids_without_cve_and_first_fixed(csaf):
    """The ids give the vulnerability IDs; first_fixed means fixed."""
    grpc = CSAF.parse(csaf)[2]
    assert grpc.vulnerabilities == ["GHSA-M425-MQ94-257G"]
    assert grpc.justification is None


def test_unusable_statements_are_warned(csaf, caplog):
    """A product without purl or a vulnerability without ID is ignored."""
    with caplog.at_level(logging.WARNING):
        CSAF.parse(csaf)
    assert caplog.messages == [
        "CSAF statement on CVE-2023-44487: product vendored has no purl,"
        " ignored",
        "CSAF vulnerability without CVE or ID, ignored",
    ]


def test_relationship_with_own_purl():
    """A relationship's own purl comes before its component's."""
    document = {
        "document": {
            "csaf_version": "2.0",
            "tracking": {
                "id": "X",
                "current_release_date": "2024-01-01T00:00:00Z",
            },
        },
        "product_tree": {
            "relationships": [
                {
                    "product_reference": "unknown",
                    "full_product_name": {
                        "product_id": "app:lib",
                        "product_identification_helper": {
                            "purl": "pkg:pypi/lib@1.0"
                        },
                    },
                }
            ]
        },
        "vulnerabilities": [
            {
                "cve": "CVE-2024-0001",
                "product_status": {"known_not_affected": ["app:lib"]},
            }
        ],
    }
    assert CSAF.parse(document)[0].products == ["pkg:pypi/lib@1.0"]


def test_invalid_document_is_rejected():
    """A document without tracking is not valid CSAF."""
    with pytest.raises(ValidationError):
        CSAF.parse({"document": {"csaf_version": "2.0"}})
