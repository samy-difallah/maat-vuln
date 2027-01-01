"""Tests for matching VEX statements to findings."""

from datetime import UTC, datetime

import pytest

from maat_vuln.models import Component, Finding, VexStatement
from maat_vuln.vex import find_suppression

LOG4SHELL = "CVE-2021-44228"
LOG4J = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"


def statement(
    vulnerabilities=(LOG4SHELL,),
    products=(LOG4J,),
    timestamp=None,
    document_id="doc",
):
    """Build a not_affected statement, identified by its document ID."""
    return VexStatement(
        format="openvex",
        document_id=document_id,
        document_sha256="b" * 64,
        status="not_affected",
        justification=None,
        impact_statement=None,
        vulnerabilities=list(vulnerabilities),
        products=list(products),
        timestamp=timestamp,
    )


def finding(vuln_id=LOG4SHELL, purl=LOG4J, aliases=()):
    """Build a finding on a component purl."""
    return Finding(
        id=vuln_id,
        aliases=list(aliases),
        component=Component(purl=purl) if purl else None,
    )


@pytest.mark.parametrize(
    ("vex_purl", "finding_purl", "matches"),
    [
        (LOG4J, LOG4J, True),
        # Qualifiers are ignored on both sides.
        (f"{LOG4J}?type=jar", LOG4J, True),
        (LOG4J, f"{LOG4J}?classifier=sources", True),
        # A versionless VEX purl covers every version, not the reverse.
        ("pkg:maven/org.apache.logging.log4j/log4j-core", LOG4J, True),
        (LOG4J, "pkg:maven/org.apache.logging.log4j/log4j-core", False),
        (LOG4J, "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.0", False),
        # Canonical form: type case, PyPI name normalization, encoding.
        ("pkg:PyPI/Foo_Bar@1.0", "pkg:pypi/foo-bar@1.0", True),
        ("pkg:npm/%40angular/core@1.0", "pkg:npm/@angular/core@1.0", True),
        ("pkg:npm/core@1.0", "pkg:npm/%40angular/core@1.0", False),
        # Not every tool writes the v of Go versions.
        ("pkg:golang/a.org/net@0.7.0", "pkg:golang/a.org/net@v0.7.0", True),
        ("pkg:golang/a.org/net@v0.7.0", "pkg:golang/a.org/net@0.7.0", True),
        ("pkg:golang/a.org/net@0.8.0", "pkg:golang/a.org/net@v0.7.0", False),
        ("not a purl", LOG4J, False),
        (LOG4J, "not a purl", False),
    ],
)
def test_purl_matching(vex_purl, finding_purl, matches):
    """Purls match in canonical form, qualifiers ignored."""
    found = find_suppression(
        finding(purl=finding_purl), [statement(products=[vex_purl])]
    )
    assert (found is not None) is matches


@pytest.mark.parametrize(
    "finding_purl",
    ["pkg:deb/debian/a@4.13?epoch=1", "pkg:deb/debian/a@1%3A4.13"],
)
@pytest.mark.parametrize(
    ("vex_purl", "matches"),
    [
        ("pkg:deb/debian/a@1%3A4.13", True),
        ("pkg:deb/debian/a@4.13?epoch=1", True),
        ("pkg:deb/debian/a@4.13", True),
        ("pkg:deb/debian/a", True),
        ("pkg:deb/debian/a@2%3A4.13", False),
        ("pkg:deb/debian/a@4.13?epoch=2", False),
        ("pkg:deb/debian/a@1%3A4.14", False),
    ],
)
def test_epoch_matches_in_both_forms(vex_purl, matches, finding_purl):
    """The verdict does not depend on how a tool writes the epoch.

    Merged findings keep the first purl: it would otherwise depend on
    the order of the input documents.
    """
    found = find_suppression(
        finding(purl=finding_purl), [statement(products=[vex_purl])]
    )
    assert (found is not None) is matches


@pytest.mark.parametrize(
    ("vex_purl", "matches"),
    [
        ("pkg:deb/debian/a@1%3A4.13", False),
        ("pkg:deb/debian/a@4.13?epoch=1", True),
    ],
)
def test_epoch_only_in_vex(vex_purl, matches):
    """An epoch the finding lacks counts in the version only."""
    found = find_suppression(
        finding(purl="pkg:deb/debian/a@4.13"),
        [statement(products=[vex_purl])],
    )
    assert (found is not None) is matches


def test_alias_matches():
    """A statement naming one of the finding's aliases applies."""
    statements = [statement(vulnerabilities=["GHSA-JFH8-C2JP-5V3Q"])]
    assert find_suppression(
        finding(aliases=["GHSA-jfh8-c2jp-5v3q"]), statements
    )
    assert not find_suppression(finding(), statements)


def test_finding_without_purl_is_never_suppressed():
    """Only purls identify products: no purl, no suppression."""
    assert not find_suppression(finding(purl=None), [statement()])
    bom_ref = Finding(id=LOG4SHELL, component=Component(bom_ref=LOG4J))
    assert not find_suppression(bom_ref, [statement()])


def test_latest_statement_wins():
    """The latest timestamp wins, undated first, then input order."""
    statements = [
        statement(
            document_id="new", timestamp=datetime(2026, 2, 1, tzinfo=UTC)
        ),
        statement(
            document_id="old", timestamp=datetime(2026, 1, 1, tzinfo=UTC)
        ),
        statement(document_id="undated"),
    ]
    assert find_suppression(finding(), statements).document_id == "new"
    undated = [statement(document_id="first"), statement(document_id="last")]
    assert find_suppression(finding(), undated).document_id == "last"
