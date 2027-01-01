"""Tests for the finding input models."""

import pytest
from pydantic import ValidationError

from maat_vuln.models import (
    Component,
    CvssInput,
    Finding,
    FindingKey,
    Provenance,
    merge_findings,
)


def test_ids_are_normalized():
    """IDs are stripped, uppercased, deduplicated and sorted."""
    finding = Finding(
        id=" cve-2024-0001 ",
        aliases=[
            "ghsa-xxxx-yyyy-zzzz",
            "GHSA-XXXX-YYYY-ZZZZ",
            "cve-2024-0001",
        ],
    )
    assert finding.id == "CVE-2024-0001"
    assert finding.aliases == ["GHSA-XXXX-YYYY-ZZZZ"]


def test_empty_id_is_rejected():
    """A blank ID is not a finding."""
    with pytest.raises(ValidationError):
        Finding(id="  ")


@pytest.mark.parametrize(
    "finding",
    [
        {"id": "cve-list.txt"},
        {"id": "CVE-2021-442"},
        {"id": "GHSA-xxxx-yyyy-zzzz", "aliases": ["CVE-21-44228"]},
    ],
)
def test_malformed_cve_is_rejected(finding):
    """An ID or alias with the CVE prefix must be a well-formed CVE."""
    with pytest.raises(ValidationError, match="malformed CVE ID"):
        Finding.model_validate(finding)


def test_unknown_fields_are_ignored():
    """Input is tolerant of fields outside the contract."""
    finding = Finding.model_validate({"id": "CVE-2024-0001", "severity": "x"})
    assert not hasattr(finding, "severity")


def test_cve_id_stays_pivot():
    """A CVE ID is kept even when other CVE aliases sort lower."""
    finding = Finding(id="CVE-2024-0002", aliases=["CVE-2020-0001"])
    assert finding.id == "CVE-2024-0002"
    assert finding.aliases == ["CVE-2020-0001"]


def test_only_cve_alias_becomes_pivot():
    """A non-CVE ID gives way to its only CVE alias."""
    finding = Finding(id="GHSA-xxxx-yyyy-zzzz", aliases=["CVE-2021-9999"])
    assert finding.id == "CVE-2021-9999"
    assert finding.aliases == ["GHSA-XXXX-YYYY-ZZZZ"]


def test_advisory_with_several_cves_is_split():
    """Each CVE of an advisory is a finding, without the advisory CVSS."""
    component = Component(name="a")
    source = Provenance(tool="psirt")
    advisory = Finding(
        id="ACME-SA-1",
        aliases=["CVE-2021-10000", "OSV-2024-1", "CVE-2021-9999"],
        component=component,
        cvss=[CvssInput(version="3.1", base_score=9.8)],
        sources=[source],
    )
    assert advisory.id == "ACME-SA-1"
    assert [
        (f.id, f.aliases, f.component, f.cvss, f.sources)
        for f in merge_findings([advisory])
    ] == [
        (cve, ["ACME-SA-1", "OSV-2024-1"], component, [], [source])
        for cve in ("CVE-2021-10000", "CVE-2021-9999")
    ]


def test_cve_with_cve_aliases_is_not_split():
    """A CVE ID stays one finding, whatever CVE aliases it has."""
    finding = Finding(id="CVE-2024-0002", aliases=["CVE-2020-0001"])
    assert merge_findings([finding]) == [finding]


def test_id_without_cve_stays_pivot():
    """Findings without a CVE keep their own ID."""
    finding = Finding(id="GHSA-xxxx-yyyy-zzzz", aliases=["OSV-2024-1"])
    assert finding.id == "GHSA-XXXX-YYYY-ZZZZ"
    assert finding.aliases == ["OSV-2024-1"]


@pytest.mark.parametrize(
    ("component", "expected"),
    [
        (
            Component(purl="pkg:pypi/a@1", bom_ref="r", name="a"),
            "pkg:pypi/a@1",
        ),
        (Component(bom_ref="r", name="a", version="1"), "r"),
        (Component(name="a", version="1"), "a@1"),
        (Component(name="a"), "a"),
        (Component(version="1"), None),
        (None, None),
    ],
)
def test_key_component_fallbacks(component, expected):
    """The component key falls back from purl to name."""
    finding = Finding(id="CVE-2024-0001", component=component)
    assert finding.key == FindingKey(id="CVE-2024-0001", component=expected)


@pytest.mark.parametrize(
    "cvss",
    [
        {"version": "3.1", "base_score": 10.5},
        {"version": "3.1", "base_score": -1},
        {"version": "3.2", "base_score": 5.0},
        {"version": "3.1"},
    ],
)
def test_invalid_cvss_is_rejected(cvss):
    """Scores stay within 0-10, versions are known, base_score required."""
    with pytest.raises(ValidationError):
        CvssInput.model_validate(cvss)


def test_merge_unions_same_key():
    """Findings sharing a key merge aliases, CVSS values and sources."""
    cvss = CvssInput(version="3.1", base_score=9.8)
    trivy = Provenance(tool="trivy")
    first = Finding(
        id="GHSA-xxxx-yyyy-zzzz",
        aliases=["CVE-2024-0001"],
        cvss=[cvss],
        sources=[trivy],
    )
    second = Finding(
        id="CVE-2024-0001",
        aliases=["OSV-2024-1"],
        cvss=[cvss, CvssInput(version="4.0", base_score=9.3)],
        sources=[trivy, Provenance(tool="grype")],
    )
    [merged] = merge_findings([first, second])
    assert merged.id == "CVE-2024-0001"
    assert merged.aliases == ["GHSA-XXXX-YYYY-ZZZZ", "OSV-2024-1"]
    assert [c.version for c in merged.cvss] == ["3.1", "4.0"]
    assert [s.tool for s in merged.sources] == ["trivy", "grype"]


def test_merge_keeps_distinct_keys_in_order():
    """Different components or IDs stay separate, in first-seen order."""
    findings = [
        Finding(id="CVE-2024-0002"),
        Finding(id="CVE-2024-0001", component=Component(name="a")),
        Finding(id="CVE-2024-0001", component=Component(name="b")),
        Finding(id="cve-2024-0002"),
    ]
    merged = merge_findings(findings)
    assert [f.key for f in merged] == [
        FindingKey(id="CVE-2024-0002", component=None),
        FindingKey(id="CVE-2024-0001", component="a"),
        FindingKey(id="CVE-2024-0001", component="b"),
    ]


def on_purls(*purls):
    """Report one CVE on each component purl."""
    return [
        Finding(id="CVE-2024-0001", component=Component(purl=purl))
        for purl in purls
    ]


@pytest.mark.parametrize(
    ("first", "second"),
    [
        # Trivy and Grype on Debian, Alpine, Red Hat and a Go binary.
        (
            "pkg:deb/debian/libssl3@3.0.14-1?arch=amd64&distro=debian-12.7",
            "pkg:deb/debian/libssl3@3.0.14-1"
            "?arch=amd64&distro=debian-12&upstream=openssl",
        ),
        (
            "pkg:apk/alpine/libssl1.1@1.1.1k-r0?arch=x86_64&distro=3.14.0",
            "pkg:apk/alpine/libssl1.1@1.1.1k-r0"
            "?arch=x86_64&distro=alpine-3.14.0&upstream=openssl",
        ),
        (
            "pkg:rpm/redhat/gawk@5.1.0-6.el9?arch=x86_64&distro=redhat-9.1",
            "pkg:rpm/redhat/gawk@5.1.0-6.el9?arch=x86_64&distro=rhel-9.1"
            "&upstream=gawk-5.1.0-6.el9.src.rpm",
        ),
        # Debian epoch: a qualifier for Trivy, in the version for Grype.
        (
            "pkg:deb/debian/login@4.13-1%2Bb1?arch=amd64&epoch=1",
            "pkg:deb/debian/login@1%3A4.13-1%2Bb1?arch=amd64",
        ),
        # Syft and Grype identify each package in the bom-refs they write.
        (
            "pkg:pypi/aiohttp@3.9.1",
            "pkg:pypi/aiohttp@3.9.1?package-id=b884ad4c8539df96",
        ),
        ("pkg:golang/stdlib@v1.27.0", "pkg:golang/stdlib@1.27.0"),
        ("pkg:pypi/Django@4.2", "pkg:pypi/django@4.2"),
    ],
)
def test_merge_same_package_across_tools(first, second):
    """Two spellings of a package merge; the first purl is kept."""
    for purls in ((first, second), (second, first)):
        [merged] = merge_findings(on_purls(*purls))
        assert merged.component.purl == purls[0]


@pytest.mark.parametrize(
    ("first", "second"),
    [
        ("pkg:deb/debian/a@1?arch=amd64", "pkg:deb/debian/a@1?arch=arm64"),
        ("pkg:deb/debian/a@1", "pkg:deb/ubuntu/a@1"),
        ("pkg:deb/debian/a@1?epoch=1", "pkg:deb/debian/a@1"),
        ("pkg:npm/a@v1", "pkg:npm/a@1"),
        ("pkg:golang/a@v1.0.0", "pkg:golang/a"),
        ("not a purl", "Not a purl"),
    ],
)
def test_merge_keeps_different_packages(first, second):
    """Another architecture, distribution or version is not merged."""
    findings = on_purls(first, second)
    assert merge_findings(findings) == findings
