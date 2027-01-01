"""Tests for the decision and report output models."""

import json
from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from maat_vuln.models import (
    SCHEMA_VERSION,
    Decision,
    Explanation,
    FindingKey,
    Flag,
    KevSignal,
    PolicyRef,
    Report,
    Selection,
    Signals,
    Summary,
    SuppressedBy,
    VexStatement,
)

SNAPSHOT_ID = "a" * 64

DECISION = Decision(
    finding_key=FindingKey(id="CVE-2024-0001", component=None),
    aliases=[],
    sources=[],
    priority="CRITICAL",
    rule_id="p1.kev",
    flags=[Flag.EPSS_MISSING],
    explanation=Explanation(
        rule="vulnerability is in KEV",
        thresholds={},
        signals=Signals(kev=KevSignal(in_kev=True), epss=None),
    ),
    policy_id="maat-default",
    policy_version=1,
    snapshot_id=SNAPSHOT_ID,
)

SUMMARY = Summary(
    CRITICAL=1, HIGH=0, MEDIUM=0, LOW=0, unscored=0, suppressed=0
)


def make_report(**overrides):
    """Build a valid report, with some fields replaced."""
    fields = {
        "generated_at": datetime(2026, 10, 19, 12, tzinfo=UTC),
        "maat_version": "0.1.0",
        "policy": PolicyRef(id="maat-default", version=1),
        "snapshot_id": SNAPSHOT_ID,
        "decisions": [DECISION],
        "summary": SUMMARY,
    } | overrides
    return Report.model_validate(fields)


def test_report_round_trips():
    """A dumped report validates back to an equal report."""
    report = make_report()
    assert Report.model_validate_json(report.model_dump_json()) == report


def test_schema_version_is_dumped():
    """The default schema_version is part of every report."""
    assert make_report().model_dump()["schema_version"] == SCHEMA_VERSION


def test_generated_at_is_utc():
    """Timestamps are converted to UTC and dumped in RFC 3339."""
    paris = timezone(timedelta(hours=2))
    report = make_report(generated_at=datetime(2026, 10, 19, 14, tzinfo=paris))
    assert json.loads(report.model_dump_json())["generated_at"] == (
        "2026-10-19T12:00:00Z"
    )


def test_naive_generated_at_is_rejected():
    """A timestamp without a time zone is ambiguous."""
    with pytest.raises(ValidationError):
        make_report(generated_at=datetime(2026, 10, 19, 12))


@pytest.mark.parametrize(
    "moment", ["9999-12-31T23:59:59-01:00", "0001-01-01T00:00:00+01:00"]
)
def test_generated_at_out_of_range_in_utc_is_rejected(moment):
    """A timestamp that leaves years 1 to 9999 in UTC is invalid."""
    with pytest.raises(ValidationError, match="date out of range in UTC"):
        make_report(generated_at=moment)


@pytest.mark.parametrize("snapshot_id", ["a" * 63, "A" * 64, "g" * 64])
def test_bad_snapshot_id_is_rejected(snapshot_id):
    """Snapshot IDs are lowercase SHA-256 hex digests."""
    with pytest.raises(ValidationError):
        make_report(snapshot_id=snapshot_id)


@pytest.mark.parametrize(
    "override", [{"priority": "P5"}, {"flags": ["not_a_flag"]}]
)
def test_unknown_priority_or_flag_is_rejected(override):
    """Priorities and flags come from closed lists."""
    with pytest.raises(ValidationError):
        Decision.model_validate(DECISION.model_dump() | override)


def test_unscored_decision_has_null_priority():
    """An unscored decision dumps its priority as null."""
    decision = DECISION.model_copy(update={"priority": None})
    assert json.loads(decision.model_dump_json())["priority"] is None


def test_summary_needs_every_priority():
    """Summary keys are fixed, zero counts included."""
    with pytest.raises(ValidationError):
        Summary.model_validate({"CRITICAL": 1})


def test_selection_is_absent_by_default():
    """A report that keeps every decision has no selection field."""
    assert "selection" not in make_report().model_dump()


def test_selection_dumps_only_given_criteria():
    """A criterion not given is left out; the total is always there."""
    report = make_report(selection=Selection(top=1, total=3))
    assert report.model_dump()["selection"] == {"top": 1, "total": 3}
    assert Report.model_validate_json(report.model_dump_json()) == report


SUPPRESSED_BY = SuppressedBy(
    format="openvex",
    document_id="https://example.com/vex-1",
    document_sha256="b" * 64,
    status="not_affected",
    justification="vulnerable_code_not_present",
    impact_statement=None,
)


def test_suppressed_by_is_absent_by_default():
    """A decision no VEX statement suppresses has no suppressed_by."""
    assert "suppressed_by" not in DECISION.model_dump()


def test_suppressed_by_round_trips():
    """A suppressed decision dumps its statement, null fields included."""
    decision = DECISION.model_copy(update={"suppressed_by": SUPPRESSED_BY})
    dumped = json.loads(decision.model_dump_json())
    assert dumped["suppressed_by"]["impact_statement"] is None
    assert Decision.model_validate(dumped) == decision


def test_unsuppressing_status_is_rejected():
    """Only not_affected and fixed suppress a finding."""
    with pytest.raises(ValidationError):
        SuppressedBy.model_validate(
            SUPPRESSED_BY.model_dump() | {"status": "affected"}
        )


def test_statement_normalizes_ids_and_timestamp():
    """Statement IDs are uppercased and timestamps converted to UTC."""
    statement = VexStatement(
        **SUPPRESSED_BY.model_dump(),
        vulnerabilities=["cve-2024-0001"],
        products=["pkg:pypi/foo@1.0"],
        timestamp=datetime(2026, 1, 1, 2, tzinfo=timezone(timedelta(hours=2))),
    )
    assert statement.vulnerabilities == ["CVE-2024-0001"]
    assert statement.timestamp == datetime(2026, 1, 1, tzinfo=UTC)
    assert statement.suppression == SUPPRESSED_BY
