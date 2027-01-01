"""Matching VEX statements to findings, and settling their conflicts."""

from collections.abc import Sequence
from datetime import UTC, datetime

from maat_vuln.models import (
    Finding,
    SuppressedBy,
    VexStatement,
    parse_purl,
    split_epoch,
)

# Sorts statements without a timestamp before every dated one.
EARLIEST = datetime.min.replace(tzinfo=UTC)


def _matches(vex_purl: str, finding_purl: str) -> bool:
    """Tell whether a VEX purl names the finding's component.

    Qualifiers are ignored, except an epoch that both purls give; a VEX
    purl without a version matches every version of the package.
    """
    vex, found = parse_purl(vex_purl), parse_purl(finding_purl)
    if vex is None or found is None:
        return False
    if (vex.type, vex.namespace, vex.name, vex.subpath) != (
        found.type,
        found.namespace,
        found.name,
        found.subpath,
    ):
        return False
    epoch, version = split_epoch(found)
    if vex.version is None or epoch is None:
        return vex.version in (None, found.version)
    vex_epoch, vex_version = split_epoch(vex)
    return vex_version == version and vex_epoch in (None, epoch)


def find_suppression(
    finding: Finding, statements: Sequence[VexStatement]
) -> SuppressedBy | None:
    """Find the statement that suppresses a finding, if any.

    A statement applies when it names one of the finding's IDs and its
    component purl. Among several, the last one wins in timestamp order,
    undated ones first, then in the order given.
    """
    purl = finding.component.purl if finding.component else None
    if not purl:
        return None
    ids = {finding.id, *finding.aliases}
    applying = [
        (index, statement)
        for index, statement in enumerate(statements)
        if ids.intersection(statement.vulnerabilities)
        and any(_matches(product, purl) for product in statement.products)
    ]
    if not applying:
        return None
    _, winner = max(
        applying,
        key=lambda pair: (pair[1].timestamp or EARLIEST, pair[0]),
    )
    return winner.suppression
