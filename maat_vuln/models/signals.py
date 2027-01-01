"""Per-vulnerability signals resolved from the snapshot.

A field left at ``MISSING`` was not computed and is dropped on dump; a
``None`` field was looked up without result and is dumped as ``null``.
"""

from datetime import UTC, date, datetime
from typing import Annotated, Literal

from pydantic import (
    MISSING,
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
)

from maat_vuln.models.finding import CvssScore, CvssVersion

Probability = Annotated[float, Field(ge=0, le=1)]

SHA256_PATTERN = r"^[0-9a-f]{64}$"


def _to_utc(value: datetime) -> datetime:
    """Convert a moment to UTC.

    Raises:
        ValueError: its UTC date is before year 1 or after year 9999.
    """
    try:
        return value.astimezone(UTC)
    except OverflowError as error:
        msg = "date out of range in UTC"
        raise ValueError(msg) from error


UtcDatetime = Annotated[AwareDatetime, AfterValidator(_to_utc)]


class OutputModel(BaseModel):
    """Base of the output contract, which is strict."""

    model_config = ConfigDict(extra="forbid")


class KevSignal(OutputModel):
    """CISA KEV status; the details are absent when not in KEV."""

    in_kev: bool
    date_added: date | MISSING = MISSING
    due_date: date | MISSING = MISSING
    known_ransomware_campaign_use: bool | MISSING = MISSING


class EpssSignal(OutputModel):
    """FIRST EPSS score of a vulnerability."""

    probability: Probability
    percentile: Probability
    model_version: str
    score_date: date


class CvssValue(OutputModel):
    """CVSS value with its provenance."""

    version: CvssVersion
    base_score: CvssScore
    vector: str | None
    source: Literal["input", "vulnerability-lookup"]


class CvssSignal(OutputModel):
    """Every known CVSS value and the one selected by the policy."""

    values: list[CvssValue] = Field(min_length=1)
    selected: CvssValue


class Signals(OutputModel):
    """KEV, EPSS and CVSS signals of one vulnerability."""

    kev: KevSignal | MISSING = MISSING
    epss: EpssSignal | MISSING | None = MISSING
    cvss: CvssSignal | MISSING | None = MISSING
