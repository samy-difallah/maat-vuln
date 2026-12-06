"""VEX statements, and the suppression one puts on a decision."""

from typing import Annotated, Literal

from pydantic import Field

from maat_vuln.models.finding import VulnId
from maat_vuln.models.signals import SHA256_PATTERN, OutputModel, UtcDatetime

# Only the statuses that suppress a finding, under their OpenVEX names.
VexStatus = Literal["not_affected", "fixed"]


class SuppressedBy(OutputModel):
    """VEX statement that suppresses a finding, and its document."""

    format: str
    document_id: str | None
    document_sha256: Annotated[str, Field(pattern=SHA256_PATTERN)]
    status: VexStatus
    justification: str | None
    impact_statement: str | None


class VexStatement(SuppressedBy):
    """Statement that some vulnerabilities do not affect some products.

    ``vulnerabilities`` holds every ID of the vulnerability, normalized
    as finding IDs are; ``products`` holds package URLs.
    """

    vulnerabilities: list[VulnId] = Field(min_length=1)
    products: list[str] = Field(min_length=1)
    timestamp: UtcDatetime | None

    @property
    def suppression(self) -> SuppressedBy:
        """The part of the statement a suppressed decision records."""
        return SuppressedBy.model_validate(
            self.model_dump(include=set(SuppressedBy.model_fields))
        )
