"""CycloneDX VEX, JSON, spec 1.4 to 1.6 (https://cyclonedx.org/docs/)."""

import logging

from pydantic import AwareDatetime, BaseModel, Field, JsonValue

from maat_vuln.models import VexStatement, VexStatus
from maat_vuln.vex.registry import document_sha256

BOM_FORMAT = "CycloneDX"
BOM_LINK_PREFIX = "urn:cdx:"
PURL_PREFIX = "pkg:"
# Suppressing ``analysis.state`` values, under their OpenVEX names.
STATUSES: dict[str, VexStatus] = {
    "not_affected": "not_affected",
    "false_positive": "not_affected",
    "resolved": "fixed",
    "resolved_with_pedigree": "fixed",
}

logger = logging.getLogger(__name__)


class _Component(BaseModel):
    """Component of the BOM, with its nested components."""

    bom_ref: str | None = Field(None, alias="bom-ref")
    purl: str | None = None
    components: list["_Component"] = []


class _Reference(BaseModel):
    """Same vulnerability under another ID."""

    id: str


class _Affects(BaseModel):
    """Reference to a component the analysis is about."""

    ref: str


class _Analysis(BaseModel):
    """Impact analysis of a vulnerability: the VEX statement itself."""

    state: str | None = None
    justification: str | None = None
    detail: str | None = None
    # Both appeared in CycloneDX 1.5.
    first_issued: AwareDatetime | None = Field(None, alias="firstIssued")
    last_updated: AwareDatetime | None = Field(None, alias="lastUpdated")


class _Vulnerability(BaseModel):
    """Vulnerability entry of the BOM, with its analysis."""

    # Optional in the spec, but a statement cannot exist without it.
    id: str
    references: list[_Reference] = []
    affects: list[_Affects] = []
    analysis: _Analysis = _Analysis()


class _Metadata(BaseModel):
    """BOM metadata: its timestamp and subject component."""

    timestamp: AwareDatetime | None = None
    component: _Component | None = None


class _Bom(BaseModel):
    """The parts of a CycloneDX BOM that statements are read from."""

    serial_number: str | None = Field(None, alias="serialNumber")
    metadata: _Metadata = _Metadata()
    components: list[_Component] = []
    vulnerabilities: list[_Vulnerability] = []


def _index(components: list[_Component]) -> dict[str, str]:
    """Map the bom-ref of every component with a purl to that purl."""
    index: dict[str, str] = {}
    for component in components:
        if component.bom_ref and component.purl:
            index[component.bom_ref] = component.purl
        index |= _index(component.components)
    return index


def _purl(ref: str, index: dict[str, str]) -> str | None:
    """Resolve an ``affects`` ref to a purl, ``None`` when it has none.

    A ref names a component of the document, or is itself a purl, or is
    a BOM-Link whose bom-ref part is a purl, as Syft and cdxgen write.
    """
    if ref in index:
        return index[ref]
    if ref.startswith(BOM_LINK_PREFIX):
        # The first "#" ends the BOM-Link; a purl subpath may hold more.
        ref = ref.partition("#")[2]
    return ref if ref.startswith(PURL_PREFIX) else None


class CycloneDxFormat:
    """Reads the vulnerability analyses of a CycloneDX JSON BOM."""

    name = "cyclonedx"

    def detect(self, document: JsonValue) -> bool:
        """Recognize a JSON object whose ``bomFormat`` is CycloneDX."""
        return (
            isinstance(document, dict)
            and document.get("bomFormat") == BOM_FORMAT
        )

    def parse(self, document: JsonValue) -> list[VexStatement]:
        """Read the analyses that state not affected or fixed.

        Raises:
            ValidationError: the document is not valid CycloneDX.
        """
        bom = _Bom.model_validate(document)
        subject = [bom.metadata.component] if bom.metadata.component else []
        index = _index([*subject, *bom.components])
        sha256 = document_sha256(document)
        statements = []
        for vuln in bom.vulnerabilities:
            analysis = vuln.analysis
            status = STATUSES.get(analysis.state or "")
            if status is None:
                continue
            purls = []
            for affects in vuln.affects:
                if purl := _purl(affects.ref, index):
                    purls.append(purl)
                else:
                    logger.warning(
                        "CycloneDX statement on %s: ref %s has no purl,"
                        " ignored",
                        vuln.id,
                        affects.ref,
                    )
            if not vuln.affects:
                logger.warning(
                    "CycloneDX statement on %s names no product, ignored",
                    vuln.id,
                )
            if not purls:
                continue
            statements.append(
                VexStatement(
                    format=self.name,
                    document_id=bom.serial_number,
                    document_sha256=sha256,
                    status=status,
                    justification=analysis.justification,
                    impact_statement=analysis.detail,
                    vulnerabilities=list(
                        dict.fromkeys(
                            [vuln.id, *(ref.id for ref in vuln.references)]
                        )
                    ),
                    products=purls,
                    timestamp=analysis.last_updated
                    or analysis.first_issued
                    or bom.metadata.timestamp,
                )
            )
        return statements


FORMAT = CycloneDxFormat()
