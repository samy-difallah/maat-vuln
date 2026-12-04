"""OpenVEX documents, spec v0.2.0 (https://github.com/openvex/spec)."""

import logging

from pydantic import AwareDatetime, BaseModel, Field, JsonValue

from maat_vuln.models import VexStatement, VexStatus
from maat_vuln.vex.registry import document_sha256

CONTEXT_PREFIX = "https://openvex.dev/ns"
PURL_PREFIX = "pkg:"
SUPPRESSING: frozenset[VexStatus] = frozenset({"not_affected", "fixed"})

logger = logging.getLogger(__name__)


class _Identifiers(BaseModel):
    """Identifiers of a component, by type."""

    purl: str | None = None


class _Component(BaseModel):
    """Product or subcomponent named by a statement."""

    id: str | None = Field(None, alias="@id")
    identifiers: _Identifiers = _Identifiers()

    @property
    def purl(self) -> str | None:
        """The purl identifier, else an ``@id`` that is a purl."""
        if self.identifiers.purl:
            return self.identifiers.purl
        if self.id and self.id.startswith(PURL_PREFIX):
            return self.id
        return None


class _Product(_Component):
    """Product, with the subcomponents a statement narrows it to."""

    subcomponents: list[_Component] = []


class _Vulnerability(BaseModel):
    """Vulnerability of a statement, by name and aliases."""

    name: str
    aliases: list[str] = []


class _Statement(BaseModel):
    """Status of a vulnerability in some products."""

    vulnerability: _Vulnerability
    products: list[_Product] = []
    status: str
    justification: str | None = None
    impact_statement: str | None = None
    timestamp: AwareDatetime | None = None
    last_updated: AwareDatetime | None = None


class _Document(BaseModel):
    """OpenVEX document: its ID, timestamp and statements."""

    id: str | None = Field(None, alias="@id")
    timestamp: AwareDatetime | None = None
    statements: list[_Statement] = []


def _purls(statement: _Statement) -> list[str]:
    """Purls of a statement's products, or of their subcomponents.

    Components without a purl are ignored, with a warning.
    """
    purls = []
    for product in statement.products:
        for component in product.subcomponents or [product]:
            if component.purl:
                purls.append(component.purl)
            else:
                logger.warning(
                    "OpenVEX statement on %s: product %s has no purl, ignored",
                    statement.vulnerability.name,
                    component.id or "without @id",
                )
    if not statement.products:
        logger.warning(
            "OpenVEX statement on %s names no product, ignored",
            statement.vulnerability.name,
        )
    return purls


class OpenVexFormat:
    """Reads OpenVEX documents."""

    name = "openvex"

    def detect(self, document: JsonValue) -> bool:
        """Recognize an ``@context`` under ``https://openvex.dev/ns``."""
        return (
            isinstance(document, dict)
            and isinstance(context := document.get("@context"), str)
            and context.startswith(CONTEXT_PREFIX)
        )

    def parse(self, document: JsonValue) -> list[VexStatement]:
        """Read the ``not_affected`` and ``fixed`` statements.

        Raises:
            ValidationError: the document is not valid OpenVEX.
        """
        parsed = _Document.model_validate(document)
        sha256 = document_sha256(document)
        statements = []
        for statement in parsed.statements:
            if statement.status not in SUPPRESSING:
                continue
            purls = _purls(statement)
            if not purls:
                continue
            vulnerability = statement.vulnerability
            statements.append(
                VexStatement(
                    format=self.name,
                    document_id=parsed.id,
                    document_sha256=sha256,
                    status=statement.status,
                    justification=statement.justification,
                    impact_statement=statement.impact_statement,
                    vulnerabilities=list(
                        dict.fromkeys(
                            [vulnerability.name, *vulnerability.aliases]
                        )
                    ),
                    products=purls,
                    timestamp=statement.last_updated
                    or statement.timestamp
                    or parsed.timestamp,
                )
            )
        return statements


FORMAT = OpenVexFormat()
