"""CSAF 2.0 documents of any profile (https://docs.oasis-open.org/csaf/)."""

import logging

from pydantic import AwareDatetime, BaseModel, JsonValue

from maat_vuln.models import VexStatement, VexStatus
from maat_vuln.vex.registry import document_sha256

CSAF_VERSION = "2.0"
IMPACT = "impact"
# Suppressing ``product_status`` entries, under their OpenVEX names.
STATUSES: dict[str, VexStatus] = {
    "known_not_affected": "not_affected",
    "fixed": "fixed",
    "first_fixed": "fixed",
}

logger = logging.getLogger(__name__)


class _Helper(BaseModel):
    """Identification helper of a product."""

    purl: str | None = None


class _FullProductName(BaseModel):
    """Product, by ID, with its identification helper."""

    product_id: str
    product_identification_helper: _Helper = _Helper()


class _Branch(BaseModel):
    """Branch of the product tree, with a product or sub-branches."""

    product: _FullProductName | None = None
    branches: list["_Branch"] = []


class _Relationship(BaseModel):
    """Product made of another one, such as a component of a platform."""

    product_reference: str
    full_product_name: _FullProductName


class _ProductGroup(BaseModel):
    """Named set of product IDs."""

    group_id: str
    product_ids: list[str]


class _ProductTree(BaseModel):
    """Products and groups the vulnerabilities refer to by ID."""

    branches: list[_Branch] = []
    full_product_names: list[_FullProductName] = []
    relationships: list[_Relationship] = []
    product_groups: list[_ProductGroup] = []


class _Scoped(BaseModel):
    """Item that applies to some products, directly or by group."""

    product_ids: list[str] = []
    group_ids: list[str] = []

    def applies_to(
        self, product_id: str, groups: dict[str, list[str]]
    ) -> bool:
        """Tell whether the item applies to the product."""
        return product_id in self.product_ids or any(
            product_id in groups.get(group_id, [])
            for group_id in self.group_ids
        )


class _Flag(_Scoped):
    """Machine-readable justification of a not affected status."""

    label: str


class _Threat(_Scoped):
    """Threat to some products; its ``impact`` category explains it."""

    category: str
    details: str


class _Id(BaseModel):
    """Vulnerability ID in another tracking system."""

    text: str


class _Vulnerability(BaseModel):
    """Vulnerability, with the status of each product."""

    cve: str | None = None
    ids: list[_Id] = []
    product_status: dict[str, list[str]] = {}
    flags: list[_Flag] = []
    threats: list[_Threat] = []


class _Tracking(BaseModel):
    """Tracking information of the document."""

    id: str
    current_release_date: AwareDatetime


class _Document(BaseModel):
    """Document-level metadata."""

    tracking: _Tracking


class _Csaf(BaseModel):
    """The parts of a CSAF document that statements are read from."""

    document: _Document
    product_tree: _ProductTree = _ProductTree()
    vulnerabilities: list[_Vulnerability] = []


def _products(branches: list[_Branch]) -> list[_FullProductName]:
    """Every product of the branches, at any depth."""
    products = []
    for branch in branches:
        if branch.product:
            products.append(branch.product)
        products += _products(branch.branches)
    return products


def _index(tree: _ProductTree) -> dict[str, str]:
    """Map the ID of every product with a purl to that purl.

    A relationship without its own purl takes that of the product it
    references, the component: Red Hat writes its statuses that way. That
    product may be another relationship, listed before or after it.
    """
    products = [
        *_products(tree.branches),
        *tree.full_product_names,
        *(link.full_product_name for link in tree.relationships),
    ]
    index = {
        product.product_id: product.product_identification_helper.purl
        for product in products
        if product.product_identification_helper.purl
    }
    references = {
        link.full_product_name.product_id: link.product_reference
        for link in tree.relationships
        if not link.full_product_name.product_identification_helper.purl
    }
    for start in list(references):
        chain = []
        product_id = start
        # Popping visits each relationship once, so a loop ends too.
        while product_id in references:
            chain.append(product_id)
            product_id = references.pop(product_id)
        if product_id in index:
            index.update(dict.fromkeys(chain, index[product_id]))
    return index


class CsafFormat:
    """Reads the product statuses of a CSAF 2.0 document."""

    name = "csaf"

    def detect(self, document: JsonValue) -> bool:
        """Recognize a JSON object whose ``csaf_version`` is 2.0."""
        return (
            isinstance(document, dict)
            and isinstance(document.get("document"), dict)
            and document["document"].get("csaf_version") == CSAF_VERSION
        )

    def parse(self, document: JsonValue) -> list[VexStatement]:
        """Read the statuses that state not affected or fixed.

        One statement per product, since its justification and impact
        statement may differ from those of the other products.

        Raises:
            ValidationError: the document is not valid CSAF.
        """
        csaf = _Csaf.model_validate(document)
        tracking = csaf.document.tracking
        index = _index(csaf.product_tree)
        groups = {
            group.group_id: group.product_ids
            for group in csaf.product_tree.product_groups
        }
        sha256 = document_sha256(document)
        statements = []
        for vuln in csaf.vulnerabilities:
            ids = [vuln.cve] if vuln.cve else []
            ids += [other.text for other in vuln.ids]
            suppressing = [
                (STATUSES[key], product_id)
                for key, product_ids in vuln.product_status.items()
                if key in STATUSES
                for product_id in product_ids
            ]
            if not ids:
                if suppressing:
                    logger.warning(
                        "CSAF vulnerability without CVE or ID, ignored"
                    )
                continue
            for status, product_id in suppressing:
                purl = index.get(product_id)
                if purl is None:
                    logger.warning(
                        "CSAF statement on %s: product %s has no purl,"
                        " ignored",
                        ids[0],
                        product_id,
                    )
                    continue
                statements.append(
                    VexStatement(
                        format=self.name,
                        document_id=tracking.id,
                        document_sha256=sha256,
                        status=status,
                        justification=next(
                            (
                                flag.label
                                for flag in vuln.flags
                                if flag.applies_to(product_id, groups)
                            ),
                            None,
                        ),
                        impact_statement=next(
                            (
                                threat.details
                                for threat in vuln.threats
                                if threat.category == IMPACT
                                and threat.applies_to(product_id, groups)
                            ),
                            None,
                        ),
                        vulnerabilities=list(dict.fromkeys(ids)),
                        products=[purl],
                        timestamp=tracking.current_release_date,
                    )
                )
        return statements


FORMAT = CsafFormat()
